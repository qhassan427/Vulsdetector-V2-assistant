"""Owned text-only Qwen3.8 ChatML renderer and raw Ollama generation adapter.

The frozen GGUF template is the official Qwen3.8 template. Rendering accepts
its text-only, no-tools, nonthinking subset; all framing is token-counted before
generation. Ollama must not apply a second chat template.
"""
import json
import urllib.request
from qwen_gguf_tokenizer import GGUFError, count_rendered_prompt, validate_chatml_capability
from service import MODEL

TEMPLATE_SHA256 = 'c3cf9e34abf4f9e36c2d72165aa9c132d3e2a725b6c2586aaa3a8af9d7a81041'
RENDERER_ID = 'qwen38-chatml-text-nonthinking-v1'


def render_chatml(messages):
    if not isinstance(messages, list) or not messages or len(messages) > 8:
        raise GGUFError('one to eight text messages required')
    rendered = []
    user_found = False
    for index, message in enumerate(messages):
        if (not isinstance(message, dict) or set(message) != {'role', 'content'}
                or message['role'] not in {'system', 'user', 'assistant'}
                or not isinstance(message['content'], str)):
            raise GGUFError('unsupported text message')
        role, content = message['role'], message['content'].strip()
        # Keep untrusted source from supplying ChatML control framing. Literal
        # think tags also cannot be accepted as prior hidden reasoning.
        if '<|' in content or '<think>' in content or '</think>' in content:
            raise GGUFError('control markers in message content are unsupported')
        if role == 'system':
            if index != 0:
                raise GGUFError('system message must be first')
            if not content:
                continue
        elif role == 'user':
            if content.startswith('<tool_response>') and content.endswith('</tool_response>'):
                raise GGUFError('tool messages are unsupported')
            user_found = True
        elif not user_found:
            raise GGUFError('assistant history requires a user query')
        if role == 'assistant':
            rendered.append('<|im_start|>assistant\n<think>\n\n</think>\n\n'+content+'<|im_end|>\n')
        else:
            rendered.append('<|im_start|>'+role+'\n'+content+'<|im_end|>\n')
    if not user_found or messages[-1]['role'] != 'user':
        raise GGUFError('a final user query is required')
    rendered.append('<|im_start|>assistant\n<think>\n\n</think>\n\n')
    return ''.join(rendered)


class RawQwenBackend:
    def __init__(self, tokenizer, timeout=120, opener=urllib.request.urlopen):
        if tokenizer.template_sha256 != TEMPLATE_SHA256 or not validate_chatml_capability(tokenizer):
            raise GGUFError('GGUF chat template differs from pinned renderer contract')
        for name in ('<|im_start|>', '<|im_end|>'):
            if name not in tokenizer.special_token_ids:
                raise GGUFError('Qwen ChatML control markers missing')
        self.tokenizer, self.timeout, self.opener = tokenizer, timeout, opener

    def count_messages(self, messages):
        prompt = render_chatml(messages)
        # Counter API counts parsed special tokens; normal content cannot inject
        # them. Respect model BOS metadata even if the runner already adds it.
        return count_rendered_prompt(self.tokenizer, prompt)

    def __call__(self, payload):
        prompt = render_chatml(payload['messages'])
        count = count_rendered_prompt(self.tokenizer, prompt)
        if count + 1000 > 4096:
            raise GGUFError('rendered prompt exceeds fixed context')
        request_body = {'model': MODEL, 'prompt': prompt, 'raw': True, 'stream': False,
                        'think': False, 'options': payload['options']}
        if 'format' in payload:
            request_body['format'] = payload['format']
        request = urllib.request.Request('http://127.0.0.1:11434/api/generate',
            data=json.dumps(request_body).encode(), headers={'Content-Type': 'application/json'})
        with self.opener(request, timeout=self.timeout) as response:
            result = json.load(response)
        if result.get('model') != MODEL or result.get('done') is not True:
            raise GGUFError('upstream did not complete the pinned model request')
        content = result.get('response')
        if (not isinstance(content, str) or '<think>' in content or '</think>' in content
                or result.get('thinking')):
            raise GGUFError('nonthinking generation produced unsupported content')
        observed = result.get('prompt_eval_count')
        if not isinstance(observed, int) or observed != count:
            raise GGUFError('runtime prompt token count differs from pinned tokenizer')
        return {'model': MODEL, 'message': {'role': 'assistant', 'content': content},
                'done': result.get('done', False), **{key: result[key] for key in (
                    'eval_count', 'eval_duration', 'prompt_eval_count', 'prompt_eval_duration',
                    'load_duration', 'total_duration') if key in result}}
