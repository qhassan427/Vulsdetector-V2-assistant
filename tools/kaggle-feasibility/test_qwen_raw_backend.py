import io
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from qwen_raw_backend import RawQwenBackend, TEMPLATE_SHA256, render_chatml
from qwen_gguf_tokenizer import GGUFError
from service import MODEL


class RawBackendTests(unittest.TestCase):
    def test_renderer_matches_pinned_nonthinking_text_subset(self):
        result = render_chatml([{'role':'system', 'content':' system '}, {'role':'user','content':' user\n'}])
        self.assertEqual(result, '<|im_start|>system\nsystem<|im_end|>\n'
                                '<|im_start|>user\nuser<|im_end|>\n'
                                '<|im_start|>assistant\n<think>\n\n</think>\n\n')
        for content in ('<|im_start|>', '<think>', '<tool_response>x</tool_response>'):
            with self.assertRaises(GGUFError):
                render_chatml([{'role':'user','content':content}])

    def test_raw_generation_translates_envelope_and_preserves_full_counter(self):
        seen = []
        def opener(request, timeout):
            seen.append(json.loads(request.data))
            return io.BytesIO(json.dumps({'model': MODEL, 'response': '{"schema_version":2}',
                        'done': True, 'prompt_eval_count': 100, 'eval_count': 12}).encode())
        tokenizer = SimpleNamespace(template_sha256=TEMPLATE_SHA256,
                                    special_token_ids={'<|im_start|>':1,'<|im_end|>':2})
        with patch('qwen_raw_backend.validate_chatml_capability', return_value=True), \
             patch('qwen_raw_backend.count_rendered_prompt', return_value=100):
            backend = RawQwenBackend(tokenizer, opener=opener)
            result = backend({'model':MODEL, 'messages':[{'role':'user','content':'hello'}],
                              'options':{'num_ctx':4096,'num_predict':1000}})
        self.assertTrue(seen[0]['raw'])
        self.assertIs(seen[0]['think'], False)
        self.assertEqual(result['message']['content'], '{"schema_version":2}')
        self.assertEqual(result['prompt_eval_count'], 100)

    def test_mismatched_token_count_or_thinking_output_rejected(self):
        tokenizer = SimpleNamespace(template_sha256=TEMPLATE_SHA256,
                                    special_token_ids={'<|im_start|>':1,'<|im_end|>':2})
        for output in ({'prompt_eval_count':99,'response':'ok'},
                       {'prompt_eval_count':100,'response':'<think>leak</think>answer'},
                       {'prompt_eval_count':100,'response':'answer','thinking':'hidden reasoning'}):
            response = {'model':MODEL,'done':True,**output}
            with patch('qwen_raw_backend.validate_chatml_capability', return_value=True), \
                 patch('qwen_raw_backend.count_rendered_prompt', return_value=100):
                backend = RawQwenBackend(tokenizer, opener=lambda *a, **k: io.BytesIO(json.dumps(response).encode()))
                with self.assertRaises(GGUFError):
                    backend({'messages':[{'role':'user','content':'hello'}],'options':{}})


if __name__ == '__main__':
    unittest.main()
