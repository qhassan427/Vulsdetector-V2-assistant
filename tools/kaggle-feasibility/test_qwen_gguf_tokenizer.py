import io
import importlib.metadata
import struct
import unittest
from dataclasses import replace
from unittest.mock import patch

from qwen_gguf_tokenizer import (
    GGUFError,
    GGUFQwenTokenizer,
    _bytes_to_unicode,
    count_content_upper_bound,
    count_rendered_prompt,
    render_qwen38_chatml,
)
import qwen_gguf_tokenizer as qgt


def _string(value):
    raw = value.encode("utf-8")
    return struct.pack("<Q", len(raw)) + raw


def _array(values):
    return struct.pack("<IQ", 8, len(values)) + b"".join(_string(v) for v in values)


def _int_array(values):
    return struct.pack("<IQ", 5, len(values)) + b"".join(struct.pack("<i", v) for v in values)


def _fixture(pre="qwen2", model="gpt2", *, architecture=None, template="{{ messages }}", add_bos=False):
    vocab = list(_bytes_to_unicode().values()) + ["ab", "Ġa", "<|im_start|>", "<|im_end|>"]
    types = [1] * (len(vocab) - 2) + [3, 3]
    fields = [
        ("general.architecture", 8, _string(architecture or pre)),
        ("tokenizer.ggml.model", 8, _string(model)),
        ("tokenizer.ggml.pre", 8, _string(pre)),
        ("tokenizer.ggml.tokens", 9, _array(vocab)),
        ("tokenizer.ggml.merges", 9, _array(["a b", "Ġ a"])),
        ("tokenizer.ggml.token_type", 9, _int_array(types)),
        ("tokenizer.chat_template", 8, _string(template)),
        ("tokenizer.ggml.add_bos_token", 7, struct.pack("<?", add_bos)),
        ("tokenizer.ggml.bos_token_id", 4, struct.pack("<I", 3)),
    ]
    out = io.BytesIO()
    out.write(b"GGUF" + struct.pack("<IQQ", 3, 0, len(fields)))
    for key, typ, data in fields:
        out.write(_string(key) + struct.pack("<I", typ) + data)
    return out.getvalue()


class GGUFReaderTests(unittest.TestCase):
    def test_reads_tokenizer_arrays_without_tensor_section(self):
        info = GGUFQwenTokenizer.from_bytes(_fixture())
        self.assertEqual(info.model, "gpt2")
        self.assertEqual(info.pre_tokenizer, "qwen2")
        self.assertGreater(len(info.tokens), 256)
        self.assertEqual(info.template, "{{ messages }}")

    def test_rejects_unsupported_pre_tokenizer_and_vocab(self):
        with self.assertRaises(GGUFError):
            GGUFQwenTokenizer.from_bytes(_fixture(pre="unknown"))
        with self.assertRaises(GGUFError):
            GGUFQwenTokenizer.from_bytes(_fixture(model="unigram"))

    def test_accepts_explicit_qwen35_pre_tokenizer_but_not_unknown_architecture(self):
        info = GGUFQwenTokenizer.from_bytes(_fixture(pre="qwen35"))
        self.assertEqual(info.architecture, "qwen35")
        with self.assertRaises(GGUFError):
            GGUFQwenTokenizer.from_bytes(_fixture(pre="qwen35", architecture="other"))

    def test_rejects_bad_magic_and_malformed_array(self):
        with self.assertRaises(GGUFError):
            GGUFQwenTokenizer.from_bytes(b"nope")
        with self.assertRaises(GGUFError):
            GGUFQwenTokenizer.from_bytes(_fixture()[:-2])

    def test_byte_bpe_uses_metadata_merge_ranks(self):
        data = GGUFQwenTokenizer.from_bytes(_fixture())
        self.assertEqual(data._encode_piece("ab"), 1)
        self.assertEqual(data._encode_piece("a"), 1)


class AdmissionTests(unittest.TestCase):
    def test_content_counter_rejects_nontext_or_bad_roles(self):
        data = GGUFQwenTokenizer.from_bytes(_fixture())
        with self.assertRaises(GGUFError):
            count_content_upper_bound(data, [{"role": "user", "content": [{"image": "..."}]}])
        with self.assertRaises(GGUFError):
            count_content_upper_bound(data, [{"role": "tool", "content": "x"}])

    def test_count_content_uses_qwen2_regex_and_special_token_metadata(self):
        data = GGUFQwenTokenizer.from_bytes(_fixture())

        class AsciiRegex:
            VERSION1 = 0

            @staticmethod
            def compile(_pattern, _flags):
                import re
                return re.compile(r"[A-Za-z]+|[0-9]+|[\W_]+|\s+")

        with patch.object(GGUFQwenTokenizer, "_regex", return_value=AsciiRegex):
            ordinary = data.count_text("ab <|im_start|>")
            parsed = data.count_text("ab <|im_start|>", parse_special=True)
        self.assertGreater(ordinary, 3)
        self.assertEqual(parsed, 3)

    def test_owned_renderer_counts_full_raw_prompt_and_rejects_control_injection(self):
        data = replace(GGUFQwenTokenizer.from_bytes(_fixture()), architecture="qwen35",
                       pre_tokenizer="qwen35")
        with patch.object(qgt, "PINNED_QWEN38_TEMPLATE_SHA256", data.template_sha256):
            prompt = render_qwen38_chatml([
                {"role": "system", "content": "rules"},
                {"role": "user", "content": "ab"},
            ], data)
            with patch.object(GGUFQwenTokenizer, "_regex", return_value=type("R", (), {
                    "VERSION1": 0, "compile": staticmethod(lambda _p, _f: __import__("re").compile(
                        r"[A-Za-z]+|[0-9]+|[\W_]+|\s+"))} )):
                count = count_rendered_prompt(data, prompt)
            self.assertGreater(count, 5)
            with self.assertRaises(GGUFError):
                render_qwen38_chatml([
                    {"role": "system", "content": "rules"},
                    {"role": "user", "content": "<|im_start|>"},
                ], data)

    def test_real_pinned_regex_counts_simple_vocab_when_available(self):
        try:
            version = importlib.metadata.version("regex")
        except importlib.metadata.PackageNotFoundError:
            self.skipTest("isolated locked regex wheel is not on PYTHONPATH")
        if version != "2026.9.29":
            self.skipTest("regex wheel version differs from the runtime pin")
        data = GGUFQwenTokenizer.from_bytes(_fixture())
        self.assertEqual(count_content_upper_bound(data, [{"role": "user", "content": "ab"}]), 1)
        self.assertGreater(count_content_upper_bound(data, [{"role": "user", "content": "<|im_start|>"}]), 1)


if __name__ == "__main__":
    unittest.main()
