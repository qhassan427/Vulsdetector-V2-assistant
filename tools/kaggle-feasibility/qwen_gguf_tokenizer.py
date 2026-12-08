"""Fail-closed Qwen2 BPE content counter for tokenizer metadata embedded in GGUF.

This reads GGUF metadata only: tensor payloads are skipped by seeking. It does
not render Ollama's chat template. Callers must separately prove the runtime
template matches this GGUF and reserve its overhead before generation.
"""
from __future__ import annotations

import hashlib
import heapq
import importlib.metadata
import io
import struct
import re as std_re
from dataclasses import dataclass
from functools import cached_property, lru_cache
from pathlib import Path
from typing import BinaryIO, Iterable, Mapping, Sequence

EXPECTED_REGEX_DISTRIBUTION = "2026.9.29"
MAX_METADATA_ITEMS = 2_000_000
MAX_METADATA_STRING = 64 * 1024 * 1024
SUPPORTED_PRETOKENIZERS = {"qwen2", "qwen35"}
SUPPORTED_TOKENIZER_MODELS = {"gpt2"}
SUPPORTED_ARCHITECTURES = {"qwen2", "qwen3", "qwen35"}
PINNED_QWEN38_TEMPLATE_SHA256 = "c3cf9e34abf4f9e36c2d72165aa9c132d3e2a725b6c2586aaa3a8af9d7a81041"
QWEN2_PRETOKENIZER_PATTERN = (
    r"(?:'[sS]|'[tT]|'[rR][eE]|'[vV][eE]|'[mM]|'[lL][lL]|'[dD])"
    r"|[^\r\n\p{L}\p{N}]?\p{L}+|\p{N}"
    r"| ?[^\s\p{L}\p{N}]+[\r\n]*|\s*[\r\n]+|\s+(?!\S)|\s+"
)
QWEN35_PRETOKENIZER_PATTERN = (
    r"(?:'[sS]|'[tT]|'[rR][eE]|'[vV][eE]|'[mM]|'[lL][lL]|'[dD])"
    r"|[^\r\n\p{L}\p{N}]?[\p{L}\p{M}]+|\p{N}"
    r"| ?[^\s\p{L}\p{M}\p{N}]+[\r\n]*|\s*[\r\n]+|\s+(?!\S)|\s+"
)
PRETOKENIZER_PATTERNS = {"qwen2": QWEN2_PRETOKENIZER_PATTERN,
                         "qwen35": QWEN35_PRETOKENIZER_PATTERN}


class GGUFError(ValueError):
    """Metadata is invalid, unsupported, or cannot be counted exactly."""


class _Reader:
    _FIXED = {0: "B", 1: "b", 2: "H", 3: "h", 4: "I", 5: "i", 6: "f",
              7: "?", 10: "Q", 11: "q", 12: "d"}

    def __init__(self, source: BinaryIO):
        self.source = source

    def exact(self, size: int) -> bytes:
        if size < 0 or size > MAX_METADATA_STRING:
            raise GGUFError("GGUF metadata field exceeds the safe bound")
        value = self.source.read(size)
        if len(value) != size:
            raise GGUFError("truncated GGUF metadata")
        return value

    def scalar(self, kind: int):
        if kind == 8:
            return self.string()
        fmt = self._FIXED.get(kind)
        if fmt is None:
            raise GGUFError("unsupported GGUF metadata value type")
        return struct.unpack("<" + fmt, self.exact(struct.calcsize(fmt)))[0]

    def string(self) -> str:
        size, = struct.unpack("<Q", self.exact(8))
        if size > MAX_METADATA_STRING:
            raise GGUFError("GGUF string exceeds the safe bound")
        try:
            return self.exact(size).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise GGUFError("GGUF string is not UTF-8") from exc

    def array(self, keep: bool):
        element_type, = struct.unpack("<I", self.exact(4))
        count, = struct.unpack("<Q", self.exact(8))
        if count > MAX_METADATA_ITEMS:
            raise GGUFError("GGUF metadata array exceeds the safe bound")
        if element_type == 9:
            raise GGUFError("nested GGUF arrays are unsupported")
        values = [] if keep else None
        if element_type == 8:
            for _ in range(count):
                value = self.string()
                if keep:
                    values.append(value)
        else:
            fmt = self._FIXED.get(element_type)
            if fmt is None:
                raise GGUFError("unsupported GGUF array element type")
            size = struct.calcsize(fmt)
            if keep:
                for _ in range(count):
                    values.append(struct.unpack("<" + fmt, self.exact(size))[0])
            else:
                begin = self.source.tell()
                end = begin + size * count
                self.source.seek(0, io.SEEK_END)
                if end > self.source.tell():
                    raise GGUFError("truncated GGUF metadata array")
                self.source.seek(end)
        return values

    def value(self, kind: int, keep: bool):
        if kind == 9:
            return self.array(keep)
        value = self.scalar(kind)
        return value if keep else None


def _metadata(source: BinaryIO) -> dict:
    reader = _Reader(source)
    if reader.exact(4) != b"GGUF":
        raise GGUFError("not a GGUF file")
    version, = struct.unpack("<I", reader.exact(4))
    if version not in (2, 3):
        raise GGUFError("unsupported GGUF version")
    tensor_count, metadata_count = struct.unpack("<QQ", reader.exact(16))
    if tensor_count > MAX_METADATA_ITEMS or metadata_count > 4096:
        raise GGUFError("GGUF header exceeds the safe bound")
    keep_keys = {
        "general.architecture", "tokenizer.ggml.model", "tokenizer.ggml.pre",
        "tokenizer.ggml.tokens", "tokenizer.ggml.merges", "tokenizer.ggml.token_type",
        "tokenizer.ggml.add_bos_token", "tokenizer.ggml.bos_token_id",
        "tokenizer.chat_template",
    }
    out = {}
    for _ in range(metadata_count):
        key = reader.string()
        kind, = struct.unpack("<I", reader.exact(4))
        value = reader.value(kind, key in keep_keys)
        if key in keep_keys:
            if key in out:
                raise GGUFError("duplicate tokenizer metadata key")
            out[key] = value
    return out


@lru_cache(maxsize=1)
def _bytes_to_unicode() -> dict[int, str]:
    visible = list(range(ord("!"), ord("~") + 1))
    visible += list(range(ord("¡"), ord("¬") + 1))
    visible += list(range(ord("®"), ord("ÿ") + 1))
    chars = visible[:]
    next_code = 0
    for byte in range(256):
        if byte not in visible:
            visible.append(byte)
            chars.append(256 + next_code)
            next_code += 1
    return {byte: chr(char) for byte, char in zip(visible, chars)}


@dataclass(frozen=True)
class GGUFQwenTokenizer:
    architecture: str
    model: str
    pre_tokenizer: str
    tokens: tuple[str, ...]
    merges: tuple[str, ...]
    token_types: tuple[int, ...]
    add_bos: bool
    bos_id: int | None
    template: str

    @classmethod
    def from_file(cls, path: str | Path) -> "GGUFQwenTokenizer":
        try:
            with open(path, "rb") as source:
                return cls._from_metadata(_metadata(source))
        except OSError as exc:
            raise GGUFError("cannot read GGUF metadata file") from exc

    @classmethod
    def from_bytes(cls, data: bytes) -> "GGUFQwenTokenizer":
        return cls._from_metadata(_metadata(io.BytesIO(data)))

    @classmethod
    def _from_metadata(cls, meta: Mapping):
        required = ("general.architecture", "tokenizer.ggml.model", "tokenizer.ggml.pre",
                    "tokenizer.ggml.tokens", "tokenizer.ggml.merges", "tokenizer.ggml.token_type",
                    "tokenizer.chat_template")
        if any(key not in meta for key in required):
            raise GGUFError("GGUF lacks required tokenizer metadata")
        architecture = meta["general.architecture"]
        model, pre = meta["tokenizer.ggml.model"], meta["tokenizer.ggml.pre"]
        tokens, merges, types = (meta["tokenizer.ggml.tokens"], meta["tokenizer.ggml.merges"],
                                 meta["tokenizer.ggml.token_type"])
        if (architecture not in SUPPORTED_ARCHITECTURES or model not in SUPPORTED_TOKENIZER_MODELS
                or pre not in PRETOKENIZER_PATTERNS or architecture != pre):
            raise GGUFError("unsupported Qwen GGUF architecture or tokenizer")
        if (not isinstance(tokens, list) or not tokens
                or any(not isinstance(token, str) for token in tokens)
                or len(tokens) != len(types) or len(set(tokens)) != len(tokens)):
            raise GGUFError("invalid tokenizer vocabulary metadata")
        if (not isinstance(merges, list) or any(not isinstance(merge, str) or len(merge.split(" ", 1)) != 2
                                                for merge in merges)
                or not isinstance(types, list) or any(not isinstance(t, int) or t not in range(1, 7) for t in types)):
            raise GGUFError("invalid tokenizer merge or token-type metadata")
        if not isinstance(meta["tokenizer.chat_template"], str) or not meta["tokenizer.chat_template"]:
            raise GGUFError("missing GGUF chat template")
        bos_id = meta.get("tokenizer.ggml.bos_token_id")
        if bos_id is not None and (not isinstance(bos_id, int) or not 0 <= bos_id < len(tokens)):
            raise GGUFError("invalid BOS token id")
        add_bos = meta.get("tokenizer.ggml.add_bos_token", False)
        if not isinstance(add_bos, bool):
            raise GGUFError("invalid add-BOS metadata")
        return cls(architecture, model, pre, tuple(tokens), tuple(merges), tuple(types),
                   add_bos, bos_id,
                   meta["tokenizer.chat_template"])

    @property
    def template_sha256(self) -> str:
        return hashlib.sha256(self.template.encode("utf-8")).hexdigest()

    @property
    def special_token_ids(self) -> dict[str, int]:
        # GGUF token types: CONTROL=3 and USER_DEFINED=4.
        return {token: i for i, (token, kind) in enumerate(zip(self.tokens, self.token_types))
                if kind in (3, 4)}

    @cached_property
    def _vocab_set(self) -> frozenset[str]:
        return frozenset(self.tokens)

    @cached_property
    def _merge_ranks(self) -> dict[tuple[str, str], int]:
        ranks = {}
        for rank, merge in enumerate(self.merges):
            parts = merge.split(" ", 1)
            if len(parts) != 2:
                raise GGUFError("invalid BPE merge record")
            ranks[tuple(parts)] = rank
        return ranks

    def _regex(self):
        try:
            version = importlib.metadata.version("regex")
            if version != EXPECTED_REGEX_DISTRIBUTION:
                raise GGUFError("unsupported Unicode regex package version")
            import regex
            return regex
        except GGUFError:
            raise
        except Exception as exc:
            raise GGUFError("pinned Unicode regex package is unavailable") from exc

    def _encode_piece(self, text: str) -> int:
        byte_encoder = _bytes_to_unicode()
        encoded = "".join(byte_encoder[b] for b in text.encode("utf-8"))
        vocab = self._vocab_set
        ranks = self._merge_ranks
        symbols = list(encoded)
        if not symbols:
            return 0
        prev = [i - 1 for i in range(len(symbols))]
        nxt = [i + 1 if i + 1 < len(symbols) else -1 for i in range(len(symbols))]
        alive = [True] * len(symbols)
        versions = [0] * len(symbols)
        heap = []

        def add(left: int):
            if left < 0:
                return
            right = nxt[left]
            if right < 0:
                return
            rank = ranks.get((symbols[left], symbols[right]))
            if rank is not None:
                heapq.heappush(heap, (rank, left, right, versions[left], versions[right]))

        for i in range(len(symbols) - 1):
            add(i)
        while heap:
            _, left, right, lv, rv = heapq.heappop(heap)
            if (not alive[left] or not alive[right] or nxt[left] != right
                    or versions[left] != lv or versions[right] != rv):
                continue
            symbols[left] += symbols[right]
            alive[right] = False
            versions[left] += 1
            nxt[left] = nxt[right]
            if nxt[right] >= 0:
                prev[nxt[right]] = left
            add(prev[left])
            add(left)
        pieces = [symbols[i] for i in range(len(symbols)) if alive[i]]
        if any(piece not in vocab for piece in pieces):
            raise GGUFError("tokenizer metadata cannot encode input exactly")
        return len(pieces)

    def count_text(self, text: str, *, parse_special: bool = False) -> int:
        if not isinstance(text, str):
            raise GGUFError("only text message content can be counted")
        regex = self._regex()
        pattern = regex.compile(PRETOKENIZER_PATTERNS[self.pre_tokenizer], regex.VERSION1)
        # Parse reserved-token spellings as ordinary text. This is conservative
        # when runtime parsing is enabled because the byte-BPE form costs >= 1.
        if parse_special:
            specials = self.special_token_ids
            if specials:
                special_re = std_re.compile("|".join(std_re.escape(s) for s in
                                                       sorted(specials, key=len, reverse=True)))
                count = 0
                cursor = 0
                for found in special_re.finditer(text):
                    count += self._count_normal(text[cursor:found.start()], pattern)
                    count += 1
                    cursor = found.end()
                return count + self._count_normal(text[cursor:], pattern)
        return self._count_normal(text, pattern)

    def _count_normal(self, text: str, pattern) -> int:
        total = 0
        cursor = 0
        for match in pattern.finditer(text):
            if match.start() != cursor:
                raise GGUFError("Qwen pre-tokenizer did not cover input")
            total += self._encode_piece(match.group())
            cursor = match.end()
        if cursor != len(text):
            raise GGUFError("Qwen pre-tokenizer did not cover input")
        return total


def count_content_upper_bound(tokenizer: GGUFQwenTokenizer,
                              messages: Sequence[Mapping[str, object]]) -> int:
    """Exact BPE content-token count; chat-template tokens must be reserved separately."""
    if not isinstance(messages, (list, tuple)) or not messages:
        raise GGUFError("messages must be a non-empty sequence")
    total = 0
    for message in messages:
        if not isinstance(message, Mapping) or message.get("role") not in {"system", "user", "assistant"}:
            raise GGUFError("unsupported chat role")
        if set(message) - {"role", "content"}:
            raise GGUFError("unsupported chat message field")
        content = message.get("content")
        if not isinstance(content, str):
            raise GGUFError("only text chat content is supported")
        total += tokenizer.count_text(content)
    return total


def validate_chatml_capability(tokenizer: GGUFQwenTokenizer) -> bool:
    """Allow only the pinned Qwen3.8 GGUF template and required control tokens."""
    specials = tokenizer.special_token_ids
    return (tokenizer.architecture == "qwen35" and tokenizer.model == "gpt2"
            and tokenizer.pre_tokenizer == "qwen35"
            and tokenizer.template_sha256 == PINNED_QWEN38_TEMPLATE_SHA256
            and "<|im_start|>" in specials and "<|im_end|>" in specials)


def render_qwen38_chatml(messages: Sequence[Mapping[str, object]],
                         tokenizer: GGUFQwenTokenizer) -> str:
    """Render the pinned text-only, non-thinking subset of the Qwen3.8 template."""
    if not validate_chatml_capability(tokenizer):
        raise GGUFError("GGUF does not match pinned Qwen3.8 ChatML capability")
    if not isinstance(messages, (list, tuple)) or not messages or len(messages) > 8:
        raise GGUFError("pinned renderer requires one to eight text messages")
    chunks = []
    user_found = False
    for index, message in enumerate(messages):
        if (not isinstance(message, Mapping) or set(message) != {"role", "content"}
                or message.get("role") not in {"system", "user", "assistant"}):
            raise GGUFError("unsupported text message")
        role = message["role"]
        content = message.get("content")
        if not isinstance(content, str):
            raise GGUFError("pinned renderer accepts text content only")
        content = content.strip()
        if "<|" in content or "<think>" in content or "</think>" in content:
            raise GGUFError("control markers in message content are unsupported")
        if role == "system":
            if index != 0:
                raise GGUFError("system message must be first")
            if content:
                chunks.append(f"<|im_start|>system\n{content}<|im_end|>\n")
        elif role == "user":
            if content.startswith("<tool_response>") and content.endswith("</tool_response>"):
                raise GGUFError("tool messages are unsupported")
            user_found = True
            chunks.append(f"<|im_start|>user\n{content}<|im_end|>\n")
        else:
            if not user_found:
                raise GGUFError("assistant history requires a user query")
            chunks.append("<|im_start|>assistant\n<think>\n\n</think>\n\n"
                          f"{content}<|im_end|>\n")
    if not user_found or messages[-1].get("role") != "user":
        raise GGUFError("a final user query is required")
    chunks.append("<|im_start|>assistant\n<think>\n\n</think>\n\n")
    return "".join(chunks)


def count_rendered_prompt(tokenizer: GGUFQwenTokenizer, prompt: str) -> int:
    """Count the full owned raw prompt, including GGUF special tokens and BOS."""
    if not validate_chatml_capability(tokenizer):
        raise GGUFError("GGUF does not match pinned Qwen3.8 ChatML capability")
    count = tokenizer.count_text(prompt, parse_special=True)
    return count + int(tokenizer.add_bos)
