"""Provider-agnostic chat client for the Phase 2 agent.

Two backends behind one interface so the same agent can be evaluated locally and
in the cloud:

    groq    api.groq.com, key read from the GROQ_API_KEY environment variable
    ollama  http://localhost:11434, no key, no data leaves the machine

The API key is never accepted as an argument, written to disk, or logged. If
GROQ_API_KEY is unset the client refuses to construct rather than falling back
to a provider the caller did not ask for.

Usage:
    client = build_client("groq")            # or "ollama"
    reply = client.chat(messages, temperature=0)
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
OLLAMA_URL = "http://localhost:11434/api/chat"
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models"

DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
DEFAULT_OLLAMA_MODEL = "qwen2.5-coder:7b"
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"

# Keys live in the environment, or in a file outside the repository. The repo is
# a git working tree, so a key file must never sit inside it.
KEY_FILE = os.path.join(os.path.expanduser("~"), ".vulsdetector", "keys.env")


def load_key(name: str) -> str:
    """Read an API key from the environment, falling back to the key file.

    The value is returned to the caller for use in a request header and is
    never logged, printed, or written anywhere.
    """
    value = os.environ.get(name, "").strip()
    if value:
        return value
    try:
        with open(KEY_FILE, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, val = line.partition("=")
                if key.strip() == name:
                    val = val.strip().strip('"').strip("'")
                    # An unedited template line is not a key; treat it as absent
                    # so the failure says "not set" instead of "auth rejected".
                    return "" if val.startswith("PASTE_YOUR_") else val
    except OSError:
        pass
    return ""


@dataclass
class Usage:
    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    errors: int = 0
    rate_limited: int = 0
    seconds: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "calls": self.calls,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "errors": self.errors,
            "rate_limited": self.rate_limited,
            "seconds": round(self.seconds, 1),
        }


@dataclass
class LLMClient:
    provider: str
    model: str
    last_provider: str = ""      # provider that served the most recent call
    timeout: int = 120
    max_retries: int = 5
    usage: Usage = field(default_factory=Usage)

    def _post(self, url: str, payload: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                # Groq sits behind Cloudflare, which rejects requests with no
                # User-Agent as bot traffic (403, error code 1010).
                "User-Agent": "vulsdetector-phase2/1.0 (research; python-urllib)",
                "Accept": "application/json",
                **headers,
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            return json.loads(response.read().decode("utf-8"))

    def chat(self, messages: list[dict[str, str]], temperature: float = 0.0,
             max_tokens: int = 1200) -> str:
        started = time.time()
        last_error: str = ""

        for attempt in range(self.max_retries):
            try:
                if self.provider == "gemini":
                    key = load_key("GEMINI_API_KEY") or load_key("GOOGLE_API_KEY")
                    if not key:
                        raise RuntimeError("GEMINI_API_KEY is not available")
                    system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
                    contents = [
                        {"role": "model" if m["role"] == "assistant" else "user",
                         "parts": [{"text": m["content"]}]}
                        for m in messages if m["role"] != "system"
                    ]
                    body: dict[str, Any] = {
                        "contents": contents,
                        "generationConfig": {"temperature": temperature,
                                             "maxOutputTokens": max_tokens},
                    }
                    if system:
                        body["systemInstruction"] = {"parts": [{"text": system}]}
                    data = self._post(
                        f"{GEMINI_URL}/{self.model}:generateContent",
                        body,
                        # Header auth, not a query parameter: keys must not end
                        # up in URLs, proxy logs, or shell history.
                        {"x-goog-api-key": key},
                    )
                    candidates = data.get("candidates") or []
                    text = ""
                    if candidates:
                        for part in (candidates[0].get("content") or {}).get("parts", []):
                            text += part.get("text", "")
                    meta = data.get("usageMetadata") or {}
                    self.usage.prompt_tokens += meta.get("promptTokenCount", 0)
                    self.usage.completion_tokens += meta.get("candidatesTokenCount", 0)

                elif self.provider == "groq":
                    key = load_key("GROQ_API_KEY")
                    if not key:
                        raise RuntimeError("GROQ_API_KEY is not available")
                    data = self._post(
                        GROQ_URL,
                        {
                            "model": self.model,
                            "messages": messages,
                            "temperature": temperature,
                            "max_tokens": max_tokens,
                        },
                        {"Authorization": f"Bearer {key}"},
                    )
                    choice = data["choices"][0]["message"]
                    # gpt-oss models put their answer in a reasoning field
                    # and leave content empty; check every known key.
                    text = (choice.get("content")
                            or choice.get("reasoning_content")
                            or choice.get("reasoning") or "")
                    usage = data.get("usage") or {}
                    self.usage.prompt_tokens += usage.get("prompt_tokens", 0)
                    self.usage.completion_tokens += usage.get("completion_tokens", 0)
                else:
                    data = self._post(
                        OLLAMA_URL,
                        {
                            "model": self.model,
                            "messages": messages,
                            "stream": False,
                            "options": {"temperature": temperature,
                                        "num_predict": max_tokens},
                        },
                        {},
                    )
                    text = (data.get("message") or {}).get("content", "")
                    self.usage.prompt_tokens += data.get("prompt_eval_count", 0)
                    self.usage.completion_tokens += data.get("eval_count", 0)

                self.usage.calls += 1
                self.usage.seconds += time.time() - started
                self.last_provider = f"{self.provider}:{self.model}"
                return text or ""

            except urllib.error.HTTPError as exc:
                body = exc.read().decode("utf-8", "replace")[:400]
                last_error = f"HTTP {exc.code}: {body}"
                # Some models ignore a text-only protocol and emit a native tool
                # call, which Groq rejects with 400 tool_use_failed. The payload
                # still carries the JSON the model meant to send, so use it
                # rather than discarding a perfectly good action.
                if exc.code == 400 and "tool_use_failed" in body:
                    try:
                        failed = json.loads(body)["error"].get("failed_generation")
                    except Exception:
                        failed = None
                    if failed:
                        self.usage.calls += 1
                        self.usage.seconds += time.time() - started
                        return failed
                if exc.code in {429, 500, 502, 503, 529}:
                    # Free-tier quotas are per-minute, so a few seconds is never
                    # enough. Honour the server's own retryDelay when it gives
                    # one, otherwise back off in tens of seconds.
                    delay = 15 * (attempt + 1)
                    hinted = re.search(r'"retryDelay"\s*:\s*"(\d+)s"', body)
                    if hinted:
                        delay = max(delay, int(hinted.group(1)) + 2)
                    retry_after = exc.headers.get("Retry-After") if exc.headers else None
                    if retry_after and str(retry_after).isdigit():
                        delay = max(delay, int(retry_after) + 2)
                    self.usage.rate_limited += 1
                    time.sleep(min(delay, 90))
                    continue
                break
            except Exception as exc:  # network, timeout, malformed response
                last_error = f"{type(exc).__name__}: {exc}"[:200]
                time.sleep(2 ** attempt)

        self.usage.errors += 1
        self.usage.seconds += time.time() - started
        raise RuntimeError(f"{self.provider} chat failed after {self.max_retries} attempts: {last_error}")


@dataclass
class FallbackClient:
    """Try a primary provider, fall back to a secondary when it gives out.

    Free-tier quotas are the binding constraint on a 243-alert run, not model
    capability. Rolling over to a second provider keeps a run going instead of
    scattering error rows through the results.
    """

    primary: LLMClient
    secondary: LLMClient
    switched: int = 0
    last_provider: str = ""

    @property
    def provider(self) -> str:
        return f"{self.primary.provider}+{self.secondary.provider}"

    @property
    def model(self) -> str:
        return f"{self.primary.model} | fallback {self.secondary.model}"

    @property
    def usage(self) -> Usage:
        merged = Usage()
        for client in (self.primary, self.secondary):
            merged.calls += client.usage.calls
            merged.prompt_tokens += client.usage.prompt_tokens
            merged.completion_tokens += client.usage.completion_tokens
            merged.errors += client.usage.errors
            merged.rate_limited += client.usage.rate_limited
            merged.seconds += client.usage.seconds
        return merged

    def chat(self, messages: list[dict[str, str]], temperature: float = 0.0,
             max_tokens: int = 1200) -> str:
        try:
            reply = self.primary.chat(messages, temperature, max_tokens)
            self.last_provider = self.primary.last_provider
            return reply
        except Exception:
            self.switched += 1
            reply = self.secondary.chat(messages, temperature, max_tokens)
            self.last_provider = self.secondary.last_provider
            return reply


def _missing_key_message(name: str) -> str:
    return (
        f"{name} is not available. Either set it in the environment "
        f"(setx {name} \"...\" then restart the app so the value propagates), "
        f"or add a line `{name}=...` to {KEY_FILE}. "
        "Do not pass the key on the command line."
    )


def build_client(provider: str, model: str | None = None, timeout: int = 120) -> LLMClient:
    provider = provider.lower()
    if provider == "groq":
        if not load_key("GROQ_API_KEY"):
            raise RuntimeError(_missing_key_message("GROQ_API_KEY"))
        return LLMClient("groq", model or DEFAULT_GROQ_MODEL, timeout)
    if provider == "gemini":
        if not (load_key("GEMINI_API_KEY") or load_key("GOOGLE_API_KEY")):
            raise RuntimeError(_missing_key_message("GEMINI_API_KEY"))
        return LLMClient("gemini", model or DEFAULT_GEMINI_MODEL, timeout)
    if provider == "ollama":
        return LLMClient("ollama", model or DEFAULT_OLLAMA_MODEL, timeout)
    raise ValueError(f"unknown provider {provider!r}; expected 'groq', 'gemini' or 'ollama'")


def probe(provider: str, model: str | None = None, realistic: bool = True) -> dict[str, Any]:
    """Check a provider can serve a request the size this project actually sends.

    A one-token probe is misleading: free tiers meter tokens per minute, so a
    provider whose quota is exhausted still answers "ready" while rejecting every
    real agent call. That produced a run where the primary passed its probe, then
    burned its full retry ladder on every alert before falling back — about seven
    minutes per call. The probe is padded to a representative size by default.
    """
    padding = ("context line for sizing purposes\n" * 260) if realistic else ""
    try:
        client = build_client(provider, model, timeout=60)
        client.max_retries = 1
        messages = [{"role": "user",
                     "content": (f"Ignore the following sample text.\n{padding}\n"
                                 "Reply with the single word: ready")}]
        reply = client.chat(messages, max_tokens=32)
        return {"ok": True, "provider": client.provider, "model": client.model,
                "reply": reply.strip()[:60],
                "probe_tokens": client.usage.prompt_tokens}
    except Exception as exc:
        return {"ok": False, "provider": provider, "error": str(exc)[:300]}
