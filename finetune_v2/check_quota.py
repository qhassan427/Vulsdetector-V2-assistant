"""Check whether the LLM providers are answering before starting a long run.

Sends one tiny request per provider and classifies the failure if there is one,
so an exhausted quota is distinguished from a bad key or an unreachable host.
Costs a handful of tokens.

Run:  python finetune_v2/check_quota.py
"""

from __future__ import annotations

import datetime
import sys

from llm_client import probe

PROVIDERS = [
    ("gemini", "gemini-3.5-flash-lite"),
    ("groq", "openai/gpt-oss-120b"),
    ("ollama", None),
]


def classify(error: str) -> str:
    if "429" in error:
        return "QUOTA / RATE LIMIT — wait for the reset"
    if "401" in error or "403" in error:
        return "AUTH — key rejected or missing"
    if "not available" in error:
        return "NO KEY — see ~/.vulsdetector/keys.env"
    if "404" in error:
        return "MODEL NOT FOUND — check the model id"
    if "urlopen" in error or "refused" in error.lower():
        return "UNREACHABLE — service not running or no network"
    return "OTHER"


def main() -> None:
    print(f"checked {datetime.datetime.now():%Y-%m-%d %H:%M:%S}\n")
    any_ready = False
    for provider, model in PROVIDERS:
        result = probe(provider, model)
        label = model or "(default)"
        if result["ok"]:
            any_ready = True
            print(f"  {provider:8} {label:26} AVAILABLE")
        else:
            print(f"  {provider:8} {label:26} BLOCKED — {classify(result['error'])}")
            print(f"           {result['error'][:160]}")
    print()
    print("ready to run" if any_ready else "no provider available")
    sys.exit(0 if any_ready else 1)


if __name__ == "__main__":
    main()
