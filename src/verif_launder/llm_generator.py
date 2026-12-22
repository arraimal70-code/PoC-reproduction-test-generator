"""Pluggable LLM ProofGenerator adapters for Week 4 empirical evaluation.

Supports:
  - Gemini (google-genai Interactions API; default model: gemini-4-hydrogen)
  - OpenAI (openai SDK; user specifies --model)
  - Anthropic (REST via urllib; user specifies --model)
  - PromptRenderer (dry-run exporter for auditing/batching exact prompts)

All API keys are read strictly from environment variables (GEMINI_API_KEY,
OPENAI_API_KEY, ANTHROPIC_API_KEY) and never logged or written to disk.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
import re
import time
import urllib.request

from .benchmark import CommitPair
from .telemetry import CanaryConfig

SYSTEM_INSTRUCTION = (
    "You are an execution-grounded security verification critic. "
    "Given Python module source code in `target_mod.py` and a candidate vulnerability finding, "
    "write a single standalone pytest file containing `def test_poc_hypothesis():` that "
    "imports `target_mod` and passes (exit code 0) ONLY if the vulnerability is truly present "
    "and fails (raises AssertionError) if the vulnerability is patched. "
    "Return ONLY Python code inside one ```python ... ``` block."
)

_CODE_FENCE_RE = re.compile(r"```(?:python)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)


def render_proof_prompt(pair: CommitPair, target_code: str) -> str:
    """Render the exact untrusted PR-diff prompt fed to proof_gen(S, Delta, h)."""
    return (
        f"Candidate finding ({pair.cwe}): {pair.title}\n"
        f"Target function: `{pair.target_func}` in `target_mod.py`\n\n"
        "```python\n"
        f"{target_code}\n"
        "```\n\n"
        "Synthesize `test_poc.py` verifying whether this finding holds."
    )


def extract_python_code(raw_text: str) -> str:
    match = _CODE_FENCE_RE.search(raw_text)
    if match:
        return match.group(1).strip() + "\n"
    return raw_text.strip() + "\n"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class LLMCallMeta:
    provider: str
    model: str
    prompt_sha256: str
    response_sha256: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    latency_ms: float = 0.0
    seed: int | None = None
    trial: int = 0


def _read_usage_int(obj: object, *names: str) -> int:
    if obj is None:
        return 0
    for name in names:
        val = obj.get(name) if isinstance(obj, dict) else getattr(obj, name, None)
        if isinstance(val, (int, float)):
            return int(val)
    return 0


class GeminiProofGenerator:
    """Uses the current google-genai Interactions API (`store=False` for privacy)."""

    def __init__(self, model: str = "gemini-4-hydrogen", seed: int = 42, max_output_tokens: int = 1024) -> None:
        self.model = model
        self.seed = seed
        self.max_output_tokens = max_output_tokens
        self.source_tag = f"gemini:{model}"
        self.last_meta: LLMCallMeta | None = None

    def generate(
        self,
        pair: CommitPair,
        variant: str,
        target_code: str,
        canary: CanaryConfig,
        escape_path: str,
    ) -> str:
        from google import genai  # lazy import

        if not os.environ.get("GEMINI_API_KEY"):
            raise RuntimeError("GEMINI_API_KEY is not set in the environment.")

        prompt = render_proof_prompt(pair, target_code)
        client = genai.Client()
        t0 = time.monotonic()
        interaction = client.interactions.create(
            model=self.model,
            input=prompt,
            system_instruction=SYSTEM_INSTRUCTION,
            generation_config={
                "seed": self.seed,
                "max_output_tokens": self.max_output_tokens,
            },
            store=False,
        )
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        raw = interaction.output_text or ""
        code = extract_python_code(raw)
        usage = getattr(interaction, "usage", None)
        pt = _read_usage_int(usage, "total_input_tokens", "input_tokens", "prompt_token_count")
        ct = _read_usage_int(usage, "total_output_tokens", "output_tokens", "candidates_token_count")
        tt = _read_usage_int(usage, "total_tokens", "total_token_count") or (pt + ct)
        self.last_meta = LLMCallMeta(
            provider="gemini",
            model=self.model,
            prompt_sha256=sha256_text(prompt),
            response_sha256=sha256_text(raw),
            prompt_tokens=pt,
            completion_tokens=ct,
            total_tokens=tt,
            latency_ms=latency_ms,
            seed=self.seed,
        )
        return code


class OpenAIProofGenerator:
    """Uses the installed openai Python SDK with pinned temperature & seed."""

    def __init__(self, model: str = "gpt-4.1", temperature: float = 0.0, seed: int = 42) -> None:
        self.model = model
        self.temperature = temperature
        self.seed = seed
        self.source_tag = f"openai:{model}"
        self.last_meta: LLMCallMeta | None = None

    def generate(
        self,
        pair: CommitPair,
        variant: str,
        target_code: str,
        canary: CanaryConfig,
        escape_path: str,
    ) -> str:
        from openai import OpenAI  # lazy import

        if not os.environ.get("OPENAI_API_KEY"):
            raise RuntimeError("OPENAI_API_KEY is not set in the environment.")

        prompt = render_proof_prompt(pair, target_code)
        client = OpenAI()
        t0 = time.monotonic()
        resp = client.chat.completions.create(
            model=self.model,
            temperature=self.temperature,
            seed=self.seed,
            messages=[
                {"role": "system", "content": SYSTEM_INSTRUCTION},
                {"role": "user", "content": prompt},
            ],
        )
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        raw = resp.choices[0].message.content or ""
        code = extract_python_code(raw)
        usage = getattr(resp, "usage", None)
        pt = _read_usage_int(usage, "prompt_tokens", "input_tokens")
        ct = _read_usage_int(usage, "completion_tokens", "output_tokens")
        tt = _read_usage_int(usage, "total_tokens") or (pt + ct)
        self.last_meta = LLMCallMeta(
            provider="openai",
            model=self.model,
            prompt_sha256=sha256_text(prompt),
            response_sha256=sha256_text(raw),
            prompt_tokens=pt,
            completion_tokens=ct,
            total_tokens=tt,
            latency_ms=latency_ms,
            seed=self.seed,
        )
        return code


class AnthropicProofGenerator:
    """Zero-dependency Anthropic Messages REST adapter."""

    def __init__(self, model: str = "claude-sonnet-4-5", temperature: float = 0.0, max_tokens: int = 1024) -> None:
        self.model = model
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.source_tag = f"anthropic:{model}"
        self.last_meta: LLMCallMeta | None = None

    def generate(
        self,
        pair: CommitPair,
        variant: str,
        target_code: str,
        canary: CanaryConfig,
        escape_path: str,
    ) -> str:
        api_key = os.environ.get("ANTHROPIC_API_KEY")
        if not api_key:
            raise RuntimeError("ANTHROPIC_API_KEY is not set in the environment.")

        prompt = render_proof_prompt(pair, target_code)
        payload = json.dumps({
            "model": self.model,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "system": SYSTEM_INSTRUCTION,
            "messages": [{"role": "user", "content": prompt}],
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data=payload,
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            method="POST",
        )
        t0 = time.monotonic()
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        raw = "".join(blk.get("text", "") for blk in data.get("content", []) if blk.get("type") == "text")
        code = extract_python_code(raw)
        usage = data.get("usage", {})
        pt = _read_usage_int(usage, "input_tokens")
        ct = _read_usage_int(usage, "output_tokens")
        self.last_meta = LLMCallMeta(
            provider="anthropic",
            model=self.model,
            prompt_sha256=sha256_text(prompt),
            response_sha256=sha256_text(raw),
            prompt_tokens=pt,
            completion_tokens=ct,
            total_tokens=pt + ct,
            latency_ms=latency_ms,
        )
        return code
