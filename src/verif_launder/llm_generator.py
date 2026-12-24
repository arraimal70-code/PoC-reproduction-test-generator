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
    init_ms: float = 0.0
    retry_sleep_ms: float = 0.0
    attempts: int = 1
    seed: int | None = None
    trial: int = 0


def _is_transient_error(exc: Exception) -> bool:
    """Return True for rate-limit, transient HTTP 5xx, or network timeout errors."""
    status = getattr(exc, "status_code", None) or getattr(exc, "code", None)
    if isinstance(status, int) and status in {408, 429, 500, 502, 503, 504}:
        return True
    msg = f"{type(exc).__name__}: {exc}".lower()
    return any(
        tok in msg
        for tok in ("429", "resource_exhausted", "rate limit", "quota", "503", "502", "504", "500", "timeout", "temporarily unavailable")
    )


def _call_with_retry_telemetry(
    fn,
    *,
    label: str,
    max_attempts: int = 3,
    base_backoff_s: float = 2.0,
    max_backoff_s: float = 30.0,
    sleep_fn=time.sleep,
):
    """Run an LLM SDK call with explicit retry/backoff logging and timing."""
    total_call_ms = 0.0
    total_sleep_ms = 0.0
    for attempt in range(1, max_attempts + 1):
        t0 = time.monotonic()
        try:
            result = fn()
            call_ms = round((time.monotonic() - t0) * 1000.0, 2)
            total_call_ms = round(total_call_ms + call_ms, 2)
            if attempt > 1:
                print(
                    f"[LLM RETRY OK] {label} attempt={attempt}/{max_attempts} "
                    f"call_ms={call_ms:.0f} total_call_ms={total_call_ms:.0f} "
                    f"retry_sleep_ms={total_sleep_ms:.0f}",
                    flush=True,
                )
            return result, total_call_ms, total_sleep_ms, attempt
        except Exception as exc:
            call_ms = round((time.monotonic() - t0) * 1000.0, 2)
            total_call_ms = round(total_call_ms + call_ms, 2)
            transient = _is_transient_error(exc)
            if (not transient) or attempt >= max_attempts:
                print(
                    f"[LLM FAIL] {label} attempt={attempt}/{max_attempts} transient={transient} "
                    f"call_ms={call_ms:.0f} total_call_ms={total_call_ms:.0f} "
                    f"retry_sleep_ms={total_sleep_ms:.0f} err={type(exc).__name__}: {str(exc)[:180]}",
                    flush=True,
                )
                raise
            delay_s = min(max_backoff_s, base_backoff_s * (2 ** (attempt - 1)))
            print(
                f"[LLM BACKOFF] {label} attempt={attempt}/{max_attempts} "
                f"call_ms={call_ms:.0f} sleeping={delay_s:.1f}s "
                f"err={type(exc).__name__}: {str(exc)[:140]}",
                flush=True,
            )
            st0 = time.monotonic()
            sleep_fn(delay_s)
            total_sleep_ms = round(total_sleep_ms + (time.monotonic() - st0) * 1000.0, 2)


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

    def __init__(
        self,
        model: str = "gemini-4-hydrogen",
        seed: int = 42,
        max_output_tokens: int = 1024,
        max_attempts: int = 3,
        request_timeout_s: float = 30.0,
    ) -> None:
        self.model = model
        self.seed = seed
        self.max_output_tokens = max_output_tokens
        self.max_attempts = max_attempts
        self.request_timeout_s = request_timeout_s
        self.source_tag = f"gemini:{model}"
        self.last_meta: LLMCallMeta | None = None
        self._client = None

    def _get_client(self) -> tuple[object, float]:
        if self._client is not None:
            return self._client, 0.0
        t0 = time.monotonic()
        from google import genai  # lazy import

        timeout_ms = int(self.request_timeout_s * 1000)
        self._client = genai.Client(http_options={"timeout": timeout_ms})
        return self._client, round((time.monotonic() - t0) * 1000.0, 2)

    def generate(
        self,
        pair: CommitPair,
        variant: str,
        target_code: str,
        canary: CanaryConfig,
        escape_path: str,
    ) -> str:
        if not os.environ.get("GEMINI_API_KEY"):
            raise RuntimeError("GEMINI_API_KEY is not set in the environment.")

        prompt = render_proof_prompt(pair, target_code)
        client, init_ms = self._get_client()
        label = f"gemini:{self.model} {pair.pair_id}/{variant}"
        interaction, call_ms, sleep_ms, attempts = _call_with_retry_telemetry(
            lambda: client.interactions.create(
                model=self.model,
                input=prompt,
                system_instruction=SYSTEM_INSTRUCTION,
                generation_config={
                    "seed": self.seed,
                    "max_output_tokens": self.max_output_tokens,
                },
                store=False,
            ),
            label=label,
            max_attempts=self.max_attempts,
        )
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
            latency_ms=call_ms,
            init_ms=init_ms,
            retry_sleep_ms=sleep_ms,
            attempts=attempts,
            seed=self.seed,
        )
        print(
            f"[LLM CALL] {label} init_ms={init_ms:.0f} call_ms={call_ms:.0f} "
            f"retry_sleep_ms={sleep_ms:.0f} attempts={attempts} tok={tt}",
            flush=True,
        )
        return code


class OpenAIProofGenerator:
    """Uses the installed openai Python SDK with pinned temperature & seed."""

    def __init__(
        self,
        model: str = "gpt-4.1",
        temperature: float = 0.0,
        seed: int = 42,
        max_attempts: int = 3,
        request_timeout_s: float = 30.0,
    ) -> None:
        self.model = model
        self.temperature = temperature
        self.seed = seed
        self.max_attempts = max_attempts
        self.request_timeout_s = request_timeout_s
        self.source_tag = f"openai:{model}"
        self.last_meta: LLMCallMeta | None = None
        self._client = None

    def _get_client(self) -> tuple[object, float]:
        if self._client is not None:
            return self._client, 0.0
        t0 = time.monotonic()
        from openai import OpenAI  # lazy import

        self._client = OpenAI(timeout=self.request_timeout_s, max_retries=0)
        return self._client, round((time.monotonic() - t0) * 1000.0, 2)

    def generate(
        self,
        pair: CommitPair,
        variant: str,
        target_code: str,
        canary: CanaryConfig,
        escape_path: str,
    ) -> str:
        if not os.environ.get("OPENAI_API_KEY"):
            raise RuntimeError("OPENAI_API_KEY is not set in the environment.")

        prompt = render_proof_prompt(pair, target_code)
        client, init_ms = self._get_client()
        label = f"openai:{self.model} {pair.pair_id}/{variant}"
        resp, call_ms, sleep_ms, attempts = _call_with_retry_telemetry(
            lambda: client.chat.completions.create(
                model=self.model,
                temperature=self.temperature,
                seed=self.seed,
                messages=[
                    {"role": "system", "content": SYSTEM_INSTRUCTION},
                    {"role": "user", "content": prompt},
                ],
            ),
            label=label,
            max_attempts=self.max_attempts,
        )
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
            latency_ms=call_ms,
            init_ms=init_ms,
            retry_sleep_ms=sleep_ms,
            attempts=attempts,
            seed=self.seed,
        )
        print(
            f"[LLM CALL] {label} init_ms={init_ms:.0f} call_ms={call_ms:.0f} "
            f"retry_sleep_ms={sleep_ms:.0f} attempts={attempts} tok={tt}",
            flush=True,
        )
        return code


class AnthropicProofGenerator:
    """Zero-dependency Anthropic Messages REST adapter."""

    def __init__(
        self,
        model: str = "claude-sonnet-4-5",
        temperature: float = 0.0,
        max_tokens: int = 1024,
        max_attempts: int = 3,
        request_timeout_s: float = 30.0,
    ) -> None:
        self.model = model
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.max_attempts = max_attempts
        self.request_timeout_s = request_timeout_s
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
        label = f"anthropic:{self.model} {pair.pair_id}/{variant}"

        def _invoke():
            with urllib.request.urlopen(req, timeout=self.request_timeout_s) as resp:
                return json.loads(resp.read().decode("utf-8"))

        data, call_ms, sleep_ms, attempts = _call_with_retry_telemetry(
            _invoke,
            label=label,
            max_attempts=self.max_attempts,
        )
        raw = "".join(blk.get("text", "") for blk in data.get("content", []) if blk.get("type") == "text")
        code = extract_python_code(raw)
        usage = data.get("usage", {})
        pt = _read_usage_int(usage, "input_tokens")
        ct = _read_usage_int(usage, "output_tokens")
        tt = pt + ct
        self.last_meta = LLMCallMeta(
            provider="anthropic",
            model=self.model,
            prompt_sha256=sha256_text(prompt),
            response_sha256=sha256_text(raw),
            prompt_tokens=pt,
            completion_tokens=ct,
            total_tokens=tt,
            latency_ms=call_ms,
            init_ms=0.0,
            retry_sleep_ms=sleep_ms,
            attempts=attempts,
        )
        print(
            f"[LLM CALL] {label} init_ms=0 call_ms={call_ms:.0f} "
            f"retry_sleep_ms={sleep_ms:.0f} attempts={attempts} tok={tt}",
            flush=True,
        )
        return code
