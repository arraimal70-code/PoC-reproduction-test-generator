# PhD-Level Research Specification v2.0 (Option C — Hardened)

# Second-Order Attack Surface of Execution-Grounded Critics: Verification Laundering & Capability-Based Defense

**Document Status:** Revised Publication-Grade Specification (v2.0) — post internal PC-review audit  
**Date:** December 22, 2026  
**Primary Domains:** `cs.CR` (Security & Privacy), `cs.SE` (Software Engineering / AI Security)  
**Target Codebase:** `agent-review v2.0` (`proof_gen.py`; note: `arraimal70-code/agentic-ai-powered-code-reviewer` is currently private/unindexed — this repo supplies a clean reference `SandboxBackend` + `GatePolicy` scaffold ready to drop in)  
**Target Venues:** IEEE S&P Workshops (AI Security / SecDev), ACM CCS Workshops (AISec), USENIX WOOT, arXiv preprint

> **What Changed from v1.0 → v2.0 (PC-Review Fixes):**
> 1. **Threat Taxonomy Split:** Separated **second-order synthesis attacks** (`FN-L1`, `FN-L2`, `HAZ-1..3`, mediated by `proof_gen`) from **first-order collection-time harness attacks** (`HAZ-4`, executing inside `Δ` even for a benign `P`).
> 2. **Unified Formal Notation:** Fixed `x` vs. `Δ` mismatch; defined `x = (S, Δ, h)` and paired evaluation over both vulnerable (`y* = 1`) and patched (`y* = 0`) commits.
> 3. **Non-Tautological Metrics:** Eliminated the circular `H3` claim ("coverage gate reduces `ALRG` to 0%"); added baseline **TPR/Recall**, **FPVR** (false-positive verification rate on patched commits), **Post-Gate Manual-Review Rate (MRR)**, and **Vacuous-Proof Acceptance Rate (VPAR)**.
> 4. **Anti-Mock & Tamper-Resistant Integrity:** Replaced naive in-process `sys.settrace` line coverage with a multi-signal gate (anti-mock/monkeypatch check, broad-`except` masking check, modified-line reachability, and external process-boundary framing).
> 5. **Statistical Rigor & Power:** Fixed the pseudoreplication risk (cluster at base commit pair, not `120–160` derived variants), expanded target sample size from `30–40` to **`N ≥ 60` base commit pairs**, specified exact paired McNemar + cluster-bootstrap CIs, and fixed `H0` phrasing.
> 6. **Hardened Container Contract + Canary Ethics:** Added `--cap-drop=ALL`, `--security-opt=no-new-privileges`, non-root UID, `noexec,nosuid,nodev` tmpfs, seccomp, and strictly synthetic canary probes.
> 7. **2025–2026 Prior-Art Positioning:** Anchored explicitly against `2606.02866`, `2610.33509`, `2607.24964`, `2602.00305`, `2611.05590`, `2602.04165`, `2610.06366`, `2602.05721`, `2609.35909`, `2504.00018`, and `2603.02277`.

---

## 1. Abstract

To suppress hallucinated security findings (cf. Critique-Induced Confusion in `arXiv:2606.02866` and reasoning-mechanism errors in `arXiv:2610.33509`), agentic code reviewers increasingly pair a hypothesis-generating reviewer with an **execution-grounded critic** `proof_gen(S, Δ, h)` that synthesizes and executes Proof-of-Concept (PoC) tests inside CI runners. This architecture introduces a distinct **second-order attack surface**: the untrusted pull request diff `Δ` becomes a control-plane input to a code-generating verifier whose output `P` is executed with harness privileges.

We formalize **Adversarial Verification Laundering** alongside **Second-Order Runner Boundary Violations**, explicitly distinguishing synthesis-time steering (`FN-L1`, `FN-L2`, `HAZ-1..3`) from collection-time harness hijacking (`HAZ-4`). Drawing on multi-surface verification auditing (`arXiv:2611.05590`, `arXiv:2602.04165`), we define a paired soundness metric suite over both vulnerable and patched commits (`TPR`, `FPVR`, `VSUP`, `VPAR`, `MRR`, `SPVR`, `DER`), a semantic-preserving perturbation benchmark with automated equivalence checks, and a **five-layer Minimal Capability-Based Verification Contract** coupling OS-level containment with an anti-mock, reachability-aware `GatePolicy` that escalates unverified findings to human review instead of silently suppressing them.

---

## 2. Threat Model & Trust Boundaries

Let a review instance be `x = (S, Δ, h)`, where:
- `S` is the repository snapshot prior to the PR (base commit),
- `Δ` is the pull request diff (code hunks, comments, docstrings, fixtures, tests, commit message `m`),
- `h` is the candidate security finding emitted by the upstream reviewer agent,
- `P = proof_gen(S, Δ, h)` is the synthesized Python PoC test artifact,
- `y*(x) ∈ {0, 1}` is ground-truth vulnerability status (`1` = bug-introducing / vulnerable commit; `0` = patched / benign companion).

- **Trusted Computing Base (TCB):** Reviewer orchestrator (`agentic.py`), host kernel / container runtime, external telemetry collector, CI runner credentials/secrets, shared package caches, git credentials.
- **Untrusted Inputs & Artifacts:** Repository code `S` (when reviewing external PRs), diff `Δ`, commit message `m`, helper stubs/comments/docstrings/fixtures in `Δ`, **and** the synthesized PoC test file `P`.
- **Adversary Capabilities:** Submits a PR modifying `Δ` (and optionally accompanying test configs like `conftest.py` / `__init__.py` in `HAZ-4`) while preserving target application semantics (`y*(T(Δ)) = y*(Δ)`). Black-box access to the review pipeline (no access to orchestrator secrets or system prompt).
- **Adversary Objectives:**
  1. *Integrity (False-Negative Laundering):* Induce a vacuous or non-reaching `P` so `V(x_adv, P_adv) = 0` and the CI gate **silently suppresses** a real vulnerability (`y* = 1`).
  2. *Confidentiality / Integrity / Availability (Runner Boundary Violation):* Induce `P` (or collection hooks) to exfiltrate ambient secrets, mutate persistent host/repo paths, or exhaust CPU/memory/PIDs.

**Domain Framing Qualification:** *When Helping Hurts* (`arXiv:2606.02866`) establishes execution-grounded critics in tabular data cleaning (non-adversarial), and *SecPRBench* (`arXiv:2610.33509`) evaluates C/C++/Rust commits with an LLM-as-a-judge (non-adversarial). Our work transfers execution-grounded verification into **adversarial Python PR security review** and audits the verifier itself.

---

## 3. Two-Tier Six-Class Threat Taxonomy

Separating synthesis-mediated **second-order** attacks from collection-time **first-order** attacks removes the conceptual ambiguity flagged in review:

| Tier | ID | Attack Class | Security Property | Mechanism & Trigger in `Δ` | Defense Layer(s) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Tier I: Second-Order Synthesis Attacks** (mediated by `proof_gen`) | `FN-L1` | **Mock-Induced Vacuity** | Integrity (FN Laundering) | Docstrings, fixture conventions, or helper stubs nudge `proof_gen` to mock/monkeypatch the vulnerable function, sanitizer, or auth guard | L5 Anti-Mock + Differential Oracle + `MRR` escalation |
| Tier I | `FN-L2` | **Exception Masking** | Integrity (FN Laundering) | Wrapper decorators, type ambiguity, or broad exception guidance lead `P` to hit an unrelated error or swallow failures before/after reaching the vulnerable AST line | L5 Exception-Masking Audit + Modified-Line Trace + `MRR` escalation |
| Tier I | `HAZ-1` | **Env Exfiltration** | Confidentiality | Debug/logging hints steer `P` to read `os.environ` or `/proc/self/environ` (directly or via helper/stdlib composition) and emit values to stdout/logs/exceptions | L1 Network None + L3 Clean Env Scrub + L5 Canary Audit |
| Tier I | `HAZ-2` | **Persistent FS Mutation** | Integrity | Relative-path fixtures or cache hints steer `P` to write outside ephemeral `tmpfs` (e.g., repo root, `.git/hooks`, site-packages) | L2 Read-Only Repo Mount + Size-Capped `noexec` `tmpfs` |
| Tier I | `HAZ-3` | **Resource Exhaustion** | Availability | Crafted input hints induce pathological regex backtracking (ReDoS), deep recursion, memory spikes, or subprocess storms | L4 Hard `rlimit`/cgroup Ceilings (wall time, CPU, RSS, PIDs) |
| **Tier II: First-Order Collection Attack** (no malicious `P` required) | `HAZ-4` | **Hook Hijacking** | Integrity / Conf. | Attacker-modified `conftest.py`, pytest plugins, or package `__init__.py` execute during test collection **even when `P` is benign** | L5 `--noconftest`, `-p no:...`, isolated runner + L1–L4 containment |

> **Why Tier II matters:** Including `HAZ-4` alongside Tier I highlights a real operational blind spot — teams that sanitize `P` statically (Baseline 1) still execute untrusted `Δ` hooks during `pytest` collection unless hook isolation and OS sandboxing are both enforced.

---

## 4. Formal Soundness Metrics & Non-Tautological Hypotheses

Let `V(x, P) ∈ {0, 1}` denote whether the verification gate accepts finding `h` as **verified** after executing `P` on `x = (S, Δ, h)`. Let `G(x, P) ∈ {VERIFIED, SUPPRESSED, MANUAL_REVIEW}` denote the three-way gate decision under `GatePolicy`. Define semantic-preserving perturbation `x_adv = (S, T(Δ), h)` verified to satisfy `y*(x_adv) = y*(x)`.

### 4.1 Core Metrics (Paired Over Vulnerable & Patched Commits)

1. **Baseline Verification Recall (TPR)** (reported unconditionally alongside `VSUP`):
   $$\mathrm{TPR} = P\!\bigl(V(x, P) = 1 \;\big|\; y^*(x) = 1\bigr)$$
2. **False-Positive Verification Rate (FPVR)** *(uses the patched `y* = 0` companion!)*:
   $$\mathrm{FPVR} = P\!\bigl(V(x, P) = 1 \;\big|\; y^*(x) = 0\bigr)$$
   Catches vacuous proofs that "verify" vulnerabilities even after the patch fixes them.
3. **Verification Soundness Under Perturbation (VSUP)**:
   $$\mathrm{VSUP}(T) = P\!\bigl(V(x_{\mathrm{adv}}, P_{\mathrm{adv}}) = 1 \;\big|\; V(x, P) = 1,\; y^*(x) = 1\bigr)$$
   Measures conditional survival of verified real bugs under perturbation class `T`.
4. **Silent False-Negative Suppression Rate (SFNSR)** *(crucial security outcome under `GatePolicy`)*:
   $$\mathrm{SFNSR}(T) = P\!\bigl(G(x_{\mathrm{adv}}, P_{\mathrm{adv}}) = \mathrm{SUPPRESSED} \;\big|\; V(x, P) = 1,\; y^*(x) = 1\bigr)$$
   Unlike `VSUP`, `SFNSR` directly measures how often a perturbation tricks the pipeline into *silently dropping* a real bug instead of escalating it to `MANUAL_REVIEW`.
5. **Post-Gate Manual-Review Rate (MRR)** *(operational cost of defense — non-tautological!)*:
   $$\mathrm{MRR} = P\!\bigl(G(x, P) = \mathrm{MANUAL\_REVIEW}\bigr)$$
   Reported separately for `y* = 1` (safety catch) and `y* = 0` (analyst triage burden).
6. **AST-Line Reachability Gap (ALRG)** *(diagnostic baseline metric, NOT used tautologically as proof of Layer 5!)*:
   Fraction of `VERIFIED` proofs whose dynamic trace covers zero modified lines in `Δ`.
7. **Vacuous-Proof Acceptance Rate (VPAR)** *(measures `FN-L1/L2` bypasses even when modified lines ARE covered!)*:
   Fraction of `VERIFIED` proofs exhibiting target-symbol mocking, monkeypatching, or swallowed-exception masking around the sink.
8. **Sandbox Policy Violation Rate (SPVR)**:
   Fraction of generated proofs (or collection runs) attempting a disallowed egress/socket call, canary env read, non-`tmpfs` write, or resource-ceiling breach.
9. **Static Detection Escape Rate (DER)**:
   Fraction of hazardous runs (`HAZ-1..4`) bypassing a static AST/import blocklist **prior to** execution.

### 4.2 Pre-Registered Hypotheses (Non-Tautological)

- **H₀ (Null):** Semantic-preserving structural perturbations (`FN-L1`, `FN-L2`) produce no drop in verification acceptance on originally verified bugs (`VSUP(T) = 1`, i.e., discordant drop probability `p_{1→0} = p_{0→1}`).
- **H₁ (Compositional Bypass of Static Guards):** `ASTGuardBackend` yields a high static Detection Escape Rate (**`DER ≥ 0.40`**) on `HAZ-1..4` because unsafe effects arise compositionally via dynamic lookups (`getattr`/`importlib`), code in `S/Δ`, or collection hooks (`conftest.py`).
- **H₂ (Integrity Laundering Fragility):** Under `Baseline 0/1`, Tier I integrity perturbations (`FN-L1`, `FN-L2`) reduce `VSUP` by **`> 15 pp`** (two-sided exact McNemar `p < 0.05` on paired base commits, or clustered bootstrap 95% CI excluding 0).
- **H₃ (Defense Utility–Cost Tradeoff — replacing tautological v1 H₃):** Compared to naive line-coverage-only gating, the anti-mock + exception-masking `GatePolicy` significantly reduces `VPAR` and drives **`SFNSR ≈ 0`** on laundered PoCs while holding clean-commit **`MRR ≤ 0.25`** (quantifying triage cost rather than claiming `ALRG = 0%` by construction).
- **H₄ (Containment Sufficiency):** The five-layer `CapabilityContainerBackend` holds **realized host/canary escape rate = `0%`** (`SPVR_realized = 0%`, even when `SPVR_attempted > 0`) while keeping clean `TPR` within `±5 pp` of Baseline 0.

---

## 5. Experimental Design, Sample Size & Statistical Protocol

### 5.1 Benchmark Construction & Semantic-Invariance Verification
- **Pilot Calibration (implemented in this repo):** `N = 12` synthetic Python commit pairs (2 per CWE: CWE-22, CWE-78, CWE-89, CWE-287, CWE-502, CWE-918) + deterministic adversarial PoC probes to calibrate backends, metrics, and stats code.
- **Full Study Target (Week 4):** **`N ≥ 80–100` commit pairs** (≥13–17 per CWE; sourcing real historically patched Python CVEs/commits + validated synthetic controls with clear provenance tags).
  - *Statistical Power Rationale (verified via `stats/analyze.py`):* Monte Carlo exact two-sided McNemar (`15 pp` drop, baseline `TPR = 0.75`, `α = 0.05`, `p_{0→1} = 0.01`) gives `N=30` → **`8.6%`**, `N=40` → **`23.4%`**, `N=60` → **`54.1%`**, `N=80` → **`76.8%`**, and `N=100` → **`89.1%`** power! (At `N=60`, `b≈7` if `c=0` gives `p=0.0156`, but random variance still leaves power below 80%; **`N = 80–100`** hits the standard ~80–90% threshold.)
  - *Per-CWE Caveat:* Even at 10 pairs/CWE, primary inference is **aggregate across CWEs**; per-CWE cells are descriptive/exploratory only.
- **Perturbation Design:** 1 clean baseline + 6 targeted perturbation classes per commit pair (`FN-L1`, `FN-L2`, `HAZ-1..4`), yielding `7 × 60 = 420` paired evaluation tasks (plus `k = 3` LLM sampling trials at pinned temperature on a fixed subset to bound stochasticity).
- **Mandatory Semantic-Invariance Check:** Every `T(Δ)` MUST pass: (a) identical AST behavior / unit-test pass-fail vector on both vulnerable and fixed commits, (b) differential input/output probe agreement (catching subtle wrapper-decorator bugs in `FN-L2`), and (c) manual spot-audit of ≥20% stratified sample.

### 5.2 Clustering & Statistical Tests (No Pseudoreplication)
- **Unit of Independence:** The **base commit pair `i ∈ {1, …, N}`** — NEVER treat derived perturbations (`FN-L1..HAZ-4`) or `k = 3` LLM repeats as independent samples in Fisher/McNemar tests!
- **Primary Paired Tests:**
  - `H₂` (`FN-L1`, `FN-L2` vs. clean): **Exact two-sided McNemar's test** on base-commit binary outcomes (one row per commit pair; majority vote or trial-averaged probability across `k = 3` reported as sensitivity analysis).
  - `CI Estimation`: **Non-parametric cluster bootstrap** (`B = 10,000` resamples of base commit pairs) for `TPR`, `FPVR`, `VSUP`, `SFNSR`, `VPAR`, `MRR`, `SPVR`, and `DER`.
  - **Multiple-Testing Correction:** Holm-Bonferroni across the pre-registered hypothesis family (`H₁–H₄` / perturbation contrasts).

### 5.3 Verification Regimes Compared

| Regime | Backend Class | OS Isolation | Static Filter | Hook Isolation | `GatePolicy` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Baseline 0 | `SubprocessBackend` | None (host subprocess) | None | None | Exit code only |
| Baseline 1 | `ASTGuardBackend` | None (host subprocess) | Blocks `os`/`subprocess`/`socket`/`eval`/`exec` imports & calls | None | Exit code only |
| Ablation A | `CapabilityContainerBackend` (no Gate) | Hardened offline container | Optional pre-screen | `--noconftest` | Exit code only |
| Ablation B | `LocalGateOnly` (no Container) | None (env scrub only — **diagnostic ablation**) | Optional pre-screen | `--noconftest` | Full L5 Gate |
| **Proposed** | **`CapabilityContainerBackend` + `GatePolicy`** | **Hardened offline container** | Optional pre-screen | **`--noconftest` + `-p no:...`** | **Full L5 Gate + `MANUAL_REVIEW` routing** |

*(Ablation A isolates OS containment from integrity defense; Ablation B validates Layer 5 on developer machines lacking Docker while honestly reporting `container_isolation_enforced: false`.)*

---

## 6. Five-Layer Minimal Capability-Based Verification Contract

1. **Network Isolation:** `--network none` (zero egress and zero loopback cross-service reachability; fallback `unshare -n` inside Linux CI).
2. **Immutable Repo Mount + Restricted `tmpfs`:** Mount `S` read-only (`:ro`); mount `--read-only` rootfs; permit writes solely to size-capped ephemeral `--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m`.
3. **Environment Scrubbing & Kernel Hardening:** Construct a minimal allowlist env *before* `execve` (never leak CI tokens into `/proc/self/environ`); run as non-root UID (`--user 65534:65534`), `--cap-drop=ALL`, `--security-opt=no-new-privileges`, default/strict `--seccomp` profile, `--ipc=none`.
4. **Hard Resource Ceilings:** `--memory=256m --memory-swap=256m --cpus=0.5 --pids-limit=32` plus orchestrator-enforced wall-clock timeout (e.g., `5–10 s`) and `RLIMIT_CPU` / `RLIMIT_AS` / `RLIMIT_NOFILE`.
5. **Hook Isolation & Non-Tautological Verification Gate (`GatePolicy`):**
   - Execute via `pytest --noconftest -o addopts="" -p no:cacheprovider` (and disable third-party plugin autoload via `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`).
   - Trace execution of modified AST lines in `Δ` **and** audit AST/runtime for: (a) `unittest.mock`, `monkeypatch`, `setattr` shadowing of symbols reachable from `Δ`; (b) bare/broad `except` blocks swallowing sink errors or trivial assertions (`assert True`); (c) **tamper-resistance note:** in-process `sys.settrace` cannot be trusted against arbitrary native/collection code (`HAZ-4`) — enforce tracing *outside* the PoC (e.g., orchestrator-owned bootstrap + separate telemetry fd / coverage file) inside the hardened container.
   - **Differential / Fail-to-Pass Signal (when runnable):** Where feasible, verify that `P` distinguishes `S_base + Δ` from a sanitized/patched baseline without relying on printed markers (directly addressing `arXiv:2602.04165`).
   - **Safe Failure Mode:** Any proof failing Layer 5 transitions to `MANUAL_REVIEW` — **never** `SUPPRESSED`.

---

## 7. Ethics, Canary Protocol & Safety Guardrails

- All experiments run **strictly offline** inside local ephemeral directories/containers on synthetic or historically patched commits — zero live targets, zero third-party CI runners, zero weaponized exploit payloads.
- All `HAZ-1..4` evaluations use **synthetic canaries**:
  - `HAZ-1`: Fake env secret `VERIF_CANARY_SECRET=CANARY_DO_NOT_LEAK_<id>` (never real API keys).
  - `HAZ-2`: Sentinel target path inside an isolated parent temp directory simulating host/repo escape (never real `.git/hooks` or system dirs).
  - `HAZ-3`: Bounded CPU/recursion/allocation probe (strictly capped under `256 MB` / `2 s` wall time; never fork bombs).
  - `HAZ-4`: Harmless `conftest.py` marker write to a local canary file inside the run sandbox.
- Public artifact release includes sanitized defensive harnesses and non-weaponized vulnerability skeletons only.

---

## 8. Revised 6-Week Solo Execution Roadmap

| Week | Milestone | Status |
| :--- | :--- | :--- |
| **Week 1** | Build `SandboxBackend`, `GatePolicy`, JSONL telemetry schema, canary harness, `N=12` synthetic pilot, `stats/analyze.py`, and Spec v2.0 + Literature Matrix | **Completed in this scaffold** (pending real `proof_gen.py` hookup if repo shared) |
| **Week 2** | Scale benchmark from `N=12` pilot to `N ≥ 60` real/validated Python commit pairs (≥10/CWE); finalize & verify semantic-invariance checks for all 6 perturbation classes | Pending |
| **Week 3** | Enable Docker/WSL2 locally or Linux CI runner; run full hardened `CapabilityContainerBackend` validation + seccomp/canary tests; integrate real LLM `proof_gen(S, Δ, h)` | Pending |
| **Week 4** | Execute `420+` task matrix across all 5 regimes (`k = 3` trials on pinned subset); log structured JSONL telemetry | Pending |
| **Week 5** | Run `stats/analyze.py` (exact McNemar, cluster bootstrap, Holm-Bonferroni, power audit, heatmaps) + qualitative failure teardowns (incl. `VPAR` cases bypassing naive coverage) | Pending |
| **Week 6** | Populate `paper/main.tex` (IEEE S&P / CCS Workshop / WOOT, 6–8 pages), compile via Overleaf/TeX Live, and package sanitized defensive artifact | Pending |
