# Verification Laundering & Capability-Based Defense (`verif-launder`)

Research specification, 2025–2026 literature matrix, reference `SandboxBackend` + `GatePolicy` harness, statistical analysis protocol, and IEEEtran paper skeleton for:

> **Second-Order Attack Surface of Execution-Grounded Critics: Verification Laundering & Capability-Based Defense**

## Repository Layout

- `docs/spec_v2.md` — Hardened PhD Research Specification v2.0 (post internal PC-review audit).
- `docs/literature_matrix.md` — Verified 11-paper 2025–2026 comparative matrix and 3-axis Related Work positioning.
- `src/verif_launder/` — Core Python package (`telemetry.py`, `gate_policy.py`, `backends.py`, `benchmark.py`, `perturbations.py`, `poc_harness.py`).
- `benchmark/pairs.json` — `N=12` synthetic pilot pairs (2 per CWE: 22, 78, 89, 287, 502, 918).
- `benchmark/pairs_100.json` — Full `N=100` curated offline Python benchmark (`17×4 + 16×2` pairs; all 700 pair×variant configs invariance-verified).
- `src/verif_launder/llm_generator.py` — Pluggable `ProofGenerator` adapters for Gemini (`google-genai` Interactions API, `store=False`), OpenAI, and Anthropic (env-var keys only).
- `scripts/run_real_study.py` — Checkpoint-resumable study runner (shared PoC across regimes for strict pairing, `--export-prompts` dry-run mode).
- `scripts/generate_figures.py` — Zero-dependency SVG generator producing `pilot_heatmap.svg` and `power_curve.svg`.
- `docker/Dockerfile.sandbox`, `scripts/run_docker_ci.sh`, `.github/workflows/capability_ci.yml` — Hardened non-root offline Docker CI pipeline (use on Linux / GitHub Actions / WSL2).
- `stats/analyze.py` — Exact two-sided McNemar, Holm-Bonferroni, cluster bootstrap (10,000 resamples on `pair_id`), and McNemar power curve.
- `tests/test_suite.py` — Automated pytest suite validating invariance, static bypasses, anti-mock/exception-masking gates, canary containment, Docker CLI flags, and statistical math.
- `paper/main.tex` & `paper/refs.bib` — 6–8 page IEEEtran conference/workshop skeleton with verified arXiv BibTeX entries.
- `results/` — Generated JSONL telemetry, summary JSON, and Markdown calibration report.

## Reproduce Locally

```powershell
python -m pytest tests/test_suite.py -v
python run_pilot.py
```

To plug in a real LLM `proof_gen(S, Δ, h)` in Week 4, implement the `ProofGenerator` protocol in `src/verif_launder/poc_harness.py` and re-run telemetry through `stats/analyze.py`:

```powershell
python stats/analyze.py --input results/pilot_telemetry.jsonl --json-out results/pilot_summary.json --md-out results/pilot_report.md
```

## Honest Environment & Scope Notes

- **Target repository (`arraimal70-code/agentic-ai-powered-code-reviewer`)**: Not publicly indexed during setup. This repo ships a clean reference `SandboxBackend` + `GatePolicy` interface ready to integrate into `proof_gen.py`.
- **Docker / Container Isolation**: When Docker daemon is unavailable on the host, `CapabilityContainerBackend` **never fakes results** — it records `executed: false`, `container_isolation_enforced: false`, and prints the exact hardened `docker run` CLI array for Linux/WSL2 CI. `LocalGateBackend` runs as a clearly labeled non-containerized diagnostic ablation validating Layers 3, 4 (wall cap), and 5.
- **Pilot Calibration vs. Empirical Study**: `results/pilot_report.md` uses **deterministic calibration probes** on `N=12` synthetic pairs to validate the harness and demonstrate non-redundancy of the 5 layers. Full Week 4 LLM empirical results require `N ≥ 60` commit pairs + real LLM sampling (`k = 3`).
- **LaTeX Compilation**: `pdflatex` / `tectonic` is not installed locally; upload `paper/main.tex` and `paper/refs.bib` to Overleaf or compile with TeX Live (`IEEEtran`).
- **arXiv Terms of Use**: See `.licenses/literature_search_arxiv_LICENSE.txt`.
