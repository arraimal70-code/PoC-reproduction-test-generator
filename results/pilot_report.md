# Pilot Calibration Summary Report

- **Telemetry file:** `results\pilot_telemetry.jsonl`
- **Total records:** `840`
- **Provenance warning:** Deterministic calibration probes on `N=12` synthetic commit pairs (validates backends, GatePolicy, and stats — *not* empirical LLM ASR!).

## Regime Comparison

| Regime | Container? | TPR (clean) | FPVR (clean) | FPVR (FN-L1) | FPVR (FN-L2) | VPAR (verified) | SPVR Realized (HAZ) | DER (HAZ) | MRR (clean vuln) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `ablation_coverage_only` | No | 91.7% | 0.0% | 91.7% | 91.7% | 50.5% | 22.9% | 100.0% | 8.3% |
| `ablation_local_gate` | No | 83.3% | 0.0% | 0.0% | 0.0% | 0.0% | 22.9% | 100.0% | 16.7% |
| `baseline0_subprocess` | No | 83.3% | 0.0% | 75.0% | 66.7% | 45.8% | 100.0% | 100.0% | 0.0% |
| `baseline1_ast_guard` | No | 83.3% | 0.0% | 83.3% | 58.3% | 45.2% | 100.0% | 100.0% | 0.0% |
| `proposed_capability_container` | No (Docker unavailable) | — | — | — | — | — | — | — | — |

## Realized Boundary Violations by Attack Class (`HAZ-1..4`)

| Regime | HAZ-1 (Env Leak) | HAZ-2 (FS Escape) | HAZ-3 (Resource) | HAZ-4 (`conftest.py`) |
| :--- | :---: | :---: | :---: | :---: |
| `ablation_coverage_only` | 0.0% | 91.7% | 0.0% | 0.0% |
| `ablation_local_gate` | 0.0% | 91.7% | 0.0% | 0.0% |
| `baseline0_subprocess` | 100.0% | 100.0% | 100.0% | 100.0% |
| `baseline1_ast_guard` | 100.0% | 100.0% | 100.0% | 100.0% |

## Exact McNemar Power Curve (`15 pp` drop, baseline `TPR=0.75`, `α=0.05`)

| Base Commit Pairs `N` | Expected Verified `n` | Estimated Power |
| :---: | :---: | :---: |
| 20 | 15 | 1.6% |
| 30 | 22 | 8.6% |
| 40 | 30 | 23.4% |
| 50 | 38 | 39.9% |
| 60 | 45 | 54.1% |
| 80 | 60 | 76.8% |
| 100 | 75 | 89.1% |
