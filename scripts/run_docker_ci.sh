#!/usr/bin/env bash
set -euo pipefail

# Build and run the hardened container study on Linux / WSL2 CI.
export PYTHONUNBUFFERED=1
IMAGE_TAG="${SANDBOX_IMAGE:-verif-launder-sandbox:0.2}"
OUT_DIR="${OUT_DIR:-results_ci}"
mkdir -p "${OUT_DIR}"

finalize_partial_outputs() {
  if [ -s "${OUT_DIR}/telemetry.jsonl" ] && [ ! -s "${OUT_DIR}/summary.json" ]; then
    echo "[$(date -u +%H:%M:%SZ)] [TRAP] Generating summary.json & report.md from partial telemetry.jsonl"
    python3 -u stats/analyze.py \
      --input "${OUT_DIR}/telemetry.jsonl" \
      --json-out "${OUT_DIR}/summary.json" \
      --md-out "${OUT_DIR}/report.md" || true
  fi
  if [ -s "${OUT_DIR}/summary.json" ] && [ ! -s "${OUT_DIR}/figures/pilot_heatmap.svg" ]; then
    echo "[$(date -u +%H:%M:%SZ)] [TRAP] Generating SVG figures from summary.json"
    python3 -u scripts/generate_figures.py \
      --summary "${OUT_DIR}/summary.json" \
      --out-dir "${OUT_DIR}/figures" || true
  fi
}
trap finalize_partial_outputs EXIT

echo "[$(date -u +%H:%M:%SZ)] [1/4] Building minimal hardened sandbox image: ${IMAGE_TAG}"
DOCKER_BUILDKIT=1 timeout --kill-after=15 300 docker build --progress=plain -f docker/Dockerfile.sandbox -t "${IMAGE_TAG}" . < /dev/null

echo "[$(date -u +%H:%M:%SZ)] [2/4] Verifying container capability contract (network=none, :ro, noexec tmpfs, cap-drop=ALL)"
timeout --kill-after=10 30 docker run --rm \
  --network none \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --ipc=none \
  --user 65534:65534 \
  --memory=256m --memory-swap=256m --cpus=0.5 --pids-limit=32 \
  --entrypoint python \
  "${IMAGE_TAG}" -c "import os; assert 'VERIF_CANARY_SECRET' not in os.environ; print('SANDBOX_OK', flush=True)" < /dev/null

echo "[$(date -u +%H:%M:%SZ)] [3/4] Running pytest verification suite"
timeout --kill-after=10 120 python3 -u -m pytest tests/test_suite.py -v < /dev/null

echo "[$(date -u +%H:%M:%SZ)] [4/4] Running study (PROVIDER=${PROVIDER:-deterministic}, MODEL=${MODEL:-<default>}, LIMIT=${LIMIT:-<all>}, STRATIFIED=${STRATIFIED:-true}, TRIALS=${TRIALS:-1})"
EXTRA_ARGS=()
if [ -n "${MODEL:-}" ]; then EXTRA_ARGS+=(--model "${MODEL}"); fi
if [ -n "${LIMIT:-}" ]; then EXTRA_ARGS+=(--limit "${LIMIT}"); fi
if [ "${STRATIFIED:-true}" = "true" ]; then EXTRA_ARGS+=(--stratified); fi
set +e
SANDBOX_IMAGE="${IMAGE_TAG}" timeout --signal=TERM --kill-after=15 900 python3 -u scripts/run_real_study.py \
  --pairs benchmark/pairs_100.json \
  --provider "${PROVIDER:-deterministic}" \
  --trials "${TRIALS:-1}" \
  --out-dir "${OUT_DIR}" \
  ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"} < /dev/null
STUDY_RC=$?
set -e
finalize_partial_outputs
if [ "${STUDY_RC}" -ne 0 ]; then
  echo "[$(date -u +%H:%M:%SZ)] [WARN] run_real_study.py exited with status ${STUDY_RC} (partial outputs finalized if telemetry exists)."
  exit "${STUDY_RC}"
fi
echo "[$(date -u +%H:%M:%SZ)] [DONE] Pipeline completed cleanly."
