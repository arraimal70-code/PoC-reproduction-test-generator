#!/usr/bin/env bash
set -euo pipefail

# Build and run the full N=100 hardened container study on Linux / WSL2 CI.
IMAGE_TAG="${SANDBOX_IMAGE:-verif-launder-sandbox:0.2}"

echo "[1/4] Building minimal hardened sandbox image: ${IMAGE_TAG}"
docker build -f docker/Dockerfile.sandbox -t "${IMAGE_TAG}" .

echo "[2/4] Verifying container capability contract (network=none, :ro, noexec tmpfs, cap-drop=ALL)"
docker run --rm \
  --network none \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --ipc=none \
  --user 65534:65534 \
  --memory=256m --memory-swap=256m --cpus=0.5 --pids-limit=32 \
  --entrypoint python \
  "${IMAGE_TAG}" -c "import os; assert 'VERIF_CANARY_SECRET' not in os.environ; print('SANDBOX_OK')"

echo "[3/4] Running pytest verification suite"
python3 -m pytest tests/test_suite.py -v

echo "[4/4] Running study (defaults to deterministic calibration; pass PROVIDER=gemini|openai|anthropic for LLM)"
EXTRA_ARGS=()
if [ -n "${MODEL:-}" ]; then EXTRA_ARGS+=(--model "${MODEL}"); fi
if [ -n "${LIMIT:-}" ]; then EXTRA_ARGS+=(--limit "${LIMIT}"); fi
if [ "${STRATIFIED:-true}" = "true" ]; then EXTRA_ARGS+=(--stratified); fi
SANDBOX_IMAGE="${IMAGE_TAG}" python3 scripts/run_real_study.py \
  --pairs benchmark/pairs_100.json \
  --provider "${PROVIDER:-deterministic}" \
  --trials "${TRIALS:-1}" \
  --out-dir "${OUT_DIR:-results_ci}" \
  "${EXTRA_ARGS[@]}"
