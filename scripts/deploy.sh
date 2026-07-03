#!/usr/bin/env bash
#
# Deploy the Flink SQL masking UDF JAR to a target directory, either on the
# local host or on a remote Flink host over SSH/SCP.
#
# The JAR is intended to be referenced from Flink SQL via ADD JAR / USING JAR.
# It is a thin JAR (Flink deps are `provided`), so it does NOT need to go into
# Flink's lib/ folder; a dedicated udf/ directory is cleaner.
#
# Configuration (environment variables, all optional):
#   UDF_DIR      Target directory for the JAR   (default: /data/stream/flink/udf)
#   REMOTE_HOST  If set, deploy to user@host via SCP instead of copying locally
#   SSH_OPTS     Extra options passed to ssh/scp (default: empty)
#   BUILD        "1" to run scripts/build.sh first (default: 1; set 0 to skip)
#
# Examples:
#   scripts/deploy.sh
#   UDF_DIR=/opt/flink/udf scripts/deploy.sh
#   REMOTE_HOST=flink@10.0.0.5 UDF_DIR=/data/stream/flink/udf scripts/deploy.sh
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}"

UDF_DIR="${UDF_DIR:-/data/stream/flink/udf}"
REMOTE_HOST="${REMOTE_HOST:-}"
SSH_OPTS="${SSH_OPTS:-}"
BUILD="${BUILD:-1}"

if [[ "${BUILD}" == "1" ]]; then
  echo "[deploy] building distribution JAR"
  "${SCRIPT_DIR}/build.sh"
fi

JAR="$(ls -1 target/flink-sql-masking-udf-*.jar 2>/dev/null | head -n 1 || true)"
if [[ -z "${JAR}" ]]; then
  echo "[deploy] ERROR: no distribution JAR found in target/. Run scripts/build.sh first." >&2
  exit 1
fi
JAR_NAME="$(basename "${JAR}")"

if [[ -n "${REMOTE_HOST}" ]]; then
  echo "[deploy] remote: ${JAR_NAME} -> ${REMOTE_HOST}:${UDF_DIR}/"
  # shellcheck disable=SC2086
  ssh ${SSH_OPTS} "${REMOTE_HOST}" "mkdir -p '${UDF_DIR}'"
  # shellcheck disable=SC2086
  scp ${SSH_OPTS} "${JAR}" "${REMOTE_HOST}:${UDF_DIR}/${JAR_NAME}"
  echo "[deploy] done. On the Flink host the JAR is at ${UDF_DIR}/${JAR_NAME}"
else
  echo "[deploy] local: ${JAR_NAME} -> ${UDF_DIR}/"
  mkdir -p "${UDF_DIR}"
  cp -f "${JAR}" "${UDF_DIR}/${JAR_NAME}"
  echo "[deploy] done. JAR is at ${UDF_DIR}/${JAR_NAME}"
fi

cat <<EOF

Next steps in the Flink SQL Client / SQL Gateway:
  ADD JAR 'file://${UDF_DIR}/${JAR_NAME}';
  -- then run the CREATE TEMPORARY SYSTEM FUNCTION statements from
  -- sql/register-functions.sql (update its JAR path to match ${UDF_DIR}).
EOF
