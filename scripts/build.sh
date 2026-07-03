#!/usr/bin/env bash
#
# Build the Flink SQL masking UDF distribution JAR.
# Produces: target/flink-sql-masking-udf-<version>.jar
#
# Usage:
#   scripts/build.sh            # clean verify (runs tests) + package
#   scripts/build.sh --fast     # package, skip tests (not recommended for release)
#
set -euo pipefail

# Resolve project root (parent of this script's directory) regardless of CWD.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}"

MVN_GOALS=("clean" "verify")
if [[ "${1:-}" == "--fast" ]]; then
  echo "[build] --fast: skipping tests"
  MVN_GOALS=("clean" "package" "-DskipTests")
fi

echo "[build] mvn -B ${MVN_GOALS[*]}"
mvn -B "${MVN_GOALS[@]}"

JAR="$(ls -1 target/flink-sql-masking-udf-*.jar 2>/dev/null | head -n 1 || true)"
if [[ -z "${JAR}" ]]; then
  echo "[build] ERROR: no distribution JAR found in target/" >&2
  exit 1
fi

echo "[build] Built: ${JAR}"
