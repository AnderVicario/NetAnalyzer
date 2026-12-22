#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

chmod +x "$ROOT_DIR/scripts/git-hooks/pre-push" "$ROOT_DIR/docker-lab/run_benchmark.sh"
git config core.hooksPath scripts/git-hooks

echo "Git hooks installed (core.hooksPath = scripts/git-hooks)."
echo "Every 'git push' will now run docker-lab/run_benchmark.sh."
echo "To bypass the phone/Docker lab temporarily: SKIP_LAB_BENCHMARK=1 git push"
