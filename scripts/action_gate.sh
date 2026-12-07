#!/usr/bin/env bash
set -euo pipefail

if [[ -z "$VULNPRIO_SCAN" ]]; then
  echo 'error: the scan input is required' >&2
  exit 2
fi

args=(gate "--fail-on=$VULNPRIO_FAIL_ON" "--waivers=$VULNPRIO_WAIVERS")
case "$VULNPRIO_INCLUDE_UNFIXED" in
  true) args+=(--include-unfixed) ;;
  false) ;;
  *) echo 'error: include-unfixed must be true or false' >&2; exit 2 ;;
esac
args+=(-- "$VULNPRIO_SCAN")

# Use this action's locked dependencies, while resolving scan/waiver paths in the caller's directory.
export UV_PROJECT_ENVIRONMENT="$GITHUB_ACTION_PATH/.venv"
uv run --project "$GITHUB_ACTION_PATH" --frozen --no-dev --python 3.12 vulnprio "${args[@]}"
