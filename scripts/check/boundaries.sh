#!/usr/bin/env bash
# Enforces the engine's dependency rules. Run from the repository root.
#   1. The core module imports the standard library only.
#   2. The scan path does not use reflect (encoding/json in policy and bundle
#      loading is allowed; it is not on the scan path).
#   3. Everything builds with CGO disabled.
set -euo pipefail
cd "$(dirname "$0")/../.."
fail=0

# 1. Standard library only in the core module.
nonstd=$(go list -deps -f '{{if not .Standard}}{{.ImportPath}}{{end}}' ./... | grep -v '^github.com/gsoultan/hephaestus' || true)
if [[ -n "$nonstd" ]]; then
  echo "core module imports non-standard packages:"; echo "$nonstd"; fail=1
fi

# 2. No direct reflect import in the packages a scan runs through.
for pkg in ./detect/... ./detectors ./extract ./redact; do
  if go list -f '{{join .Imports "\n"}}' "$pkg" | grep -qx reflect; then
    echo "$pkg imports reflect, which is not allowed on the scan path"; fail=1
  fi
done

# 3. Pure Go builds.
for mod in . ./cmd/hephaestus ./bench ./ocr ./verify ./cmd/hephaestusd; do
  (cd "$mod" && CGO_ENABLED=0 go build ./...) || { echo "CGO_ENABLED=0 build failed in $mod"; fail=1; }
done

if [[ $fail -ne 0 ]]; then exit 1; fi
echo "boundaries ok"
