#!/usr/bin/env bash
#
# release.sh — Build the three Bugnitive release bundles and publish them
# as GitHub Releases.
#
#   methodology/ -> methodology.zip  (tag: methodology-v1.0)
#   recon/       -> recon.zip         (tag: recon-v1.0)
#   skills/      -> skills.zip        (tag: skills-v1.0)
#
# Requirements: bash, zip, and the GitHub CLI (`gh`) authenticated
# (`gh auth login`) with push access to the repository.
#
# Usage:
#   ./scripts/release.sh            # build zips + create/overwrite releases
#   ./scripts/release.sh --zip-only # build the zips only, skip gh release
#
set -euo pipefail

# --- resolve repo root (parent of this script's directory) ------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

DIST="$ROOT/dist"
ZIP_ONLY=0
[ "${1:-}" = "--zip-only" ] && ZIP_ONLY=1

# bundle definitions: "<source-dir>|<zip-name>|<tag>|<release-title>"
BUNDLES=(
  "methodology|methodology.zip|methodology-v1.0|Bugnitive Methodology v1.0"
  "recon|recon.zip|recon-v1.0|Bugnitive Recon Script v1.0"
  "skills|skills.zip|skills-v1.0|Bugnitive Claude/AI Skills v1.0"
)

# --- zip helper (prefer `zip`, fall back to Python's zipfile) ---------------
make_zip() {  # $1 = output zip path, $2 = source dir (relative to ROOT)
  local out="$1" src="$2"
  if command -v zip >/dev/null 2>&1; then
    ( cd "$ROOT" && zip -r -q "$out" "$src" -x '*/.git/*' '*/node_modules/*' )
  elif command -v python >/dev/null 2>&1 || command -v python3 >/dev/null 2>&1; then
    local py; py="$(command -v python || command -v python3)"
    "$py" - "$ROOT" "$out" "$src" <<'PY'
import os, sys, zipfile
root, out, src = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for dirpath, dirs, files in os.walk(os.path.join(root, src)):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
        for f in files:
            full = os.path.join(dirpath, f)
            z.write(full, os.path.relpath(full, root))
PY
  else
    echo "error: neither 'zip' nor Python found to build archives" >&2; exit 1
  fi
}

# --- sanity checks ----------------------------------------------------------
if [ "$ZIP_ONLY" -eq 0 ]; then
  command -v gh >/dev/null 2>&1 || { echo "error: GitHub CLI 'gh' not found. Install it or run with --zip-only." >&2; exit 1; }
fi

mkdir -p "$DIST"

# --- build the zips ---------------------------------------------------------
echo "==> Building bundles into $DIST"
for b in "${BUNDLES[@]}"; do
  IFS='|' read -r src zipname tag title <<< "$b"
  [ -d "$ROOT/$src" ] || { echo "error: source directory '$src' not found" >&2; exit 1; }
  rm -f "$DIST/$zipname"
  make_zip "$DIST/$zipname" "$src"
  echo "    + $zipname  ($(du -h "$DIST/$zipname" | cut -f1))"
done

if [ "$ZIP_ONLY" -eq 1 ]; then
  echo "==> --zip-only: skipping GitHub releases. Zips are in $DIST"
  exit 0
fi

# --- publish releases -------------------------------------------------------
echo "==> Publishing GitHub Releases"
for b in "${BUNDLES[@]}"; do
  IFS='|' read -r src zipname tag title <<< "$b"
  asset="$DIST/$zipname"
  if gh release view "$tag" >/dev/null 2>&1; then
    echo "    ~ release $tag exists — uploading/overwriting asset"
    gh release upload "$tag" "$asset" --clobber
  else
    echo "    + creating release $tag"
    gh release create "$tag" "$asset" \
      --title "$title" \
      --notes "Bugnitive release bundle: \`$zipname\`. See the project README and landing page for details. Authorized testing only."
  fi
done

echo "==> Done. Release assets published:"
printf '    - %s\n' \
  "methodology-v1.0 / methodology.zip" \
  "recon-v1.0 / recon.zip" \
  "skills-v1.0 / skills.zip"
