#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

echo "Checking Makefile targets (MK-11)..."
for target in env install lint test build install-bin ops-test check bump clean; do
  grep -Eq "^${target}:" Makefile || fail "Makefile missing required target '${target}'"
done

echo "Checking forbidden process/shell patterns (MK-2, MK-4)..."
if grep -En "pkill|killall|lsof -ti|fuser -k" Makefile scripts/bump.sh scripts/install.sh >/dev/null 2>&1; then
  fail "forbidden global process-killing command found in Makefile or scripts"
fi
if grep -En "(install|build).*\|\| true" Makefile >/dev/null 2>&1; then
  fail "forbidden '|| true' after install/build in Makefile"
fi

echo "Checking shell syntax (bash -n / sh -n)..."
bash -n scripts/bump.sh
bash -n scripts/operations.test.sh
sh -n scripts/install.sh

echo "Checking .gitignore rules (STR-1, HO-1)..."
git check-ignore -q .env || fail ".env is not ignored by Git"
git check-ignore -q .handoff.md || fail ".handoff.md is not ignored by Git"

echo "Checking single version source of truth (REL-1)..."
CUR_VER="$(tr -d '[:space:]' < VERSION)"
if grep -rnF "$CUR_VER" --include='*.go' . >/dev/null 2>&1; then
  fail "version '${CUR_VER}' is hardcoded in Go source files"
fi

echo "Checking pinned GitHub Actions SHAs (REL-4, CD-2)..."
if [ -d .github/workflows ]; then
  if grep -rnE "uses:[[:space:]]*[^@]+@v[0-9]" .github/workflows >/dev/null 2>&1; then
    fail "unpinned GitHub Action tag (@v...) found in .github/workflows"
  fi
fi

echo "Checking bump.sh error guards in isolated temp repo (REL-2)..."
TMP_REPO="$(mktemp -d)"
trap 'rm -rf "$TMP_REPO"' EXIT
(
  cd "$TMP_REPO"
  git init -q -b main
  git config user.email "test@example.com"
  git config user.name "Test"
  cp "$ROOT_DIR/VERSION" .
  mkdir -p scripts
  cp "$ROOT_DIR/scripts/bump.sh" scripts/bump.sh
  git add VERSION scripts/bump.sh
  git commit -q -m "chore: init"

  # Dirty tree must fail without modifying VERSION.
  echo "dirty" > dirty.txt
  if bash scripts/bump.sh patch "" >/dev/null 2>&1; then
    fail "bump.sh succeeded on dirty working tree"
  fi
  rm dirty.txt

  # Invalid SemVer must fail without modifying VERSION.
  if bash scripts/bump.sh "" "not-a-semver" >/dev/null 2>&1; then
    fail "bump.sh succeeded on invalid SemVer"
  fi

  # Existing tag must fail without modifying VERSION.
  git tag -a "v0.1.1" -m "existing"
  if bash scripts/bump.sh "" "0.1.1" >/dev/null 2>&1; then
    fail "bump.sh succeeded on existing tag"
  fi

  [ "$(tr -d '[:space:]' < VERSION)" = "$CUR_VER" ] || fail "VERSION modified after failed bump attempts"
)

echo "Checking DEFERRED(D-<n>) marks match docs/DEFERRED-DECISIONS.md (DEF-4)..."
if grep -rnE "DEFERRED\(D-[0-9]+\)" . --exclude-dir=.git --exclude-dir=docs >/dev/null 2>&1; then
  [ -f docs/DEFERRED-DECISIONS.md ] || fail "DEFERRED mark found without docs/DEFERRED-DECISIONS.md"
  while IFS= read -r id; do
    grep -q "^## ${id}\." docs/DEFERRED-DECISIONS.md || fail "DEFERRED(${id}) missing section in docs/DEFERRED-DECISIONS.md"
  done < <(grep -rohE "DEFERRED\(D-[0-9]+\)" . --exclude-dir=.git --exclude-dir=docs | sed -E 's/DEFERRED\((D-[0-9]+)\)/\1/' | sort -u)
fi

echo "All operational checks passed."
