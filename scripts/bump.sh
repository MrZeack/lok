#!/usr/bin/env bash
set -euo pipefail

TYPE="${1:-}"
EXPLICIT_VERSION="${2:-}"

if [ -z "$TYPE" ] && [ -z "$EXPLICIT_VERSION" ]; then
  echo "Usage: make bump TYPE=patch|minor|major  OR  make bump VERSION=X.Y.Z" >&2
  exit 1
fi

if [ -n "$TYPE" ] && [ -n "$EXPLICIT_VERSION" ]; then
  echo "error: provide either TYPE or VERSION, not both" >&2
  exit 1
fi

semver_re='^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$'

if [ ! -f VERSION ]; then
  echo "error: VERSION file not found" >&2
  exit 1
fi

CURRENT="$(tr -d '[:space:]' < VERSION)"
if [[ ! "$CURRENT" =~ $semver_re ]]; then
  echo "error: current VERSION '$CURRENT' is not valid SemVer" >&2
  exit 1
fi

# Require clean tree.
if [ -n "$(git status --porcelain)" ]; then
  echo "error: working tree is not clean; commit or stash changes before bumping" >&2
  exit 1
fi

# Require main branch.
BRANCH="$(git rev-parse --abbrev-ref HEAD)"
if [ "$BRANCH" != "main" ]; then
  echo "error: releases must be bumped from 'main' (current branch: '$BRANCH')" >&2
  exit 1
fi

# Check branch is up to date with upstream if configured.
if git rev-parse --abbrev-ref --symbolic-full-name '@{u}' >/dev/null 2>&1; then
  git fetch --quiet
  LOCAL="$(git rev-parse @)"
  REMOTE="$(git rev-parse '@{u}')"
  BASE="$(git merge-base @ '@{u}')"
  if [ "$LOCAL" != "$REMOTE" ] && [ "$LOCAL" = "$BASE" ]; then
    echo "error: local main is behind upstream; pull before bumping" >&2
    exit 1
  fi
fi

# Compute target version.
if [ -n "$EXPLICIT_VERSION" ]; then
  if [[ ! "$EXPLICIT_VERSION" =~ $semver_re ]]; then
    echo "error: target VERSION '$EXPLICIT_VERSION' is not valid SemVer" >&2
    exit 1
  fi
  NEXT="$EXPLICIT_VERSION"
else
  BASE_VER="${CURRENT%%-*}"
  IFS='.' read -r MAJOR MINOR PATCH <<< "$BASE_VER"
  case "$TYPE" in
    major) NEXT="$((MAJOR + 1)).0.0" ;;
    minor) NEXT="${MAJOR}.$((MINOR + 1)).0" ;;
    patch) NEXT="${MAJOR}.${MINOR}.$((PATCH + 1))" ;;
    *)
      echo "error: TYPE must be patch, minor, or major (got '$TYPE')" >&2
      exit 1
      ;;
  esac
fi

TAG="v${NEXT}"

if git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null 2>&1; then
  echo "error: tag '${TAG}' already exists locally" >&2
  exit 1
fi

if git remote get-url origin >/dev/null 2>&1; then
  if git ls-remote --tags origin "refs/tags/${TAG}" 2>/dev/null | grep -q "${TAG}"; then
    echo "error: tag '${TAG}' already exists on origin" >&2
    exit 1
  fi
fi

# Run quality gate before modifying any file.
make check

# Build changelog entry from commits since last tag.
LAST_TAG="$(git describe --tags --abbrev=0 2>/dev/null || true)"
if [ -n "$LAST_TAG" ]; then
  COMMITS="$(git log "${LAST_TAG}..HEAD" --pretty=format:'- %s (%h)')"
else
  COMMITS="$(git log --pretty=format:'- %s (%h)')"
fi
if [ -z "$COMMITS" ]; then
  COMMITS="- Maintenance release"
fi

TODAY="$(date +%Y-%m-%d)"

TMP_VER="$(mktemp)"
TMP_CHG="$(mktemp)"
cleanup() {
  rm -f "$TMP_VER" "$TMP_CHG"
}
trap cleanup EXIT

printf '%s\n' "$NEXT" > "$TMP_VER"

if [ -f CHANGELOG.md ]; then
  # Curated [Unreleased] entries become the new version; otherwise list commits.
  # Values go through ENVIRON because BSD awk rejects newlines in -v assignments.
  BUMP_VER="$NEXT" BUMP_TODAY="$TODAY" BUMP_COMMITS="$COMMITS" awk '
    function section(body) {
      gsub(/^\n+|\n+$/, "", body)
      if (body ~ /[^[:space:]]/) {
        printf "## [%s] - %s\n\n%s\n\n", ENVIRON["BUMP_VER"], ENVIRON["BUMP_TODAY"], body
      } else {
        printf "## [%s] - %s\n\n### Changes\n\n%s\n\n", ENVIRON["BUMP_VER"], ENVIRON["BUMP_TODAY"], ENVIRON["BUMP_COMMITS"]
      }
      done = 1
    }
    state == 0 && /^## \[Unreleased\]/ { state = 1; next }
    state == 1 && /^## \[/ { printf "## [Unreleased]\n\n"; section(body); state = 2 }
    state == 1 { body = body $0 "\n"; next }
    state == 0 && /^## \[/ && !done { section("") }
    { print }
    END {
      if (state == 1) { printf "## [Unreleased]\n\n"; section(body) }
      else if (!done) { printf "\n"; section("") }
    }
  ' CHANGELOG.md > "$TMP_CHG"
else
  cat > "$TMP_CHG" <<EOF
# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [${NEXT}] - ${TODAY}

### Changes

${COMMITS}
EOF
fi

mv "$TMP_VER" VERSION
mv "$TMP_CHG" CHANGELOG.md

git add VERSION CHANGELOG.md
git commit -m "chore(release): ${TAG}"

echo "Bumped version ${CURRENT} -> ${NEXT} (commit created, not tagged or pushed)."
echo "Next steps after reviewing CHANGELOG.md:"
echo "  git tag -a ${TAG} -m \"Release ${TAG}\""
echo "  git push origin main ${TAG}"
