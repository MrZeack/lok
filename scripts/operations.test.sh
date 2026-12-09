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

echo "Checking install-bin defaults to ~/.local/bin like install.sh and warns off PATH..."
# An inherited PREFIX (some CI images and shells export one) must not change the default.
PREFIX=/env-prefix make -n install-bin HOME=/fake-home 2>/dev/null | grep -q '/fake-home/.local/bin/lok' \
  || fail "install-bin must default to \$HOME/.local/bin"
BIN_TMP="$(mktemp -d)"
GO_BIN_DIR="$(dirname "$(command -v go)")"
if ! PATH="${GO_BIN_DIR}:/usr/bin:/bin" make -s install-bin PREFIX="$BIN_TMP" > "$BIN_TMP/out" 2>&1; then
  cat "$BIN_TMP/out" >&2 || true
  rm -rf "$BIN_TMP"
  fail "install-bin failed with custom PREFIX"
fi
[ -x "$BIN_TMP/bin/lok" ] || fail "install-bin did not install into PREFIX/bin"
grep -q "not in your PATH" "$BIN_TMP/out" || fail "install-bin must warn when PREFIX/bin is not in PATH"
rm -rf "$BIN_TMP"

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

  # Successful bump turns the curated [Unreleased] section into the new version.
  printf 'check:\n\t@true\n' > Makefile
  printf '# Changelog\n\n## [Unreleased]\n\n### Security\n\n- curated entry\n\n## [0.0.9] - 2026-01-01\n\n- old\n' > CHANGELOG.md
  git add Makefile CHANGELOG.md
  git commit -q -m "chore: add changelog"
  echo "9.9.0" > VERSION && git commit -qam "chore: set version"
  bash scripts/bump.sh minor "" >/dev/null 2>&1 || fail "bump.sh minor failed on a clean repo"
  [ "$(tr -d '[:space:]' < VERSION)" = "9.10.0" ] || fail "bump.sh did not write 9.10.0"
  awk '/^## \[/ { print }' CHANGELOG.md | head -3 | tr '\n' '|' | grep -q '^## \[Unreleased\]|## \[9\.10\.0\] - [0-9-]*|## \[0\.0\.9\]' \
    || fail "CHANGELOG sections not ordered Unreleased > 9.10.0 > 0.0.9"
  awk '/^## \[9\.10\.0\]/{p=1;next} /^## \[/{p=0} p' CHANGELOG.md | grep -q '^- curated entry$' \
    || fail "curated Unreleased entries not moved into the new version"
  awk '/^## \[Unreleased\]/{p=1;next} /^## \[/{p=0} p' CHANGELOG.md | grep -q '[^[:space:]]' \
    && fail "Unreleased section should be empty after bump"
  [ "$(git log -1 --pretty=%s)" = "chore(release): v9.10.0" ] || fail "unexpected release commit message"
  [ "$(git show --name-only --pretty=format: HEAD | sort | tr '\n' ' ')" = "CHANGELOG.md VERSION " ] \
    || fail "release commit must only touch VERSION and CHANGELOG.md"
)

echo "Checking install.sh provenance verification with stubbed curl/gh..."
INSTALL_TMP="$(mktemp -d)"
trap 'rm -rf "$TMP_REPO" "$INSTALL_TMP"' EXIT
(
  cd "$INSTALL_TMP"
  mkdir -p fixture stubs-gh-ok stubs-gh-fail stubs-no-gh state
  printf '#!/bin/sh\necho "lok 9.9.9"\n' > fixture/lok
  chmod +x fixture/lok
  tar -czf fixture.tar.gz -C fixture lok

  cat > curl <<STUB
#!/bin/sh
url=""; out=""
while [ \$# -gt 0 ]; do
  case "\$1" in -o) out="\$2"; shift 2 ;; -*) shift ;; *) url="\$1"; shift ;; esac
done
case "\$url" in
  */SHA256SUMS) cp "$INSTALL_TMP/state/SHA256SUMS" "\$out" ;;
  *) cp "$INSTALL_TMP/fixture.tar.gz" "\$out"
     sum=\$(shasum -a 256 "\$out" 2>/dev/null || sha256sum "\$out")
     echo "\${sum%% *}  \${url##*/}" > "$INSTALL_TMP/state/SHA256SUMS" ;;
esac
STUB
  chmod +x curl
  for d in stubs-gh-ok stubs-gh-fail stubs-no-gh; do cp curl "$d/curl"; done
  printf '#!/bin/sh\n[ "$1 $2" = "attestation verify" ] || exit 2\nexit 0\n' > stubs-gh-ok/gh
  printf '#!/bin/sh\nexit 1\n' > stubs-gh-fail/gh
  chmod +x stubs-gh-ok/gh stubs-gh-fail/gh

  # Isolated toolbox: system PATH may already contain gh (GitHub runners do).
  mkdir -p toolbox
  for tool in sh env tr sed head awk mktemp rm uname id mkdir install tar gzip cp cat perl sha256sum shasum; do
    tool_path="$(command -v "$tool" 2>/dev/null || true)"
    if [ -n "$tool_path" ]; then ln -s "$tool_path" "toolbox/$tool"; fi
  done
  [ ! -e toolbox/gh ] || fail "toolbox must not contain gh"

  run_install() {
    env -i HOME="$INSTALL_TMP" PATH="$INSTALL_TMP/$1:$INSTALL_TMP/toolbox" LOK_VERSION=9.9.9 \
      LOK_INSTALL_DIR="$INSTALL_TMP/bin-$1" ${2:+LOK_REQUIRE_ATTESTATION=$2} \
      sh "$ROOT_DIR/scripts/install.sh" >/dev/null 2>&1
  }

  run_install stubs-gh-ok || fail "install.sh failed with a valid attestation"
  [ -x "bin-stubs-gh-ok/lok" ] || fail "install.sh did not install after valid attestation"

  if run_install stubs-gh-fail; then fail "install.sh succeeded with a failed attestation"; fi
  [ ! -e "bin-stubs-gh-fail/lok" ] || fail "install.sh installed despite failed attestation"

  run_install stubs-no-gh || fail "install.sh without gh should warn and continue"
  if run_install stubs-no-gh 1; then fail "install.sh ignored LOK_REQUIRE_ATTESTATION=1 without gh"; fi
)

echo "Checking DEFERRED(D-<n>) marks match docs/DEFERRED-DECISIONS.md (DEF-4)..."
if grep -rnE "DEFERRED\(D-[0-9]+\)" . --exclude-dir=.git --exclude-dir=docs >/dev/null 2>&1; then
  [ -f docs/DEFERRED-DECISIONS.md ] || fail "DEFERRED mark found without docs/DEFERRED-DECISIONS.md"
  while IFS= read -r id; do
    grep -q "^## ${id}\." docs/DEFERRED-DECISIONS.md || fail "DEFERRED(${id}) missing section in docs/DEFERRED-DECISIONS.md"
  done < <(grep -rohE "DEFERRED\(D-[0-9]+\)" . --exclude-dir=.git --exclude-dir=docs | sed -E 's/DEFERRED\((D-[0-9]+)\)/\1/' | sort -u)
fi

echo "All operational checks passed."
