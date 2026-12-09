#!/bin/sh
# install.sh's second-install isolation, run rather than read.
#
# A custom TWINFORGE_HOME must not rewrite the first install's shell channel or
# PATH, while the installation's own channel and data-home files are always
# recorded for the updater and launcher to read.
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
TWINFORGE_INSTALL_LIB=1
export TWINFORGE_INSTALL_LIB
# shellcheck source=install.sh
. "$root/install.sh"
set +e

LC_ALL=C
export LC_ALL

work="$(mktemp -d "${TMPDIR:-/tmp}/twinforge-isolation-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT
failures=0

check() {
  # $1 what, $2 expected, $3 actual
  if [ "$2" = "$3" ]; then
    printf 'ok   %s\n' "$1"
  else
    printf 'FAIL %s\n       expected: %s\n       actual:   %s\n' "$1" "$2" "$3"
    failures=$((failures + 1))
  fi
}

first_line() {
  if [ -f "$1" ]; then sed -n '1p' "$1"; else printf '<missing>'; fi
}

count_files() {
  find "$1" -type f 2>/dev/null | wc -l | tr -d ' '
}

has_line() {
  if [ -f "$2" ] && grep -qxF "$1" "$2" 2>/dev/null; then echo 1; else echo 0; fi
}

fresh_case() {
  HOME="$work/$1/home"
  TWINFORGE_HOME_DIR="$work/$1/twinforge-home"
  APP_DIR="$TWINFORGE_HOME_DIR/app"
  CHANNEL=stable
  SHELL=/bin/zsh
  os_tag=linux
  IS_DEFAULT_INSTALL=0
  unset TWINFORGE_REGISTER_USER_ENV
  mkdir -p "$HOME" "$APP_DIR"
  export HOME TWINFORGE_HOME_DIR APP_DIR CHANNEL SHELL os_tag IS_DEFAULT_INSTALL
}

fresh_case metadata
write_installation_metadata
check "metadata records the channel" stable "$(first_line "$APP_DIR/channel")"
expected_home="$(cd "$TWINFORGE_HOME_DIR" && pwd -P)"
check "metadata records the installation home" "$expected_home" "$(first_line "$APP_DIR/data-home")"

fresh_case custom-skip
out="$(register_user_environment 2>&1)"
check "a custom home leaves the shell profile untouched" 0 "$(count_files "$HOME")"
check "skipping registration is quiet" '' "$out"

fresh_case explicit-opt-in
TWINFORGE_REGISTER_USER_ENV=1
export TWINFORGE_REGISTER_USER_ENV
register_user_environment >/dev/null 2>&1
check "explicit opt-in writes PATH" 1 "$(has_line "export PATH=\"\$PATH:$APP_DIR/bin\"" "$HOME/.zshrc")"
check "explicit opt-in writes the channel" 1 "$(has_line 'export TWINFORGE_CHANNEL="stable"' "$HOME/.zshrc")"

fresh_case default-still-registers
IS_DEFAULT_INSTALL=1
register_user_environment >/dev/null 2>&1
check "the default install still writes PATH" 1 "$(has_line "export PATH=\"\$PATH:$APP_DIR/bin\"" "$HOME/.zshrc")"
check "the default install still writes the channel" 1 "$(has_line 'export TWINFORGE_CHANNEL="stable"' "$HOME/.zshrc")"

fresh_case old-payload-refused
mkdir -p "$APP_DIR/bin"
printf '%s\n' '# old launcher without metadata support' > "$APP_DIR/bin/twinforge"
out="$(assert_isolated_payload_supported 2>&1)"
status=$?
check "an old payload is refused for an isolated install" 1 "$status"
check "the refusal names the missing launcher support" 1 "$(printf '%s\n' "$out" | grep -c 'too old for an isolated second installation')"

fresh_case old-payload-opt-in
mkdir -p "$APP_DIR/bin"
printf '%s\n' '# old launcher without metadata support' > "$APP_DIR/bin/twinforge"
TWINFORGE_REGISTER_USER_ENV=1
export TWINFORGE_REGISTER_USER_ENV
assert_isolated_payload_supported >/dev/null 2>&1
check "explicit legacy registration bypasses the payload guard" 0 "$?"

fresh_case new-payload-allowed
mkdir -p "$APP_DIR/bin"
printf '%s\n' '# launcher reading data-home' > "$APP_DIR/bin/twinforge"
assert_isolated_payload_supported >/dev/null 2>&1
check "a launcher with metadata support passes the guard" 0 "$?"

fresh_case printed-details
TWINFORGE_CHANNEL=canary
export TWINFORGE_CHANNEL
out="$(print_installation_identity)"
check "the details print TWINFORGE_HOME" 1 "$(printf '%s\n' "$out" | grep -cF "TWINFORGE_HOME=$TWINFORGE_HOME_DIR")"
check "the details print the ambient channel" 1 "$(printf '%s\n' "$out" | grep -cF "TWINFORGE_CHANNEL=canary")"
check "the details print the launcher" 1 "$(printf '%s\n' "$out" | grep -cF "launcher: $APP_DIR/bin/twinforge")"
check "the details say the user environment was left alone" 1 "$(printf '%s\n' "$out" | grep -cF "were not changed")"

if [ "$failures" -ne 0 ]; then
  printf '%s case(s) failed\n' "$failures"
  exit 1
fi
printf 'all second-install isolation cases passed\n'
