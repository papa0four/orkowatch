#!/bin/sh
# Tests owatch.sh against releases made up here, which a curl of its own
# serves, so it needs no network. It installs to the real paths, as owatch.sh
# does, so it runs only on a host with no owatch, such as a container or a CI
# runner, by root or by an account with sudo.
set -eu
umask 022

SCRIPT="$(cd "$(dirname "$0")" && pwd)/owatch.sh"
BIN="/usr/local/bin/owatch"
LINK="/usr/bin/owatch"
STAGED="/usr/local/bin/.owatch.new"

for path in "$BIN" "$LINK"; do
	if [ -e "$path" ] || [ -L "$path" ]; then
		echo "$path exists, and this test would replace it: run it where owatch is not installed" >&2
		exit 1
	fi
done

WORK="$(mktemp -d)"
RELEASES="$WORK/releases"
FAILED=0
export RELEASES

as_root() {
	if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi
}

cleanup() {
	as_root rm -f "$BIN" "$LINK" "$STAGED"
	rm -rf "$WORK"
}
trap cleanup EXIT

case "$(uname -s)/$(uname -m)" in
Linux/x86_64) ASSET="owatch_linux_amd64" ;;
Linux/aarch64) ASSET="owatch_linux_arm64" ;;
FreeBSD/amd64) ASSET="owatch_freebsd_amd64" ;;
*) echo "no released binary for this platform" >&2 && exit 1 ;;
esac

# The curl owatch.sh finds first: it copies a file of RELEASES to where it is
# told, and fails as curl does where there is none.
mkdir -p "$WORK/bin" "$RELEASES"
cat >"$WORK/bin/curl" <<'CURL'
#!/bin/sh
while [ "$#" -gt 1 ]; do
	if [ "$1" = "-o" ]; then out="$2"; fi
	shift
done
case "$1" in
https://api.github.com/*) from="$RELEASES/list" ;;
https://github.com/*) from="$RELEASES/${1#https://github.com/papa0four/orkowatch/releases/download/}" ;;
*) exit 6 ;;
esac
[ -f "$from" ] || exit 22
cp "$from" "$out"
CURL
chmod +x "$WORK/bin/curl"
PATH="$WORK/bin:$PATH"

sum() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d ' ' -f 1; else sha256 -q "$1"; fi
}

# release adds the release $1, a pre-release where $2 is true.
release() {
	mkdir -p "$RELEASES/$1"
	# shellcheck disable=SC2016 # the script written here expands $1, not this one
	printf '#!/bin/sh\nif [ "$1" = completion ]; then echo "# $2"; else echo "owatch version %s"; fi\n' "$1" >"$RELEASES/$1/$ASSET"
	printf '%s  %s\n' "$(sum "$RELEASES/$1/$ASSET")" "$ASSET" >"$RELEASES/$1/checksums.txt"
	printf '    "tag_name": "%s",\n    "draft": false,\n    "prerelease": %s,\n    "body": "text"\n' "$1" "$2" >>"$RELEASES/list"
}

no_releases() {
	rm -rf "$RELEASES"
	mkdir -p "$RELEASES"
}

# run runs owatch.sh and keeps what it said and its exit status.
run() {
	status=0
	sh "$SCRIPT" "$@" >"$WORK/said" 2>&1 || status=$?
}

fail() {
	FAILED=1
	echo "FAIL: $1"
	sed 's/^/    /' "$WORK/said"
}

# succeeds and refuses check the last run; installed checks what is there now.
succeeds() {
	[ "$status" -eq 0 ] || fail "$1: exit $status"
}

refuses() {
	[ "$status" -ne 0 ] || fail "$1: exit 0"
	grep -q "$2" "$WORK/said" || fail "$1: does not say \"$2\""
	[ ! -e "$STAGED" ] || fail "$1: leaves $STAGED"
}

installed() {
	got="$("$BIN" --version 2>/dev/null || echo nothing)"
	[ "$got" = "$2" ] || fail "$1: $got is installed, not $2"
}

# A host with no awk, as the openSUSE Tumbleweed image is. Only the tools used
# before awk is looked for are on this PATH.
mkdir "$WORK/noawk"
for tool in sh uname id sudo; do
	if command -v "$tool" >/dev/null 2>&1; then ln -s "$(command -v "$tool")" "$WORK/noawk/$tool"; fi
done
status=0
PATH="$WORK/noawk" sh "$SCRIPT" install >"$WORK/said" 2>&1 || status=$?
refuses "no awk" "awk is not installed"

run install
refuses "no list of releases" "could not be read"

# sh reads a script as it arrives, so one cut short runs up to the cut.
size="$(wc -c <"$SCRIPT")"
for short in 2 3 5 6 7 10 11 12 40 1000 5000; do
	head -c "$((size - short))" "$SCRIPT" >"$WORK/short.sh"
	sh "$WORK/short.sh" >"$WORK/said" 2>&1 || :
	if grep -q "releases could not be read" "$WORK/said"; then fail "a script $short bytes short runs"; fi
done

release v0.1.0-beta.2 true
release v0.1.0-beta.10 true
release v0.1.0-beta.9 true
run update
refuses "update with none installed" "not installed"
run install
succeeds "install"
installed "the newest pre-release" "owatch version v0.1.0-beta.10"
# shellcheck disable=SC2012 # stat takes other flags on each platform
[ "$(ls -ln "$BIN" | awk '{ print $1, $3, $4 }' | tr -d '.+')" = "-rwxr-xr-x 0 0" ] || fail "the binary is not root's with mode 755"
if [ "$(id -u)" -ne 0 ] && [ -w "$BIN" ]; then fail "a regular account can write the binary"; fi
if command -v sudo >/dev/null 2>&1; then
	# shellcheck disable=SC2024 # the file is this account's
	sudo sh -c 'owatch --version' >"$WORK/said" 2>&1 || fail "sudo does not find owatch"
fi
[ -f /usr/local/share/bash-completion/completions/owatch ] || ! command -v bash >/dev/null 2>&1 || fail "no completion for bash"

run update
succeeds "update with nothing newer"
grep -q "nothing to do" "$WORK/said" || fail "update with nothing newer installs again"

release v0.1.0 false
release v0.2.0-beta.1 true
run update
succeeds "update"
installed "the newest stable release" "owatch version v0.1.0"

# GitHub also sends the list on one line. A description is text, and names no
# release.
no_releases
release v0.2.0 false
printf '[{"tag_name":"v0.2.0","draft":false,"prerelease":false,"body":"a,\\"tag_name\\":\\"v9.0.0\\",\\"prerelease\\":false"}]' >"$RELEASES/list"
run update
succeeds "a list on one line"
installed "a list on one line" "owatch version v0.2.0"
run uninstall
no_releases
release v0.1.0 false
run install

no_releases
release v0.0.9 false
run update
succeeds "update to an older release"
installed "never an older version" "owatch version v0.1.0"

no_releases
release v0.3.0 false
echo "# changed" >>"$RELEASES/v0.3.0/$ASSET"
run update
refuses "a tampered download" "SHA-256"
installed "after a tampered download" "owatch version v0.1.0"

rm "$RELEASES/v0.3.0/checksums.txt"
run update
refuses "no checksums" "checksums of v0.3.0 could not be downloaded"
installed "after no checksums" "owatch version v0.1.0"

echo "0000  another_file" >"$RELEASES/v0.3.0/checksums.txt"
run update
refuses "no line for the asset" "no line for $ASSET"
installed "after no line for the asset" "owatch version v0.1.0"

printf '#!/bin/sh\nexit 1\n' >"$RELEASES/v0.3.0/$ASSET"
printf '%s  %s\n' "$(sum "$RELEASES/v0.3.0/$ASSET")" "$ASSET" >"$RELEASES/v0.3.0/checksums.txt"
run update
refuses "a binary that does not run" "does not run here"
installed "after a binary that does not run" "owatch version v0.1.0"

run uninstall
succeeds "uninstall"
for path in "$BIN" "$LINK" /usr/local/share/bash-completion/completions/owatch /usr/local/share/zsh/site-functions/_owatch /etc/fish/completions/owatch.fish /usr/local/etc/fish/completions/owatch.fish; do
	if [ -e "$path" ] || [ -L "$path" ]; then fail "uninstall leaves $path"; fi
done
run uninstall
succeeds "uninstall with none installed"

no_releases
release v0.1.0 false
printf '#!/bin/sh\necho another\n' >"$WORK/other"
as_root cp "$WORK/other" "$LINK"
run install
refuses "another owatch" "another owatch"
run uninstall
[ -e "$LINK" ] || fail "uninstall removes another owatch"
as_root rm -f "$LINK"

run install
as_root sh -c "printf '#!/bin/sh\necho owatch version 28156da\n' >$BIN"
run update
refuses "a developer's build" "developer's build"

run remove
refuses "an unknown action" "not an action"

[ "$FAILED" -eq 0 ] || exit 1
echo "owatch.sh passes"
