#!/bin/sh
# Installs, updates, or uninstalls a released owatch on Linux, macOS, or
# FreeBSD:
#
#   sh owatch.sh [install | update | uninstall]
#
# It asks nothing: the action named is the consent. It uses sudo unless run as
# root. It is written for sh, since Alpine and FreeBSD ship no bash.
set -eu
umask 022
LC_ALL=C
export LC_ALL

REPO="papa0four/orkowatch"
BIN_DIR="/usr/local/bin"
BIN="$BIN_DIR/owatch"
# A download is checked and run here, where root alone can write, before it
# takes the place of an installed owatch.
STAGED="$BIN_DIR/.owatch.new"
# Some systems' sudo does not search BIN_DIR. A link here is made for those.
LINK="/usr/bin/owatch"

BASH_COMPLETION="/usr/local/share/bash-completion/completions/owatch"
ZSH_COMPLETION="/usr/local/share/zsh/site-functions/_owatch"
FISH_COMPLETION="/usr/local/etc/fish/completions/owatch.fish"
SYSTEM_DATA="/var/db/owatch"
USER_DATA=".local/share/owatch"

TMP=""

say() {
	printf '%s\n' "$*"
}

die() {
	printf 'owatch.sh: %s\n' "$*" >&2
	exit 1
}

has() {
	command -v "$1" >/dev/null 2>&1
}

as_root() {
	if [ "$(id -u)" -eq 0 ]; then
		"$@"
	else
		sudo "$@"
	fi
}

cleanup() {
	[ "$TMP" != "" ] || return 0
	rm -rf "$TMP"
	if [ -e "$STAGED" ]; then
		as_root rm -f "$STAGED"
	fi
}

# set_platform names the platform as the release assets do, and the places
# that differ between platforms.
set_platform() {
	case "$(uname -s)" in
	Linux)
		OS="linux"
		FISH_COMPLETION="/etc/fish/completions/owatch.fish"
		SYSTEM_DATA="/var/lib/owatch"
		;;
	FreeBSD)
		OS="freebsd"
		;;
	Darwin)
		OS="darwin"
		SYSTEM_DATA="/Library/Application Support/owatch"
		USER_DATA="Library/Application Support/owatch"
		say "macOS support is experimental: this script has not been run on a Mac."
		;;
	*)
		die "$(uname -s) has no released binary; build owatch from source"
		;;
	esac

	case "$(uname -m)" in
	x86_64 | amd64) ARCH="amd64" ;;
	aarch64 | arm64) ARCH="arm64" ;;
	*) die "$(uname -m) has no released binary; build owatch from source" ;;
	esac
}

# require_root asks for the password sudo wants before anything is downloaded.
require_root() {
	[ "$(id -u)" -ne 0 ] || return 0
	has sudo || die "sudo is not installed; run this as root"
	sudo true || die "sudo did not give this account root's access, which this needs; nothing was changed"
}

# refuse_other_owatch stops where another owatch is at LINK, which a package
# may have put there.
refuse_other_owatch() {
	if [ -e "$LINK" ] || [ -L "$LINK" ]; then
		[ "$(readlink "$LINK" || :)" = "$BIN" ] || die "$LINK is another owatch, which this script did not install; remove it first"
	fi
}

fetch() {
	if has curl; then
		curl -fsSL --proto '=https' -o "$2" "$1"
	elif has wget; then
		wget -q -O "$2" "$1"
	elif [ "$OS" = "freebsd" ]; then
		/usr/bin/fetch -q -o "$2" "$1"
	else
		die "neither curl nor wget is installed; install one and run this again"
	fi
}

sha256() {
	if has sha256sum; then
		sha256sum "$1" | cut -d ' ' -f 1
	elif has shasum; then
		shasum -a 256 "$1" | cut -d ' ' -f 1
	elif has sha256; then
		sha256 -q "$1"
	else
		die "no tool here computes a SHA-256; nothing was installed"
	fi
}

# newest prints the highest of the versions on its input, one a line, by the
# precedence Semantic Versioning gives them.
newest() {
	awk '
		function higher(a, b,    x, y, i, n, m, p, q) {
			sub(/^v/, "", a); sub(/^v/, "", b)
			sub(/\+.*/, "", a); sub(/\+.*/, "", b)
			p = q = ""
			if (i = index(a, "-")) { p = substr(a, i + 1); a = substr(a, 1, i - 1) }
			if (i = index(b, "-")) { q = substr(b, i + 1); b = substr(b, 1, i - 1) }
			split(a, x, "."); split(b, y, ".")
			for (i = 1; i <= 3; i++) if (x[i] + 0 != y[i] + 0) return x[i] + 0 > y[i] + 0
			if (p == "" || q == "") return p == "" && q != ""
			n = split(p, x, "."); m = split(q, y, ".")
			for (i = 1; i <= n && i <= m; i++) {
				if (x[i] "" == y[i] "") continue
				if (x[i] ~ /^[0-9]+$/ && y[i] ~ /^[0-9]+$/) return x[i] + 0 > y[i] + 0
				if (x[i] ~ /^[0-9]+$/) return 0
				if (y[i] ~ /^[0-9]+$/) return 1
				return x[i] "" > y[i] ""
			}
			return n > m
		}
		NR == 1 || higher($0, best) { best = $0 }
		END { if (NR) print best }
	'
}

# latest_release prints the newest stable release, or the newest pre-release
# while there is no stable one. GitHub's own "latest" leaves out pre-releases.
latest_release() {
	fetch "https://api.github.com/repos/$REPO/releases?per_page=100" "$TMP/releases" ||
		die "GitHub's list of releases could not be read; check the connection and try again"
	# GitHub sends the list with one field a line, or all of it on one, so each
	# field is put on its own. A quote inside a text is escaped, so no
	# release's description reads as a field.
	tr ',' '\n' <"$TMP/releases" | tr '{' '\n' | awk -F '"' '
		/^ *"tag_name": *"/ { tag = $4 }
		/^ *"prerelease": */ {
			if (tag ~ /^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$/) print (/true/ ? "pre" : "stable"), tag
			tag = ""
		}
	' >"$TMP/tags"
	if grep -q '^stable ' "$TMP/tags"; then
		sed -n 's/^stable //p' "$TMP/tags" | newest
	else
		sed -n 's/^pre //p' "$TMP/tags" | newest
	fi
}

# version_of prints the version the owatch at $1 states, or nothing if it does
# not run.
version_of() {
	"$1" --version 2>/dev/null | sed -n 's/^owatch version //p'
}

# put copies $1 to $2 with mode $3. A copy root makes is root's, where a file
# moved would stay its account's.
put() {
	as_root mkdir -p "$(dirname "$2")" &&
		as_root rm -f "$2" &&
		as_root cp "$1" "$2" &&
		as_root chmod "$3" "$2"
}

# stage downloads the release $1 to STAGED, and stops unless its SHA-256 is the
# one the release states and it runs.
stage() {
	asset="owatch_${OS}_${ARCH}"
	from="https://github.com/$REPO/releases/download/$1"

	fetch "$from/checksums.txt" "$TMP/checksums.txt" ||
		die "the checksums of $1 could not be downloaded; nothing was installed"
	want="$(awk -v name="$asset" '$2 == name { print $1 }' "$TMP/checksums.txt")"
	[ "$want" != "" ] || die "the checksums of $1 have no line for $asset; nothing was installed"

	say "Downloading owatch $1 for $OS/$ARCH"
	fetch "$from/$asset" "$TMP/$asset" ||
		die "$asset could not be downloaded; nothing was installed"

	put "$TMP/$asset" "$STAGED" 0755 || die "$BIN_DIR could not be written; nothing was installed"
	got="$(sha256 "$STAGED")"
	[ "$got" = "$want" ] || die "the SHA-256 of $asset is $got, and the release states $want; nothing was installed"
	[ "$(version_of "$STAGED")" = "$1" ] || die "the downloaded owatch does not run here as $1; nothing was installed"
}

# sudo_finds_owatch reports whether owatch runs under sudo by its name. A host
# with no sudo needs nothing more.
sudo_finds_owatch() {
	has sudo || return 0
	sudo sh -c 'command -v owatch' >/dev/null 2>&1
}

# complete_for installs the completion of the shell $1 at $2, where the host has
# that shell, and says what else it needs, $3.
complete_for() {
	has "$1" || return 0
	if "$BIN" completion "$1" >"$TMP/completion" && put "$TMP/completion" "$2" 0644; then
		say "Tab completion for $1, in a new shell: $2$3"
	else
		say "Tab completion for $1 could not be installed" >&2
	fi
}

install_completions() {
	complete_for bash "$BASH_COMPLETION" " (needs the bash-completion package)"
	complete_for zsh "$ZSH_COMPLETION" " (needs compinit in ~/.zshrc)"
	complete_for fish "$FISH_COMPLETION" ""
}

install_owatch() {
	require_root
	has awk || die "awk is not installed; install it and run this again"
	refuse_other_owatch
	TMP="$(mktemp -d)"

	installed=""
	if [ -e "$BIN" ]; then
		installed="$(version_of "$BIN")"
		case "$installed" in
		v*) ;;
		"") say "The owatch at $BIN does not run, and is replaced" ;;
		*) die "$BIN is a developer's build, $installed; remove it with make uninstall first" ;;
		esac
	elif [ "$1" = "update" ]; then
		die "owatch is not installed at $BIN; run this with install"
	fi

	release="$(latest_release)"
	[ "$release" != "" ] || die "GitHub lists no release of owatch"

	if [ "$installed" != "" ] && [ "$(printf '%s\n%s\n' "$installed" "$release" | newest)" = "$installed" ]; then
		say "owatch $installed is installed, and the newest release is $release: nothing to do"
		return 0
	fi

	stage "$release"
	as_root mv -f "$STAGED" "$BIN"
	if ! sudo_finds_owatch; then
		if as_root ln -s "$BIN" "$LINK"; then
			say "sudo does not search $BIN_DIR, so $LINK links to $BIN"
		else
			say "sudo does not search $BIN_DIR, and $LINK could not be made: under sudo, run $BIN" >&2
		fi
	fi
	say "Installed owatch $release at $BIN"
	install_completions

	if [ "$(id -u)" -ne 0 ] && [ -w "$BIN_DIR" ]; then
		say "Warning: your account can write to $BIN_DIR, so a program you run could replace owatch" >&2
	fi
	if has owatch; then
		say "Run: owatch --help"
	else
		say "$BIN_DIR is not on your PATH. Add it, or run: $BIN --help"
	fi
}

uninstall_owatch() {
	require_root
	removed=""
	if [ -L "$LINK" ] && [ "$(readlink "$LINK")" = "$BIN" ]; then
		as_root rm -f "$LINK"
		removed="yes"
		say "Removed $LINK"
	fi
	for file in "$BIN" "$BASH_COMPLETION" "$ZSH_COMPLETION" "$FISH_COMPLETION"; do
		if [ -e "$file" ]; then
			as_root rm -f "$file"
			removed="yes"
			say "Removed $file"
		fi
	done
	if [ "$removed" = "" ]; then
		say "owatch is not installed at $BIN: nothing to do"
		return 0
	fi
	say "Reports you saved are left, and so is the vulnerability data, where any was fetched:"
	say "  $SYSTEM_DATA"
	say "  $USER_DATA in the home of each account that fetched it"
}

# main is called on the last line, inside braces, so a script cut short
# anywhere in its download runs nothing.
main() {
	[ "$#" -le 1 ] || die "one action is taken: install, update, or uninstall"
	trap cleanup EXIT
	trap 'exit 1' HUP INT TERM
	set_platform
	case "${1:-install}" in
	install | update) install_owatch "${1:-install}" ;;
	uninstall) uninstall_owatch ;;
	*) die "$1 is not an action: install, update, or uninstall" ;;
	esac
}

{ main "$@"; }
