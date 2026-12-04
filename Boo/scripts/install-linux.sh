#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
[ "$(uname -s)" = Linux ] || { echo 'Linux only.' >&2; exit 1; }
[ "$(uname -m)" = x86_64 ] || { echo 'Bundled binary is x86-64; build from source for other architectures.' >&2; exit 1; }
dir=/usr/local/bin
upgrade=false
for arg in "$@"; do
 case "$arg" in --user) dir="$HOME/.local/bin";; --upgrade) upgrade=true;; *) echo "Usage: $0 [--user] [--upgrade]" >&2; exit 1;; esac
done
src="$root/bin/linux-amd64/boo"
mkdir -p "$dir"
if [ -L "$dir/boo" ]; then echo "Refusing to replace a symlink: $dir/boo" >&2; exit 1; fi
if [ -e "$dir/boo" ]; then
 [ -f "$dir/boo" ] || { echo "Not a regular file: $dir/boo" >&2; exit 1; }
 if [ "$upgrade" != true ]; then echo "Existing $dir/boo found. Use --upgrade to back it up and replace it." >&2; exit 1; fi
 backup=$(mktemp "$dir/boo.backup.XXXXXXXX")
 cp -p -- "$dir/boo" "$backup"
 echo "Previous executable saved to $backup"
fi
stage=$(mktemp "$dir/.boo-install.XXXXXXXX")
trap 'rm -f -- "$stage"' EXIT HUP INT TERM
install -m 0755 "$src" "$stage"
"$stage" --version
mv -f -- "$stage" "$dir/boo"
echo "Installed: $dir/boo (saved history unchanged)"
case ":$PATH:" in *":$dir:"*) echo 'Ready: run hash -r, then boo --version.';; *) echo "Add $dir to your PATH in your shell profile, then reopen your terminal.";; esac
