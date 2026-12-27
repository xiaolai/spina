#!/bin/sh
# Portable POSIX launcher for Spina CLI (Linux/macOS/BSD with Node >= 20).
# Resolves symlinks without requiring GNU readlink -f and resists parent ../libexec hijacks.
set -eu

SRC="$0"
while [ -L "$SRC" ]; do
  LINK_DIR="$(CDPATH= cd -- "$(dirname -- "$SRC")" && pwd -P)"
  TARGET="$(readlink -- "$SRC")"
  case "$TARGET" in
    /*) SRC="$TARGET" ;;
    *) SRC="$LINK_DIR/$TARGET" ;;
  esac
done

DIR="$(CDPATH= cd -- "$(dirname -- "$SRC")" && pwd -P)"
DIR_NAME="$(basename -- "$DIR")"

ENTRY=""
if [ -r "$DIR/libexec/bin/spina.mjs" ]; then
  ENTRY="$DIR/libexec/bin/spina.mjs"
elif [ -r "$DIR/bin/spina.mjs" ]; then
  ENTRY="$DIR/bin/spina.mjs"
elif [ "$DIR_NAME" = "bin" ] && [ -r "$DIR/../libexec/bin/spina.mjs" ]; then
  ENTRY="$DIR/../libexec/bin/spina.mjs"
fi

if [ -z "$ENTRY" ]; then
  printf '%s\n' "spina: unable to locate spina.mjs beside $DIR" >&2
  exit 1
fi

NODE_BIN=""
if command -v node >/dev/null 2>&1; then
  NODE_BIN="$(command -v node)"
else
  for cand in /opt/homebrew/bin/node /usr/local/bin/node; do
    if [ -x "$cand" ]; then
      NODE_BIN="$cand"
      break
    fi
  done
fi

if [ -z "$NODE_BIN" ]; then
  printf '%s\n' "spina: node (>= 20) not found on PATH" >&2
  exit 127
fi

NODE_MAJOR="$("$NODE_BIN" -p 'Number(process.versions.node.split(".")[0])' 2>/dev/null || echo 0)"
case "$NODE_MAJOR" in
  ''|*[!0-9]*) NODE_MAJOR=0 ;;
esac
if [ "$NODE_MAJOR" -lt 20 ]; then
  printf '%s\n' "spina: node >= 20 required (found major version $NODE_MAJOR at $NODE_BIN)" >&2
  exit 127
fi

exec "$NODE_BIN" "$ENTRY" "$@"
