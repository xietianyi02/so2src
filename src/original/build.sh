#!/bin/sh
set -eu
cd "$(dirname "$0")"
/usr/bin/xcrun clang --target=x86_64-unknown-linux-gnu -O2 -fPIC -nostdlibinc -c candidate.c -o candidate.o
"${ZIG:-zig}" ld.lld -shared --no-undefined --soname=libbucket.so candidate.o -o candidate.so
