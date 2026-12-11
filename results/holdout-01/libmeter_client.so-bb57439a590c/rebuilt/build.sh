#!/bin/sh
set -eu
cd "$(dirname "$0")"
"${CLANG:-$(/usr/bin/xcrun -f clang)}" --target=x86_64-unknown-linux-gnu -O2 -fPIC -x c -nostdlibinc -c candidate.c -o candidate.o
"${ZIG:-zig}" ld.lld -shared --no-undefined --soname=libmeter_client.so candidate.o -o candidate.so
