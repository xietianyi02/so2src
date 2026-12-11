#!/bin/sh
set -eu
cd "$(dirname "$0")"
/opt/homebrew/bin/x86_64-linux-gnu-gcc -fPIC -O2 -x c -c candidate.c -o candidate.o -MD -MF headers.d
/opt/homebrew/bin/x86_64-linux-gnu-gcc -shared -Wl,-t -Xlinker -soname -Xlinker libstream_io.so candidate.o -Wl,--no-as-needed -l:libc.so.6 -o candidate.so
