#!/bin/sh
set -eu
cd "$(dirname "$0")"
tools=${SO2SRC_LLVM10:-"$HOME/Library/Application Support/so2src-workbench/tools/clang10-linux"}
: "${SO2SRC_SYSROOT:?set SO2SRC_SYSROOT to the Linux library root containing usr/lib64}"
runtime="$tools/host/x86_64-conda-linux-gnu/sysroot/lib64"
crt="$tools/crt/usr"
gcc="$crt/lib/gcc/x86_64-redhat-linux/4.8.2"
syslib="$SO2SRC_SYSROOT/usr/lib64"
llvm() {
    program="$1"
    shift
    BLINK_LOG_FILENAME="$PWD/compiler-runtime.log" "$tools/blink" -m "$runtime/ld-2.28.so" --library-path "$tools/conda/lib:$runtime:$syslib" "$tools/conda/bin/$program" "$@"
}
# Use cc1 directly so the emulated Linux driver need not spawn another process on macOS.
set -x
. ./profile.sh
llvm clang-10 -cc1 -triple x86_64-unknown-linux-gnu -emit-llvm -disable-llvm-passes -disable-free -mrelocation-model pic -pic-level 2 -mframe-pointer=all -target-cpu x86-64 -std=c++14 -fcxx-exceptions -fexceptions -munwind-tables -fno-plt -fvisibility-inlines-hidden $CXX_OPTIONS -x c++ flash_modules_address_agent.cpp -o frontend.ll
python3 plt.py
llvm clang-10 -cc1 -triple x86_64-unknown-linux-gnu -emit-obj -disable-free -mrelocation-model pic -pic-level 2 -mframe-pointer=all -target-cpu x86-64 -std=c++14 -fcxx-exceptions -fexceptions -munwind-tables -fno-plt -fvisibility-inlines-hidden $CXX_OPTIONS -x ir frontend.ll -o candidate.o
llvm ld.lld -shared --no-threads --hash-style=gnu --eh-frame-hdr -rpath '$ORIGIN/../lib:$ORIGIN/lib:$ORIGIN/../../lib:$ORIGIN/../../../lib:$ORIGIN/../dist/lib:$ORIGIN/dist/lib:$ORIGIN/../../dist/lib:$ORIGIN/../../../dist/lib' $LINK_OPTIONS -o - "$crt/lib64/crti.o" "$gcc/crtbeginS.o" candidate.o --no-as-needed "$syslib/libdl.so.2" "$syslib/libstdc++.so.6" "$syslib/libm.so.6" "$syslib/libgcc_s.so.1" "$syslib/libpthread.so.0" "$syslib/libc.so.6" "$gcc/crtendS.o" "$crt/lib64/crtn.o" > candidate.so
