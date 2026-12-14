#!/bin/sh
# Install the Linux GNU C guest alongside an existing Blink/LLVM environment.
set -eu
umask 077
tools="$HOME/Library/Application Support/so2src-workbench/tools"
base=${1:-"$tools/clang10-linux"}
dest=${2:-"$tools/gcc-linux"}
runtime=host/x86_64-conda-linux-gnu/sysroot
if [ ! -x "$base/blink" ] || [ ! -d "$base/$runtime/lib64" ]; then
    echo 'Install Blink and the Linux loader with install_blink_llvm10.sh first.' >&2
    exit 1
fi
if [ -e "$dest" ] || [ -L "$dest" ]; then
    echo "Destination already exists: $dest" >&2
    exit 1
fi
mkdir -p "$(dirname "$dest")"
dest="$(cd "$(dirname "$dest")" && pwd)/$(basename "$dest")"
scratch=$(mktemp -d "$(dirname "$dest")/.gnu-install.XXXXXX")
trap 'rm -rf "$scratch"' EXIT
root="$scratch/guest"
mkdir -p "$root/$runtime" "$root/usr"
cp "$base/blink" "$root/"
cp -R "$base/$runtime/lib64" "$root/$runtime/"
cd "$scratch"
vault=https://vault.centos.org/7.9.2009/os/x86_64/Packages
while read -r hash name; do
    pkg="$name.x86_64.rpm"
    curl -fLsS --retry 3 "$vault/$pkg" -o "$pkg"
    echo "$hash  $pkg" | shasum -a 256 -c -
    # Extract each complete package in a separate directory. RPM hard
    # links can otherwise silently leave the driver with zero bytes.
    mkdir "$name"
    bsdtar -xf "$pkg" -C "$name"
    for component in bin lib lib64 libexec; do
        if [ -d "$name/usr/$component" ]; then
            mkdir -p "$root/usr/$component"
            cp -R "$name/usr/$component/" "$root/usr/$component/"
        fi
    done
    if [ -f "$name/usr/include/gnu/stubs-64.h" ]; then
        mkdir -p "$root/usr/include/gnu"
        cp "$name/usr/include/gnu/stubs-64.h" "$root/usr/include/gnu/"
    fi
done <<'PACKAGES'
186d9bdbb568d08c4d8b2f9a2c0fce952c2ac80ef5989806116df61c7cbc5a22 gcc-4.8.5-44.el7
0ded8c80b8f3a1d4ca94037eca3438f3215e7b031c97479cee121bcbb6249e29 cpp-4.8.5-44.el7
42b1dc9925ee51b1db6f94036f78b012ee26c6a7aed1a7747a00a292f95c80a9 binutils-2.27-44.base.el7
7abdbd156653d369e8a42ffa0db4fdd6aca33b9746d1802f62989607bf4670b0 libmpc-1.0.1-3.el7
252c6dbd30edf55bfc5e24cc2862470d6046156d515a7cf614d6994dba13519a mpfr-3.1.1-4.el7
74f4e6d4e47a6ce9304a5c2d6cb6e69d56aec5cdd8cac87fad0338ac73e7adaa gmp-6.0.0-15.el7
57e04523b12c9aa5a0632cbfa2ff13e33f1ecec5e6bd0b609a77d9c24cebf8c4 glibc-devel-2.17-317.el7
PACKAGES
compression=libzlib-1.3.1-hb9d3cd8_2.conda
curl -fLsS --retry 3 "https://conda.anaconda.org/conda-forge/linux-64/$compression" -o "$compression"
echo "d4bfe88d7cb447768e31650f06257995601f89076080e76df55e3112d4e47dc4  $compression" | shasum -a 256 -c -
bsdtar -xOf "$compression" 'pkg-*.tar.zst' > runtime.tar.zst
bsdtar -xf runtime.tar.zst -C "$root/usr" lib/libz.so.1 lib/libz.so.1.3.1
mv "$root" "$dest"
