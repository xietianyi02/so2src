#!/bin/sh
# macOS with Xcode Command Line Tools and Python 3.
set -eu
dest=${SO2SRC_BLINK_ROOT:-"$HOME/Library/Application Support/so2src-workbench/tools/clang10-linux"}
scratch=$(mktemp -d /tmp/so2src-llvm10.XXXXXX)
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$dest"/conda "$dest"/crt "$dest"/host
cd "$scratch"
fetch() {
    curl -fLsS --retry 3 "$2" -o "$1"
    echo "$3  $1" | shasum -a 256 -c -
}
while read -r hash name; do
    fetch "$name" "https://conda.anaconda.org/conda-forge/linux-64/$name" "$hash"
    tar -xf "$name" -C "$dest/conda" --exclude info
done <<'PACKAGES'
f38f0dd54066c4ce87c159c49864bc31057501d9349ba2683ee8bc1b41dd7530 clang-10.0.0-default_hde54327_2.tar.bz2
763e9741582f1dee00cdfcc98fdbb6b789a7962bca6387df6449fa2f35799cef libllvm10-10.0.0-he513fc3_1.tar.bz2
f3c586376a42a25c4a2e457f0c4fb0729b2145131179adea212e50f7f6b407c7 lld-10.0.0-h2295124_0.tar.bz2
2bc1e7ee3d492187bf3657680a8971f4adefd8b6e5c988b254084e4fe9f43042 libstdcxx-ng-9.3.0-h2ae2ef3_17.tar.bz2
PACKAGES
vault=https://vault.centos.org/7.9.2009
fetch gcc.rpm "$vault/os/x86_64/Packages/gcc-4.8.5-44.el7.x86_64.rpm" 186d9bdbb568d08c4d8b2f9a2c0fce952c2ac80ef5989806116df61c7cbc5a22
fetch glibc-devel.rpm "$vault/updates/x86_64/Packages/glibc-devel-2.17-324.el7_9.x86_64.rpm" 235d7a11f2bec5ce59b3207ad420c1a0034747f77ac4902d343951c7bd4109d6
tar -xf gcc.rpm -C "$dest/crt" ./usr/lib/gcc/x86_64-redhat-linux/4.8.2/crtbeginS.o ./usr/lib/gcc/x86_64-redhat-linux/4.8.2/crtendS.o
tar -xf glibc-devel.rpm -C "$dest/crt" ./usr/lib64/crti.o ./usr/lib64/crtn.o ./usr/include/gnu/stubs-64.h
fetch cxx-devel.rpm "$vault/os/x86_64/Packages/libstdc++-devel-4.8.5-44.el7.x86_64.rpm" 2878f5901d523cf9fbd486d1e805c4cea1c050c50688268fe10e23d266e89cb0
tar -xf cxx-devel.rpm -C "$dest/crt" ./usr/include/c++
fetch host.conda https://conda.anaconda.org/conda-forge/noarch/sysroot_linux-64-2.28-he073ed8_0.conda cbcaffe5c8df0e0e3e3110582b666b154482a1517233836b3ec2b2aa122dd7fb
unzip -p host.conda 'pkg-*' > host.tar.zst
python3 -m venv zenv
zenv/bin/pip install zstandard==0.25.0
zenv/bin/python -c 'import zstandard,sys; zstandard.ZstdDecompressor().copy_stream(open("host.tar.zst","rb"),sys.stdout.buffer)' > host.tar
tar -xf host.tar -C "$dest/host"
fetch make.tgz https://ftp.gnu.org/gnu/make/make-4.4.1.tar.gz dd16fb1d67bfab79a72f5e8390735c49e3e8e70b4945a15ab1f81ddb78658fb3
tar -xf make.tgz
(cd make-4.4.1 && ./configure --prefix="$scratch/gnu" && make -j4 && make install)
git clone https://github.com/jart/blink.git blink-src
git -C blink-src checkout --detach 3747a3a5922226808e0cec3b0f472d01b55adbc6
(cd blink-src && ./configure && "$scratch/gnu/bin/make" -j4 o/blink/blink)
cp blink-src/o/blink/blink "$dest/blink"
