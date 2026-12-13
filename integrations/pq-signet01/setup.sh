#!/usr/bin/env bash
# Disposable x86-64 Linux worker setup for RISC Zero 3.1.0 Signet STARK proving.
set -euo pipefail
cd "$1"
mkdir -p engine compiler
get() {
    curl --fail --silent --show-error --location --retry 3 "https://github.com/risc0/$1" -o "$3.tgz"
    echo "$2  $3.tgz" | sha256sum -c -
    tar xzf "$3.tgz" -C "$3"
}
get risc0/releases/download/v3.1.0/cargo-risczero-x86_64-unknown-linux-gnu.tgz \
    415ca205d4408f5d768b9e4d623f2aac6b869329a6cf965f0c57a88a6dbb5871 engine
get rust/releases/download/r0.1.97.0/rust-toolchain-x86_64-unknown-linux-gnu.tar.gz \
    100b597d605b706bec94e1d32bfaaf5851df8d75173f986d4b56a3e90916be53 compiler
find engine compiler -name r0vm -o -name rustc
