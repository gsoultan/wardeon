#!/bin/bash
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT

# Makes what packaging/update-smoke.sh needs, in the new folder $1: packages of
# 0.0.1 that believe a key made here, the release 0.0.2 signed with it, and a
# release 0.0.3 in which neither program works. Takes two builds, and leaves
# packages of 0.0.2 in target/debian that nobody should install.
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir "$1"
to=$(cd "$1" && pwd)
# Quicker to build, and the same program otherwise.
export CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export WARDEON_RELEASE_KEYS=$to/keys
tool() {
    cargo run --quiet --locked -p wardeon-update --bin wardeon-release -- "$@"
}
WARDEON_RELEASE_KEYS='' tool new-key "$to/key" >"$to/keys"
WARDEON_RELEASE_KEY=$(cat "$to/key")
export WARDEON_RELEASE_KEY

for version in 0.0.1 0.0.2; do
    rm -rf target/debian
    WARDEON_VERSION=$version packaging/deb.sh
    mkdir "$to/$version"
    cp target/debian/*.deb "$to/$version"
done
mkdir "$to/0.0.3"
for deb in "$to"/0.0.2/*.deb; do
    name=$(basename "$deb" | sed 's/_.*//')
    dpkg-deb -R "$deb" "$to/broken"
    sed -i 's/^Version: .*/Version: 0.0.3/' "$to/broken/DEBIAN/control"
    cp /bin/false "$to/broken/usr/bin/$name"
    dpkg-deb --root-owner-group -Zgzip --build "$to/broken" "$to/0.0.3" >/dev/null
    rm -rf "$to/broken"
done
tool sign "$to/0.0.2" 0.0.2
tool sign "$to/0.0.3" 0.0.3
