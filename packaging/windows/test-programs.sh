#!/bin/bash
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT

# Makes what the test of an installation on Windows needs, in the new folder
# $1: the agent as 0.0.1 and as 0.0.2, which believe a key made here, the
# licences of what is in it, and the test. Run it on Windows, in the bash that comes with git, and then
# test-installers.sh on Linux.
set -euo pipefail
cd "$(dirname "$0")/../.."

mkdir "$1"
# As Windows writes it, for the programs that are given it.
to=$(cd "$1" && { pwd -W 2>/dev/null || pwd; })
# Quicker to build, and the same program otherwise.
export CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
cargo run --quiet --locked -p wardeon-update --bin wardeon-release -- new-key "$to/key" >"$to/keys"
cargo test --locked -p wardeon-agent --test install --no-run --message-format=json |
    sed -n 's/.*"name":"install".*"executable":"\([^"]*\)".*/\1/p' | tr -s '\\' / >"$to/test"
cp "$(cat "$to/test")" "$to/install.exe"
rm "$to/test"
python packaging/licences.py wardeon-agent >"$to/LICENSE.txt"

export WARDEON_RELEASE_KEYS=$to/keys
for version in 0.0.1 0.0.2; do
    mkdir "$to/$version"
    WARDEON_VERSION=$version cargo build --release --locked -p wardeon-agent
    cp target/release/wardeon-agent.exe "$to/$version"
done
