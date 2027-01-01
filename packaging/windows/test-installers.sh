#!/bin/bash
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT

# Makes the installers for the test of an installation on Windows, in the
# folder $1 that test-programs.sh made. Needs what packaging/msi.sh needs.
set -euo pipefail
cd "$(dirname "$0")/../.."

made=$(realpath "$1")
# 0.0.2 is in between: nobody gets to see what is in it.
mkdir -p "$made/0.0.2"
cp "$made/0.0.1/wardeon-agent.exe" "$made/0.0.2"
for version in 0.0.1 0.0.2 0.0.3; do
    WARDEON_VERSION=$version packaging/msi.sh "$made/$version/wardeon-agent.exe" "$made/LICENSE.txt"
    mv "target/msi/wardeon-agent_${version}_amd64".* "$made/$version"
done
