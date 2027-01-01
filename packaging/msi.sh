#!/bin/sh
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT

# Makes the installer of the agent for Windows from the program $1 and the
# licences of what is in it $2, and puts both, program and installer, under the
# names a release has them by, in target/msi. Needs wixl and msitools.
#
# For a build that is not a release: WARDEON_VERSION gives it another version.
# It has to be the one that the program was built with.
set -eu
program=$(realpath "$1")
licences=$(realpath "$2")
cd "$(dirname "$0")/.."

version=${WARDEON_VERSION:-$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)}
out=target/msi
name=$out/wardeon-agent_${version}_amd64
mkdir -p "$out"
rm -f "$name.msi" "$name.exe"
# It opens in Notepad, old ones too.
sed 's/\r*$/\r/' "$licences" >"$out/LICENSE.txt"

wixl --arch x64 -D "Version=$version" -D "Program=$program" -D "Licence=$out/LICENSE.txt" \
    --output "$name.msi" packaging/windows/agent.wxs

# What wixl has no words for. The key is not to be in the log of an
# installation, and what is given has to reach the part that runs with every
# right there is.
table() { msiinfo export "$name.msi" "$1" | tr -d '\r'; }
secure=$(table Property | sed -n 's/^SecureCustomProperties\t//p')
for given in HUB NAME KEY CA; do secure="$secure;WARDEON_AGENT_$given"; done
msibuild "$name.msi" -q "UPDATE \`Property\` SET \`Value\` = '$secure' WHERE \`Property\` = 'SecureCustomProperties'"
msibuild "$name.msi" -q "INSERT INTO \`Property\` (\`Property\`, \`Value\`) VALUES ('MsiHiddenProperties', 'WARDEON_AGENT_KEY')"
# With 8192 what the program is given is not in there either.
msibuild "$name.msi" -q "UPDATE \`CustomAction\` SET \`Type\` = 11282 WHERE \`Action\` = 'Setup'"
# The version before is removed as a part of the installation, so that it
# comes back if that fails, and not before it begins.
msibuild "$name.msi" -q "UPDATE \`InstallExecuteSequence\` SET \`Sequence\` = 1501 WHERE \`Action\` = 'RemoveExistingProducts'"
# Those that an update put aside.
msibuild "$name.msi" -q "INSERT INTO \`RemoveFile\` (\`FileKey\`, \`Component_\`, \`FileName\`, \`DirProperty\`, \`InstallMode\`) VALUES ('Before', 'Agent', '*.old', 'INSTALLDIR', 2)"

# An UPDATE that finds nothing to change is no error.
has() { table "$1" | grep -qF "$2" || { echo "$name.msi: no $2 in $1" >&2; exit 1; }; }
tab=$(printf '\t')
has Property "MsiHiddenProperties${tab}WARDEON_AGENT_KEY"
has Property ";WARDEON_AGENT_CA"
has CustomAction "Setup${tab}11282${tab}Program"
has InstallExecuteSequence "RemoveExistingProducts${tab}${tab}1501"
has RemoveFile "Before${tab}Agent${tab}*.old"
has ServiceInstall wardeon-agent

cp "$program" "$name.exe"
ls -l "$name.msi" "$name.exe"
