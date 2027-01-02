#!/usr/bin/env bash
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT
#
# Puts signed lists of vulnerabilities into the release `vulnerabilities` of
# the repository, which is no version of Wardeon: packaging/vulnerabilities-publish.sh DIR
#
# A list is called by what is in it. So those that did not change stay, the
# index goes last, and a hub that has just read the one before still finds all
# it names, for three days.
set -euo pipefail
dir=${1:?which folder, please}
release=vulnerabilities

gh release view "$release" >/dev/null 2>&1 || gh release create "$release" --prerelease \
    --title 'Known vulnerabilities' \
    --notes 'What hubs of Wardeon compare hosts with, new each day. It is no version of Wardeon.

Made from what Debian, Red Hat, SUSE and openSUSE (CC BY 4.0), Ubuntu (CC BY-SA 4.0), AlmaLinux (MIT) and Rocky Linux (BSD) publish, cut down and gathered by OSV, and from CISA and FIRST (EPSS). It stays under the same licences: https://github.com/gsoultan/wardeon#vulnerabilities'

assets() { # JQ
    gh release view "$release" --json assets --jq "$1"
}

there=$(assets '.assets[].name')
new=()
for file in "$dir"/*.list; do
    grep -qxF "$(basename "$file")" <<<"$there" || new+=("$file")
done
if [ "${#new[@]}" -gt 0 ]; then
    gh release upload "$release" "${new[@]}"
fi
gh release upload "$release" "$dir/wardeon-vulnerabilities.txt" --clobber

old=$(date -u -d '3 days ago' +%FT%TZ)
assets ".assets[] | select(.name | endswith(\".list\")) | select(.createdAt < \"$old\") | .name" |
    while read -r name; do
        [ -e "$dir/$name" ] || gh release delete-asset "$release" "$name" --yes
    done
