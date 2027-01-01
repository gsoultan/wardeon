#!/usr/bin/env bash
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT
#
# Gets what is known of vulnerabilities (1.2 GB) and makes the lists of it that
# hubs fetch (ADR 0022): packaging/vulnerabilities.sh TO. A hub takes TO as it
# is, as its WARDEON_HUB_VULNERABILITIES, which is how one without the internet
# has them.
set -euo pipefail
cd "$(dirname "$0")/.."
to=${1:?where to, please}
from=$(mktemp -d)
trap 'rm -r "${from:?}"' EXIT

get() { # NAME URL...: the first that answers
    local name=$1 url
    shift
    for url; do
        if curl -fsSL --retry 5 --retry-all-errors --connect-timeout 20 --max-time 1200 \
            -o "$from/$name" "$url"; then
            return
        fi
        echo "$url did not give it" >&2
    done
    return 1
}

# What Google's Open Source Vulnerabilities has of each system, from those who
# publish them.
for system in Debian Ubuntu 'Red Hat' AlmaLinux 'Rocky Linux' SUSE openSUSE; do
    get "${system// /-}.zip" \
        "https://storage.googleapis.com/osv-vulnerabilities/${system// /%20}/all.zip"
done
# What attackers use, as CISA lists it, there and where it is copied to.
get known_exploited_vulnerabilities.json \
    https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json \
    https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json
# How likely each is used in the next 30 days, as EPSS says.
get epss.csv.gz https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
gunzip "$from/epss.csv.gz"

cargo run --release --locked -p wardeon-vuln-list -- make "$from" "$to"
