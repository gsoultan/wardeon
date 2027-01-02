#!/bin/sh
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT

# Builds wardeon-hub, with the console in it, and wardeon-agent as .deb files
# in target/debian. Needs cargo, bun, a C compiler, python3
# and dpkg-dev.
#
# The packages ask for the C library of the machine they are built on or a
# later one, so build them on the oldest system they are for.
#
# For a build that is not a release: WARDEON_VERSION gives it another version,
# and WARDEON_RELEASE_KEYS names a file with the keys it believes updates from.
set -eu
cd "$(dirname "$0")/.."

version=${WARDEON_VERSION:-$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)}
arch=$(dpkg --print-architecture)
out=target/debian
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
export SOURCE_DATE_EPOCH

mkdir -p "$out"
WARDEON_CONSOLE_PARTS=$PWD/$out/console-parts
export WARDEON_CONSOLE_PARTS
(cd ui && bun install --frozen-lockfile && bun run build)
WARDEON_CONSOLE=ui/dist cargo build --release --locked -p wardeon-hub -p wardeon-agent
packaging/licences.py wardeon-hub "$WARDEON_CONSOLE_PARTS" >"$out/wardeon-hub.copyright"
packaging/licences.py wardeon-agent >"$out/wardeon-agent.copyright"

# package PART UNITS READY FIRST PURGE: the units that are enabled beside
# those of the program itself, what must hold for it to be started when it is
# installed, whether its first steps are said only if that does not hold, and
# what a purge does.
package() {
    part=$1 name=wardeon-$1 from=packaging/$1
    root=$out/$name
    rm -rf "$root"
    install -d -m 755 "$root/DEBIAN" "$root/etc/wardeon"
    install -D -m 755 -s "target/release/$name" "$root/usr/bin/$name"
    for unit in "$from/$name"*.service "$from/$name"*.path "$from/$name"*.socket; do
        [ -e "$unit" ] || continue
        install -D -m 644 "$unit" "$root/usr/lib/systemd/system/${unit##*/}"
    done
    install -D -m 644 "$from/sysusers.conf" "$root/usr/lib/sysusers.d/$name.conf"
    install -D -m 644 "$out/$name.copyright" "$root/usr/share/doc/$name/copyright"
    # Only root reads it: the agent's holds its key.
    install -D -m 600 "$from/$part.env" "$root/etc/wardeon/$part.env"
    if [ -e "$from/audit.rules" ]; then
        install -D -m 644 "$from/audit.rules" "$root/usr/share/$name/audit.rules"
    fi
    echo "/etc/wardeon/$part.env" >"$root/DEBIAN/conffiles"
    for script in postinst prerm postrm; do
        sed "s|@NAME@|$name|g; s|@UNITS@|$2|; s|@READY@|$3|; s|@ALWAYS@|$4|; s|@PURGE@|$5|
            /^@FIRST@/ { r $from/first-steps
                d }" "packaging/$script" \
            >"$root/DEBIAN/$script"
        chmod 755 "$root/DEBIAN/$script"
    done
    # The versions of the shared libraries that this very program needs.
    install -d "$out/shlibs/debian"
    printf 'Source: wardeon\n\nPackage: %s\nArchitecture: any\n' "$name" >"$out/shlibs/debian/control"
    shlibs=$(cd "$out/shlibs" && dpkg-shlibdeps -O "../$name/usr/bin/$name" |
        sed -n 's/^shlibs:Depends=//p')
    {
        echo "Package: $name"
        echo "Version: $version"
        echo "Architecture: $arch"
        echo "Maintainer: Gembit Soultan Shirazi <gembit.soultan@gmail.com>"
        echo "Homepage: https://github.com/gsoultan/wardeon"
        echo "Installed-Size: $(du -k -s "$root" | cut -f1)"
        sed "s/\${shlibs}/$shlibs/" "$from/control"
    } >"$root/DEBIAN/control"
    dpkg-deb --root-owner-group -Zxz --build "$root" "$out"
}

package hub "" true no 'echo "wardeon-hub: events and accounts are still in /var/lib/wardeon; delete it if you need neither"'
package agent " wardeon-agent-respond.socket wardeon-agent-respond-again.service wardeon-agent-containers.service" "grep -q '^WARDEON_AGENT_KEY=.' /etc/wardeon/agent.env" yes 'rm -rf /var/lib/wardeon-agent /var/lib/wardeon-respond'
