#!/bin/bash
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT

# Installs the hub and an agent from the folder $1, which
# packaging/update-make.sh made, and has an administrator update them: to a
# release that works, and to one that does not, which must be undone. Run it as
# root, on a machine with systemd and no Wardeon that may be thrown away.
set -euo pipefail

from=$(cd "$1" && pwd)
hub=http://127.0.0.1:7880
site=$(mktemp -d)
jar=$(mktemp)
python3 -m http.server --bind 127.0.0.1 --directory "$site" 7881 >/dev/null 2>&1 &
server=$!
trap 'kill $server; rm -rf "$jar" "$site"' EXIT

fail() {
    echo "FAILED: $1" >&2
    call UpdateService/GetUpdates '{}' >&2 || true
    cat /var/lib/wardeon-update/*.report >&2 || true
    systemctl status 'wardeon-*' --no-pager >&2 || true
    journalctl -u 'wardeon-*' --no-pager -n 100 >&2 || true
    exit 1
}
call() {
    curl -sS -m 20 -b "$jar" -c "$jar" -H 'content-type: application/json' -d "$2" "$hub/wardeon.v1.$1"
}
# Waits up to $1 seconds until what GetUpdates says holds $2.
updates() {
    for _ in $(seq "$1"); do
        [[ $(call UpdateService/GetUpdates '{}' 2>/dev/null) == *"$2"* ]] && return
        sleep 1
    done
    return 1
}
version() {
    dpkg-query -W -f='${Version}' "wardeon-$1"
}
# Waits up to $1 seconds until the last update of $2 ended as $3, a line of
# what the service reports. Only then is the service sure of it.
ended() {
    for _ in $(seq "$1"); do
        grep -qs "^$3" "/var/lib/wardeon-update/wardeon-$2.report" && return
        sleep 1
    done
    return 1
}
publish() {
    rm -rf "${site:?}"/*
    cp "$from/$1"/* "$site"
    call UpdateService/CheckForUpdates '{}' >/dev/null
    updates 20 "\"latest\":\"$1\"" || fail "$1 is not found"
}
# The code an authenticator app shows for the key $1, now or $2 seconds later.
code() {
    python3 -c 'import base64, hashlib, hmac, struct, sys, time
at = int(time.time()) + int(sys.argv[2])
tag = hmac.new(base64.b32decode(sys.argv[1]), struct.pack(">Q", at // 30), hashlib.sha1).digest()
at = tag[-1] & 15
print("%06d" % ((struct.unpack(">I", tag[at:at + 4])[0] & 0x7fffffff) % 1000000))' "$1" "$2"
}
# Signs in again after the hub was started again: $1 as for code.
sign_in() {
    call AccessService/SignIn "{\"account\":\"smoke\",\"password\":\"$password\"}" >/dev/null
    call AccessService/ConfirmSignIn "{\"code\":\"$(code "$secret" "$1")\"}" | grep -q ROLE_ADMIN ||
        fail "cannot sign in"
}
if dpkg -s wardeon-hub wardeon-agent >/dev/null 2>&1; then
    echo "Wardeon is installed here already" >&2
    exit 1
fi

dpkg -i "$from"/0.0.1/*.deb
echo 'WARDEON_HUB_UPDATES_FROM=http://127.0.0.1:7881' >>/etc/wardeon/hub.env
password=$(wardeon-hub account add smoke)
printf 'WARDEON_AGENT_NAME=smoke-01\nWARDEON_AGENT_KEY=%s\n' "$(wardeon-hub agent add smoke-01)" \
    >>/etc/wardeon/agent.env
systemctl restart wardeon-hub wardeon-agent
call AccessService/SignIn "{\"account\":\"smoke\",\"password\":\"$password\"}" >/dev/null
secret=$(call AccessService/NewSecondFactor '{}' | sed 's/.*"secret":"\([A-Z2-7]*\)".*/\1/')
call AccessService/SetSecondFactor "{\"secret\":\"$secret\",\"code\":\"$(code "$secret" 0)\"}" |
    grep -q ROLE_ADMIN || fail "cannot sign in"

echo "== to a release that works, and then the agent"
publish 0.0.2
call UpdateService/InstallUpdate '{"version":"0.0.2","agents":true}' | grep -q '^{}$' || fail "not asked"
ended 90 hub 'outcome done' || fail "the hub was not updated"
[ "$(version hub)" = 0.0.2 ] || fail "the hub is not what it says"
sign_in 30
updates 60 UPDATE_OUTCOME_DONE || fail "the hub does not know that it was updated"
ended 150 agent 'outcome done' || fail "the agent was not updated"
[ "$(version agent)" = 0.0.2 ] || fail "the agent is not what it says"
updates 90 '"current":1' || fail "the agent does not call with its new version"
[ "$(stat -c %a:%U /etc/wardeon/agent.env)" = 600:root ] || fail "others can read the key"
grep -q UPDATES_FROM /etc/wardeon/hub.env || fail "the settings were replaced"
[ "$(stat -c %a:%U /var/lib/wardeon-update/wardeon-hub)" = 700:root ] ||
    fail "others can change the version to go back to"

echo "== to one that does not"
publish 0.0.3
before=$(systemctl show -p MainPID --value wardeon-hub)
call UpdateService/InstallUpdate '{"version":"0.0.3"}' | grep -q '^{}$' || fail "not asked"
ended 90 hub 'outcome undone' || fail "it was not undone"
[ "$(version hub)" = 0.0.2 ] || fail "the version before is not back"
systemctl is-active --quiet wardeon-hub || fail "the hub does not run"
[ "$(systemctl show -p MainPID --value wardeon-hub)" != "$before" ] || fail "nothing was tried"
# The hub takes each code once.
sleep 31
sign_in 30
updates 30 UPDATE_OUTCOME_UNDONE || fail "the hub does not know that it was undone"
call DetectionService/ListAlerts '{}' | grep -q 'Update of the hub was undone' || fail "nobody is told"

echo "== what was not signed"
# The hub that came back has not looked yet.
publish 0.0.3
printf wardeon | dd of="$(echo "$site"/wardeon-hub_0.0.3_*.deb)" bs=1 seek=1000 conv=notrunc status=none
call UpdateService/InstallUpdate '{"version":"0.0.3"}' | grep -q '^{}$' || fail "not asked"
updates 30 'was changed' || fail "a changed package goes unnoticed"
# Whoever has taken over the hub can write there, and ask as it does.
cp "$site"/* /var/lib/wardeon/update/
touch /var/lib/wardeon/update/ask
ended 30 hub 'why .*is not what was signed' || fail "it was installed"
[ "$(version hub)" = 0.0.2 ] || fail "what was not signed is installed"

echo "== back by hand"
wardeon-agent update --undo
[ "$(version agent)" = 0.0.1 ] || fail "the agent did not go back"
systemctl is-active --quiet wardeon-agent || fail "the agent does not run"
# The hub asks it again, and hears that somebody wants it so.
updates 90 'put back by hand' || fail "the hub does not know that the agent went back"
sleep 20
[ "$(version agent)" = 0.0.1 ] || fail "the agent did not stay with what it was put back to"

dpkg -P wardeon-agent wardeon-hub
[ -e /var/lib/wardeon-update ] && fail "the packages left the old versions behind"
rm -rf /var/lib/wardeon
echo "updates work"
