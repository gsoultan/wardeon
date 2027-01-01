#!/bin/bash
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT

# Installs the packages in the folder $1 on this machine, which must run
# systemd and have no Wardeon yet, as somebody following the first steps
# would; checks that a line written to the journal and a new file in /etc can
# be found in the hub, and that somebody is told of an alert; and removes
# them. Run it as root, on a machine that may be thrown away.
set -euo pipefail

hub=http://127.0.0.1:7880
jar=$(mktemp)
trap 'rm -f "$jar"' EXIT

fail() {
    echo "FAILED: $1" >&2
    systemctl status wardeon-hub wardeon-agent --no-pager >&2 || true
    journalctl -u wardeon-hub -u wardeon-agent --no-pager -n 50 >&2 || true
    exit 1
}
call() {
    curl -sS -m 20 -b "$jar" -c "$jar" -H 'content-type: application/json' -d "$2" "$hub/wardeon.v1.$1"
}
# Waits up to $1 seconds for the hub to have an event that says $2.
says() {
    for _ in $(seq "$1"); do
        [[ $(call HubService/SearchEvents "{\"query\":\"\\\"$2\\\"\"}") == *"$2"* ]] && return
        sleep 1
    done
    return 1
}
# The code an authenticator app shows for the key $1.
code() {
    python3 -c 'import base64, hashlib, hmac, struct, sys, time
tag = hmac.new(base64.b32decode(sys.argv[1]), struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
at = tag[-1] & 15
print("%06d" % ((struct.unpack(">I", tag[at:at + 4])[0] & 0x7fffffff) % 1000000))' "$1"
}
if dpkg -s wardeon-hub wardeon-agent >/dev/null 2>&1; then
    echo "Wardeon is installed here already" >&2
    exit 1
fi

dpkg -i "$1"/wardeon-hub_*.deb "$1"/wardeon-agent_*.deb
systemctl is-active --quiet wardeon-hub || fail "the hub does not run once installed"
systemctl is-enabled --quiet wardeon-agent || fail "the agent is not enabled"
systemctl is-failed --quiet wardeon-agent && fail "the agent was started without a key"
curl -sS -m 20 "$hub/" | grep -q '<div id="root">' || fail "the hub has no console in it"

for part in "wardeon-hub react" "wardeon-hub zstd-sys" "wardeon-agent aws-lc-sys"; do
    grep -q "^${part#* } [0-9]" "/usr/share/doc/${part% *}/copyright" || fail "no licence for ${part#* } in ${part% *}"
done

# Listening for devices, on the port they all send to, which only root may do
# otherwise. Before anybody signs in: a restart ends that.
printf '\nWARDEON_HUB_SYSLOG=127.0.0.1:514\n' >>/etc/wardeon/hub.env
systemctl restart wardeon-hub || fail "the hub cannot listen for devices"

password=$(wardeon-hub account add smoke)
key=$(wardeon-hub agent add smoke-01)
sleep 2 # A running hub looks once a second.
systemctl restart wardeon-agent 2>/dev/null && fail "a missing key goes unnoticed"
[ "$(systemctl show -p ExecMainStatus --value wardeon-agent)" = 78 ] || fail "not for the key"
printf 'WARDEON_AGENT_NAME=smoke-01\nWARDEON_AGENT_KEY=%s\n' "$key" >>/etc/wardeon/agent.env
systemctl restart wardeon-agent || fail "the agent does not start with its key"

call AccessService/SignIn "{\"account\":\"smoke\",\"password\":\"$password\"}" | grep -q NEXT_STEP_SET_UP ||
    fail "the password does not fit, or nobody asks for a second factor"
call HubService/GetStatus '{}' | grep -q unauthenticated || fail "a password alone opens the hub"
secret=$(call AccessService/NewSecondFactor '{}' | sed 's/.*"secret":"\([A-Z2-7]*\)".*/\1/')
call AccessService/SetSecondFactor "{\"secret\":\"$secret\",\"code\":\"$(code "$secret")\"}" | grep -q ROLE_ADMIN ||
    fail "cannot sign in"
word="smoke$RANDOM$RANDOM"
for _ in $(seq 20); do
    # Again each time: journalctl may not have been listening yet.
    logger -t smoke "the word is $word"
    sleep 1
    says 1 "the word is $word" && found=yes && break
done
[ "${found:-}" ] || fail "what is written to the journal does not reach the hub"

says 30 "Began to check" || fail "no file is checked"
# The agent reads the settings of this host, as far as its unit lets it.
checks() {
    call ConfigurationService/ListChecks "{\"host\":\"smoke-01\",\"state\":\"CHECK_STATE_$1\",\"limit\":500}"
}
for _ in $(seq 60); do
    [[ $(checks PASSED) == *'"total":'* ]] && set_up=yes && break
    sleep 1
done
[ "${set_up:-}" ] || fail "nobody knows how this host is set up"
! checks UNKNOWN | grep '"unread":true' || fail "the agent may not read some settings"
checks FAILED | grep -q 'mount\.' || checks PASSED | grep -q 'mount\.' || fail "how disks are mounted is not told"

# A program that is told of alerts.
told=$(mktemp)
python3 -c 'import http.server, sys
class Told(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        said = self.rfile.read(int(self.headers["content-length"]))
        open(sys.argv[1], "ab").write(said + b"\n")
        self.send_response(204)
        self.end_headers()
http.server.HTTPServer(("127.0.0.1", 7999), Told).serve_forever()' "$told" 2>/dev/null &
trap 'kill %1; rm -f "$jar" "$told"' EXIT
curl -s --retry 20 --retry-delay 1 --retry-connrefused -m 2 -d . http://127.0.0.1:7999/ || fail "the listener does not start"
call NotificationService/SetChannel '{"channel":{"name":"smoke","enabled":true,"minSeverity":"SEVERITY_MEDIUM",
    "webhook":{"url":"http://127.0.0.1:7999/"}}}' | grep -q whsec_ || fail "cannot say where alerts go"
echo '0 0 1 1 * root true' >/etc/cron.d/wardeon-smoke
says 10 "/etc/cron.d/wardeon-smoke was created" || fail "a new schedule for cron goes unnoticed"
for _ in $(seq 10); do
    grep -q /etc/cron.d/wardeon-smoke "$told" && sent=yes && break
    sleep 1
done
[ "${sent:-}" ] || fail "nobody is told of the alert"
rm /etc/cron.d/wardeon-smoke

# A device that cannot run an agent, and sends its log.
call DeviceService/AddDevice '{"device":{"name":"smoke-fw","from":["127.0.0.1"]}}' | grep -q '^{}$' ||
    fail "cannot add a device"
for over in -d -T; do
    logger -n 127.0.0.1 -P 514 "$over" -t smoke "sent with $over $word"
    says 10 "sent with $over $word" || fail "what a device sends does not arrive ($over)"
done

# An upgrade: the same package again.
dpkg -i "$1"/wardeon-hub_*.deb "$1"/wardeon-agent_*.deb
systemctl is-active --quiet wardeon-hub wardeon-agent || fail "an upgrade leaves them stopped"
[ "$(stat -c %a:%U /etc/wardeon/agent.env)" = 600:root ] || fail "others can read the key"

dpkg -P wardeon-agent wardeon-hub
systemctl is-active --quiet wardeon-hub && fail "it runs on after it was removed"
[ -e /var/lib/wardeon-agent ] && fail "the agent left its state behind"
[ -d /var/lib/wardeon/events ] || fail "removing the hub deleted the events"
rm -rf /var/lib/wardeon
echo "the packages work"
