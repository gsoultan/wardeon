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
printf 'WARDEON_AGENT_NAME=smoke-01\nWARDEON_AGENT_KEY=%s\nWARDEON_AGENT_CONTAINER_LOGS=on\n' "$key" >>/etc/wardeon/agent.env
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

# What the audit service writes, which only root may read.
[ -s /usr/share/wardeon-agent/audit.rules ] || fail "what to have recorded is not in the package"
[ -e /var/log/audit/audit.log ] || install -D -m 600 /dev/null /var/log/audit/audit.log
sleep 3 # It looks for files that were not there every 2 s.
id="msg=audit($(date +%s).123:4294967000)"
printf 'type=SYSCALL %s: arch=c000003e syscall=59 success=yes pid=7 auid=1000 uid=0 exe="/usr/bin/id" key="smoke"\035SYSCALL=execve AUID="smoke" UID="root"\ntype=EXECVE %s: argc=2 a0="id" a1="%s"\n' \
    "$id" "$id" "$word" >>/var/log/audit/audit.log
says 15 "smoke as root ran id $word" || fail "what the audit records does not reach the hub"

# What Docker does, where there is one, by way of a helper that runs as long as
# it does. No image is fetched for it: the image is a shell in one file.
if systemctl is-active --quiet docker; then
    systemctl is-active --quiet wardeon-agent-containers || fail "nobody listens to Docker"
    box=$(mktemp -d)
    # The usual busybox needs a library that is not in the image.
    apt-get install -y busybox-static >/dev/null
    for name in sh sleep; do cp "$(which busybox)" "$box/$name"; done
    tar -C "$box" -c . | docker import - smoke:1 >/dev/null
    docker run -d --name "$word" --network none --privileged smoke:1 /sleep 600 >/dev/null
    says 15 "Container $word was started from image smoke:1, with all the rights of this host" ||
        fail "a container that is started goes unnoticed"
    docker exec "$word" /sh -c "echo in $word"
    says 15 "In container $word was run: /sh -c echo in $word" || fail "what is run in a container goes unnoticed"
    docker rm -f "$word" >/dev/null
    # What one writes comes under its name.
    docker run -d --name "$word-log" --network none smoke:1 /sh -c "echo wrote $word; exec /sleep 600" >/dev/null
    says 15 "wrote $word" || fail "what a container writes does not reach the hub"
    # The agent looks once a minute which there are.
    for _ in $(seq 90); do
        there=$(call InventoryService/SearchInventory "{\"part\":\"INVENTORY_PART_CONTAINERS\",\"filter\":\"$word-log running\"}")
        [[ $there == *"$word-log"* ]] && break
        sleep 1
    done
    [[ $there == *"$word-log"* ]] || fail "a container is not in the inventory"
    docker rm -f "$word-log" >/dev/null
    # It ends with Docker, does not start it again, and comes back with it.
    systemctl stop docker.socket docker.service
    sleep 2
    systemctl is-active --quiet wardeon-agent-containers && fail "it listens to a Docker that was stopped"
    systemctl is-active --quiet docker && fail "a Docker that was stopped runs again"
    systemctl start docker.service
    sleep 2
    systemctl is-active --quiet wardeon-agent-containers || fail "nobody listens to a Docker that was started"
    rm -r "$box"
fi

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

# Acting on this host, which its owner has to allow.
respond() {
    call ResponseService/StartAction "{\"hosts\":[\"smoke-01\"],\"reason\":\"smoke\",$1}"
}
# Waits for the host to have done the action $1, or for it to be $2.
became() {
    for _ in $(seq 20); do
        call ResponseService/ListActions '{}' | python3 -c 'import json, sys
now = [a for a in json.load(sys.stdin).get("actions", []) if a["id"] == sys.argv[1]]
sys.exit(now[0]["state"] != "ACTION_STATE_" + sys.argv[2])' "$1" "$2" && return
        sleep 1
    done
    call ResponseService/ListActions '{}' >&2
    return 1
}
# Whether the kernel does. Not with grep -q, which goes before nft is done.
holds_back() {
    [[ $(nft list ruleset) == *203.0.113.9* ]]
}
id() { sed 's/.*"id":"\([0-9]*\)".*/\1/'; }
respond '"kind":"ACTION_KIND_BLOCK_ADDRESS","target":"203.0.113.9","minutes":5' | grep -q "does not let the hub" ||
    fail "the hub may act on a host that did not allow it"
which nft >/dev/null || apt-get install -y nftables >/dev/null
printf 'WARDEON_AGENT_RESPOND=all\n' >>/etc/wardeon/agent.env
systemctl restart wardeon-agent || fail "the agent does not start with what is allowed"
for _ in $(seq 20); do
    call ResponseService/ListResponders '{}' | grep -q ISOLATE && ready=yes && break
    sleep 1
done
[ "${ready:-}" ] || fail "the host does not say what it allows"
blocked=$(respond '"kind":"ACTION_KIND_BLOCK_ADDRESS","target":"203.0.113.9","minutes":5' | id)
became "$blocked" IN_FORCE || fail "an address is not blocked"
holds_back || fail "the kernel does not know what is blocked"
useradd -m smoke-user
sleep 600 &
pid=$!
locked=$(respond '"kind":"ACTION_KIND_LOCK_ACCOUNT","target":"smoke-user","minutes":5' | id)
became "$locked" IN_FORCE || fail "an account is not locked"
[ "$(getent shadow smoke-user | cut -d: -f8)" = 1 ] || fail "the account can sign in"
began=$(awk '/^btime/ { boot = $2 } END { print boot }' /proc/stat)
began=$((began + $(sed 's/.*) //' /proc/$pid/stat | cut -d' ' -f20) / $(getconf CLK_TCK)))
stopped=$(respond "\"kind\":\"ACTION_KIND_STOP_PROCESS\",\"target\":\"sleep\",\"pid\":$pid,\"startedUnixNanos\":\"${began}000000000\"" | id)
became "$stopped" DONE || fail "a process is not stopped"
code=0
wait "$pid" || code=$?
[ "$code" = 137 ] || fail "the process ended otherwise: $code"
systemctl restart nftables
again=
for _ in $(seq 20); do # It is put back once nftables has started, not before.
    holds_back && again=yes && break
    sleep 1
done
[ "$again" ] || fail "nobody puts back what was blocked"
call ResponseService/EndAction "{\"id\":\"$blocked\"}" >/dev/null
became "$blocked" ENDED || fail "a block is not undone"
holds_back && fail "the address is still blocked"
# A host is not cut off here, for it has the hub on it. The kernel has to
# take what it would be told, so a network of its own is.
apart=$(mktemp -d)
printf 'wardeon-standing 1\n1 %s000000000 alone 203.0.113.5:7880\n' $(($(date +%s) + 600)) >"$apart/standing"
# shellcheck disable=SC2016
[[ $(STATE_DIRECTORY=$apart WARDEON_AGENT_RESPOND=all WARDEON_AGENT_HUB=https://hub.example.com unshare -n \
    sh -c 'wardeon-agent respond --again && nft list ruleset') == *"203.0.113.5 tcp dport 7880 accept"* ]] ||
    fail "a host cannot be cut off"
rm -r "$apart"

# An upgrade: the same package again.
dpkg -i "$1"/wardeon-hub_*.deb "$1"/wardeon-agent_*.deb
systemctl is-active --quiet wardeon-hub wardeon-agent || fail "an upgrade leaves them stopped"
[ "$(stat -c %a:%U /etc/wardeon/agent.env)" = 600:root ] || fail "others can read the key"

dpkg -P wardeon-agent wardeon-hub
systemctl is-active --quiet wardeon-hub && fail "it runs on after it was removed"
[ -e /var/lib/wardeon-agent ] && fail "the agent left its state behind"
[ -z "$(getent shadow smoke-user | cut -d: -f8)" ] || fail "an account is left locked"
userdel -r smoke-user 2>/dev/null
[ -d /var/lib/wardeon/events ] || fail "removing the hub deleted the events"
rm -rf /var/lib/wardeon
echo "the packages work"
