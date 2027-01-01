#!/usr/bin/env python3
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT

"""What Wardeon costs a gateway on the same 2 cores and 2 GB. What it
found is in doc/load-test.md.

    cargo build --release -p wardeon-hub -p wardeon-agent --examples
    sudo packaging/load-test.py GATEON VEGETA [ROUNDS]

GATEON is the program of a Gateon release, VEGETA that of
https://github.com/tsenart/vegeta. Needs root, 4 cores and cgroups (1 or 2).

Gateon, the hub and the agent share cores 0 and 1 and 2 GB, with the limits and
weights of their systemd units. Cores 2 and 3 are the world outside: visitors,
the website behind Gateon, and hosts that send events. Visitors send 2,000
requests a second however slow the answers are, so a gateway that falls behind
shows in the latency. Each round has every case once, so that a machine that
drifts changes all of them alike; the table gives the median of the rounds.
"""

import json
import os
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILT = ROOT / "target/release"
SECONDS = 10
VISITORS = 2000
GATE, HUB = "127.0.0.1:8000", "127.0.0.1:7880"
# CPUWeight and MemoryMax of the units; Gateon's has the default weight.
PARTS = {"gateon": (100, None), "hub": (50, 512), "agent": (20, 128)}
# A case: whether Wardeon runs, events a second from other hosts (0 for as
# many as it takes), lines a second that this host writes to a log.
CASES = {
    "without Wardeon": (False, None, None),
    "Wardeon, no flood": (True, None, None),
    "10,000 events/s from other hosts": (True, 10_000, None),
    "10,000 lines/s in a log of this host": (True, None, 10_000),
    "100,000 events/s from other hosts": (True, 100_000, None),
    "as many events as the hub takes": (True, 0, None),
}


class Groups:
    """The small host and its parts as cgroups."""

    def __init__(self):
        base = Path("/sys/fs/cgroup")
        self.two = (base / "cgroup.controllers").exists()
        self.roots = [base] if self.two else [base / "cpu", base / "cpuacct", base / "memory"]
        if self.two:
            (base / "cgroup.subtree_control").write_text("+cpu +memory")
        self.each("small", None, 2048)
        if self.two:
            (base / "small/cgroup.subtree_control").write_text("+cpu +memory")
        for part, (weight, most) in PARTS.items():
            self.each(f"small/{part}", weight, most)

    def each(self, name, weight, most):
        for root in self.roots:
            (root / name).mkdir(exist_ok=True)
        if weight:
            self.set(name, "cpu", "cpu.weight" if self.two else "cpu.shares", weight if self.two else weight * 1024 // 100)
        if most:
            self.set(name, "memory", "memory.max" if self.two else "memory.limit_in_bytes", most << 20)

    def at(self, name, kind, file):
        return (self.roots[0] if self.two else Path("/sys/fs/cgroup") / kind) / name / file

    def set(self, name, kind, file, value):
        self.at(name, kind, file).write_text(str(value))

    def enter(self, part):
        for root in self.roots:
            (root / "small" / part / "cgroup.procs").write_text(str(os.getpid()))

    def cpu(self, part):
        """Seconds of CPU time it has used."""
        if self.two:
            return int(self.at(f"small/{part}", "", "cpu.stat").read_text().split()[1]) / 1e6
        return int(self.at(f"small/{part}", "cpuacct", "cpuacct.usage").read_text()) / 1e9

    def peak(self):
        """The most memory the small host had in use, files it keeps in memory too, in MiB."""
        return int(self.at("small", "memory", "memory.peak" if self.two else "memory.max_usage_in_bytes").read_text()) >> 20

    def remove(self):
        for root in self.roots:
            for name in [*(f"small/{p}" for p in PARTS), "small"]:
                if (root / name).exists():
                    (root / name).rmdir()


def start(command, cores, part=None, **more):
    def before():
        os.sched_setaffinity(0, cores)
        if part:
            groups.enter(part)

    more = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, **more}
    p = subprocess.Popen([str(c) for c in command], preexec_fn=before, **more)
    running.append(p)
    return p


def stop(p):
    if p.poll() is None:
        p.send_signal(signal.SIGTERM)
        try:
            p.wait(20)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    running.remove(p)


def wait_for(url):
    for _ in range(300):
        try:
            return urllib.request.urlopen(url, timeout=2).read()
        except OSError:
            time.sleep(0.1)
    sys.exit(f"nothing answers at {url}; see {work}")


def resident(p):
    """The most memory of its own a program had, in MiB."""
    status = Path(f"/proc/{p.pid}/status").read_text()
    return int(status.split("VmHWM:")[1].split()[0]) / 1024


def write_lines(path, rate, until):
    """Writes to a log as a busy program on the host does; in a process of its own."""
    line = 'Jan  1 12:00:00 web-01 app[812]: request %d took 31 ms for user %d from 10.4.%d.%d\n'
    begin, n = time.monotonic(), 0
    with open(path, "a", buffering=1 << 16) as log:
        while (now := time.monotonic() - begin) < until:
            due = int(now * rate)
            log.writelines(line % (i, i % 977, i % 250, i % 241) for i in range(n, due))
            log.flush()
            n = due
            time.sleep(0.01)
    print(n)


def gateon(program):
    home = work / "gateon"
    home.mkdir()
    conf = {
        "global": {"log": {"level": "info", "format": "json"}, "auth": {"paseto_secret": "only-for-this-test-0123456789abcd", "database_url": "gateon.db"},
                   "waf": {"enabled": True, "paranoia_level": 1, "anomaly_threshold": 5, "audit_only": False},
                   "management": {"bind": "127.0.0.1", "port": "8080", "allowed_ips": ["127.0.0.1/32"]}, "geoip": {"enabled": False}},
        "entrypoints": [{"id": "web", "name": "Web", "address": GATE, "type": 0, "protocol": 0}],
        "routes": [{"id": "site", "name": "Site", "type": "http", "entrypoints": ["web"], "rule": "PathPrefix(`/`)", "service_id": "site", "middlewares": []}],
        "services": [{"id": "site", "name": "Site", "backend_type": "http", "load_balancer_policy": "round_robin", "weighted_targets": [{"url": "http://127.0.0.1:9001"}]}],
        "middlewares": [], "tls_options": [],
    }
    for name, value in conf.items():
        (home / f"{name}.json").write_text(json.dumps(value))
    env = {**os.environ, "GLOBAL_CONFIG_FILE": str(home / "global.json"), "GATEON_DATA_DIR": str(home),
           "GATEON_UPDATE_CHECK": "false", "GATEON_MEMORY_LIMIT": "1536MiB", "GOMAXPROCS": "2"}
    log = open(work / "gateon.log", "a")
    p = start([program], {0, 1}, "gateon", cwd=home, env=env, stdout=log, stderr=log)
    wait_for(f"http://{GATE}/")
    attack = f"http://{GATE}/?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"
    try:
        urllib.request.urlopen(attack, timeout=5)
        sys.exit("Gateon lets an attack through, so its firewall is not in the way of these requests")
    except urllib.error.HTTPError:
        pass
    return p


def visit(vegeta, seconds):
    """Sends what visitors send and returns how it went."""
    targets = work / "targets"
    if not targets.exists():
        targets.write_text("".join(f"GET http://{GATE}/item/{i}?q=shoes+{i}&page={i % 9}\n" for i in range(5000)))
    sent = start([vegeta, "attack", "-targets", targets, "-rate", VISITORS, "-duration", f"{seconds}s", "-output", work / "sent"], {2, 3})
    if sent.wait(seconds + 60):
        sys.exit("vegeta failed")
    running.remove(sent)
    return json.loads(subprocess.run([vegeta, "report", "-type", "json", work / "sent"], check=True, stdout=subprocess.PIPE).stdout)


def wardeon(key):
    """Starts the hub and an agent that follows Gateon's log and app.log."""
    (work / "app.log").write_text("")
    env = {**os.environ, "WARDEON_HUB_DATA": str(work / "hub"), "WARDEON_HUB_UPDATES": "off"}
    hub = start([BUILT / "wardeon-hub"], {0, 1}, "hub", env=env)
    wait_for(f"http://{HUB}/")
    env = {**os.environ, "WARDEON_AGENT_NAME": "web-01", "WARDEON_AGENT_KEY": key, "WARDEON_AGENT_JOURNALD": "off",
           "WARDEON_AGENT_FILES": f"{work}/gateon.log,{work}/app.log", "WARDEON_AGENT_STATE": str(work / "agent/positions")}
    agent = start([BUILT / "wardeon-agent"], {0, 1}, "agent", env=env)
    return {"hub": hub, "agent": agent}


def first_look(key):
    """An agent reads every file it watches once, slowly, when it is new. Waits for that, so it is in no case."""
    parts = wardeon(key)
    begin = time.monotonic()
    while True:
        before = groups.cpu("agent")
        time.sleep(3)
        if groups.cpu("agent") - before < 0.03:
            break
    print(f"The agent's first look at the files it watches took {time.monotonic() - begin - 3:.0f} s "
          f"and {groups.cpu('agent'):.1f} s of CPU time.\n")
    for p in reversed(list(parts.values())):
        stop(p)


def one(case, vegeta, key):
    runs, events, lines = CASES[case]
    found, parts = {}, wardeon(key) if runs else {}
    time.sleep(2)
    extra = None
    if events is not None:
        extra = start([BUILT / "examples/load", HUB, f"{SECONDS}s", *([events] if events else [])], {2, 3},
                      env={**os.environ, "WARDEON_AGENT_KEY": key}, stdout=subprocess.PIPE, text=True)
    if lines:
        extra = start([sys.executable, __file__, "lines", work / "app.log", lines, SECONDS], {2, 3}, stdout=subprocess.PIPE, text=True)
    before = {p: groups.cpu(p) for p in PARTS}
    r = visit(vegeta, SECONDS)
    for p in PARTS:
        found[f"{p} cpu"] = (groups.cpu(p) - before[p]) / SECONDS * 100
    for q in ("50th", "99th", "max"):
        found[q] = r["latencies"][q] / 1e6
    found["failed"] = (1 - r["success"]) * 100
    if extra:
        said = extra.communicate(timeout=60)[0]
        running.remove(extra)
        if extra.returncode:
            sys.exit(f"{case}: the flood failed")
        found["events"] = int(said) / SECONDS if lines else float(said.split(": ")[1].split()[0])
    for name, p in parts.items():
        if p.poll() is not None:
            sys.exit(f"{case}: the {name} stopped")
        found[f"{name} memory"] = resident(p)
    for p in reversed(list(parts.values())):
        stop(p)
    return found


def main():
    program, vegeta, *more = sys.argv[1:]
    rounds = int(more[0]) if more else 5
    start([BUILT / "examples/site", "127.0.0.1:9001"], {2, 3})
    gate = gateon(Path(program).resolve())
    (work / "hub").mkdir()
    (work / "agent").mkdir()
    made = subprocess.run([BUILT / "wardeon-hub", "agent", "add", "web-01"], check=True, stdout=subprocess.PIPE, text=True,
                          env={**os.environ, "WARDEON_HUB_DATA": str(work / "hub")})
    key = made.stdout.split()[-1]
    first_look(key)
    visit(vegeta, 5)  # Warms Gateon up; not counted.
    all_found = {c: [] for c in CASES}
    for n in range(rounds):
        # Another one first each time, so that none is always after the same.
        order = list(CASES)[n % len(CASES):] + list(CASES)[:n % len(CASES)]
        for case in order:
            all_found[case].append(one(case, vegeta, key))
            print(f"round {n + 1}: {case}: " + ", ".join(f"{k} {v:.1f}" for k, v in all_found[case][-1].items()), file=sys.stderr)

    columns = ["50th", "99th", "max", "failed", "events", "gateon cpu", "hub cpu", "agent cpu", "hub memory", "agent memory"]
    print(f"Median of {rounds} rounds of {SECONDS} s, {VISITORS} requests a second. Latency in ms, CPU in % of one core, memory in MiB.\n")
    print("| | " + " | ".join(columns) + " | 99th, lowest to highest |\n| :--- |" + " ---: |" * (len(columns) + 1))
    for case, rs in all_found.items():
        cells = [f"{statistics.median(r[c] for r in rs):,.1f}" if c in rs[0] else "" for c in columns]
        worst = sorted(r["99th"] for r in rs)
        print(f"| {case} | " + " | ".join(cells) + f" | {worst[0]:.1f} to {worst[-1]:.1f} |")
    print(f"\nGateon had at most {resident(gate):.0f} MiB, and all of the small host {groups.peak()} MiB with the files it keeps in memory.")


if sys.argv[1:2] == ["lines"]:
    write_lines(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]))
    sys.exit()
running = []
work = Path(tempfile.mkdtemp(prefix="wardeon-load-"))
groups = Groups()
try:
    main()
    shutil.rmtree(work)
finally:
    for p in list(running):
        stop(p)
    groups.remove()
