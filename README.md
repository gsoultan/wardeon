# Wardeon

A self-hosted SIEM with the feature set of Wazuh (agents, log collection,
detection, file integrity, inventory, vulnerability detection, configuration
checks, active response, compliance) that runs in full on a 2 core / 2 GB
host. [What it costs a gateway](doc/load-test.md) on such a host is measured.

Status: pre-alpha. Working today: agents for Linux and Windows that ship log
files, the systemd journal and the event logs of Windows, and tell when a file
or a value in the registry that matters changes, an inventory of each host
(packages, open ports, processes, accounts), how it is set up, and what is known to be wrong with
its packages, syslog from firewalls, routers and switches, what Suricata, Snort and Zeek see on the network, events that containers
and programs send over HTTP, storage and search in TalusDB, detection with Sigma
rules (274 come with it, and you write your own in the console), alerts that show what they are based on and go to
Telegram, email and webhooks, and a console for all of it. People sign in, each agent has a key of its own, and both
can use TLS. The hub and the agents update themselves from signed releases.

## Parts

| Crate | What it is |
| :--- | :--- |
| `wardeon-core` | The event model every part shares: ECS-named fields, severity, and the bounds that keep hostile input from growing memory |
| `wardeon-detect` | Detection: names what is in a log line, and runs Sigma rules on each event in one pass |
| `wardeon-hub` | The server: takes events from agents and Gateon, runs the rules, stores events and alerts in TalusDB, serves the API |
| `wardeon-agent` | Runs on each monitored host, Linux or Windows: ships its log files, its journal or event logs, what changes about files and registry values that matter, what is on the host and how it is set up. On Linux it acts on the host too, if the host's owner lets it |
| `wardeon-windows` | What the agent asks of Windows |
| `wardeon-update` | What a release is, how its signature is checked, and how one is installed and undone |
| `wardeon-vuln` | The list of known vulnerabilities, and which versions of a package have one |
| `wardeon-vuln-list` | Makes and signs that list, once a day on GitHub |

The rules are in [rules](rules), each with the events that test it. The
console is in [ui](ui) (Bun, Vite, React, Mantine). Decisions live in
[doc/adr](doc/adr). Start with
[ADR 0001](doc/adr/0001-two-rust-binaries-on-talusdb-within-2-cores-2-gb.md).

## Build

    cargo build --workspace
    cargo test --workspace
    cargo clippy --workspace --all-targets -- -D warnings
    cd ui && bun install && bun run build && bun test

Both need a C compiler: the hub for TalusDB's compression, and both for the
cryptography of TLS.

The hub serves the console if it is built in, and only the API if not:

    WARDEON_CONSOLE=ui/dist cargo build --release -p wardeon-hub

## Install

`packaging/deb.sh` builds everything into two packages for Debian and Ubuntu,
in `target/debian`. They need the C library of the machine they are built on
or a later one, so build them on the oldest system they are for.

    sudo dpkg -i wardeon-hub_*.deb wardeon-agent_*.deb
    sudo wardeon-hub account add gembit

The second command prints a password; there is no account to begin with. Sign
in at `http://127.0.0.1:7880`, or through Gateon. The first time, the console
shows a QR code for an authenticator app on your phone, and then ten recovery
codes: every account must have a second factor, and it cannot be turned off.
Then add each host on the Agents page: it shows the lines for
`/etc/wardeon/agent.env` on that host, once. After `sudo systemctl restart
wardeon-agent` it is reporting.

Codes depend on the time, so the hub's host must keep its clock right, as
Debian and Ubuntu do by themselves. Whoever has lost both the phone and the
recovery codes sets up a new second factor after

    sudo wardeon-hub account reset-2fa gembit

An account can change everything unless it is added with less: `--analyst`
sees everything and works on alerts, `--viewer` only sees. What an account may
do is changed with

    sudo wardeon-hub account role ann analyst

`wardeon-hub --help` lists what else can be done from a shell.

### Windows

The agent runs on Windows Server 2016, Windows 10 and later. Add the host on
the Agents page, and as an administrator run this where the installer is, with
the address, the name and the key from there:

    msiexec /i wardeon-agent_VERSION_amd64.msi /qb WARDEON_AGENT_HUB=https://siem.example.com WARDEON_AGENT_NAME=web-01 WARDEON_AGENT_KEY=...

The page shows the line with all of that in it, and with the address of the
installer, for a host that reaches GitHub. If the hub's certificate is your
own, add `WARDEON_AGENT_CA=` and the whole path to it. With `/qn` in place of
`/qb` nothing is shown. The agent is a service, *Wardeon agent*; its settings
are in `C:\ProgramData\Wardeon\agent.env` and what it says is in `agent.log`
next to them. After a change, run
`Restart-Service wardeon-agent` in PowerShell, as an administrator.

By default Windows does not write down which programs are started, and many
rules look at that. Turn it on, unless you use Sysmon, which says more and is
read as well:

    auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable
    auditpol /set /subcategory:"{0CCE9227-69AE-11D9-BED3-505054503030}" /success:enable
    reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
    reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f

The first is for programs, the second for scheduled tasks, the third adds what
a program was started with, and the last what PowerShell runs. Passwords that
somebody types into a command line are then in the Security log, and in
Wardeon. In a domain, set the same in a group policy, which wins over these.

If an antivirus stops the agent, exclude `C:\Program Files\Wardeon`. An agent
that was stopped raises an alert at the hub after three minutes. Uninstalling
keeps `C:\ProgramData\Wardeon`, with the key in it.

### Firewalls, routers and switches

What cannot run an agent sends its log to the hub as syslog. Turn that on in
`/etc/wardeon/hub.env` and restart the hub:

    WARDEON_HUB_SYSLOG=0.0.0.0:514

Then add each device on the Devices page with the address it sends from, and
point its syslog at the hub, over TCP if it can. What comes from any other
address is thrown away; the page shows who that was, and you can add it there.
Nothing in syslog proves who sent it, so let only the network your devices are
in reach the port. Over TLS nobody on the way can read or change a line:

    WARDEON_HUB_SYSLOG_TLS=0.0.0.0:6514

Wardeon reads the lines of Cisco ASA, Firepower, IOS and NX-OS, Fortinet
FortiGate, Palo Alto, Sophos, SonicWall, Juniper, MikroTik, UniFi, pfSense and
OPNsense, and CEF and LEEF, which many others can write. It stores and finds
those of any other device too, without naming what is in them. Graylog's GELF
is taken at the same address, packed and in pieces or not, and so is JSON.

A device can raise an alert when it sends nothing for as long as you say. For
a server that passes on the syslog of others, say so when you add it: its
events are then of the hosts its lines name.

Over UDP a line is lost when the hub cannot read it in time. Wardeon counts
those and raises an alert. If that happens in everyday use, send over TCP, or
give the system more room with `net.core.rmem_default` in `/etc/sysctl.d`.

### NetFlow

Routers, switches and firewalls can also tell of every connection that passes
them: who spoke to whom, for how long and how much. Turn that on in
`/etc/wardeon/hub.env` and restart the hub:

    WARDEON_HUB_NETFLOW=0.0.0.0:2055

Add the device on the Devices page if it is not there, and have it send NetFlow
version 5 or 9, or IPFIX, to that port over UDP. Each way of a connection is an
event. Set the device to tell of long connections each minute ("active timeout"),
and to say every few minutes what its records mean ("template refresh"): until it
has, they cannot be read. Of a Cisco ASA, take the events `flow-teardown` and
`flow-denied`.

The rules find a computer that goes from one to the next or tries the ports of
another, remote desktop, file shares and databases that are used from the
internet, and a gigabyte that leaves your network in one connection. The
addresses are held against your threat lists. Use `product: netflow` in rules of
your own.

It is a lot on a busy network. If the disk of the hub is small, have only the
router to the internet send it. sFlow is not read.

### AWS

The hub reads what is done in your accounts of AWS from the bucket that
CloudTrail writes it to, and what GuardDuty found from the bucket it exports to.
There is nothing to install in AWS, and nothing of it has to reach the hub.

1. Turn on a trail for all regions in CloudTrail, if you have none. It writes to a
   bucket. If you use GuardDuty, have it export its findings to S3: to the same
   bucket, or to another one that you add as a second account.
2. In IAM, make a user for Wardeon with an access key and no password, and give it
   this policy, with the name of your bucket in it. GuardDuty always encrypts its
   files with a key in KMS, and a trail may: then the user needs `kms:Decrypt` on
   that key too. The console writes the policy for you.

       {
         "Version": "2012-10-17",
         "Statement": [
           {
             "Effect": "Allow",
             "Action": "s3:ListBucket",
             "Resource": "arn:aws:s3:::my-trail"
           },
           {
             "Effect": "Allow",
             "Action": "s3:GetObject",
             "Resource": "arn:aws:s3:::my-trail/*"
           }
         ]
       }

3. In the console, open Clouds and add the account: the access key, the bucket and
   the region it is in.

The hub looks every five minutes and begins an hour back. AWS writes a file some
five to fifteen minutes after something was done, so that is how late an alert is.
An organization's trail has all its accounts in one bucket: add that once.

The rules raise an alert when root is used, when passwords are guessed, when
somebody turns off CloudTrail or GuardDuty, gives away every right, makes an access
key, opens a port to the internet, makes files public, gives a copy of a disk to
somebody else or sets a key to be deleted, and for what GuardDuty found. Sign-ins are
held against what is usual for a person, and addresses against your threat lists.
Sigma rules with `product: aws` and `service: cloudtrail` work as they are.

### Suricata and Snort

Both listen on a network and know attacks in it. Where one runs on a host with
an agent, have it write its alerts to a file, and name that in
`/etc/wardeon/agent.env`:

    WARDEON_AGENT_FILES=/var/log/suricata/alerts.json

The file `eve.json` that Suricata writes at first would do, but most of it says
only who talked to whom. This leaves that out, in `suricata.yaml`:

    outputs:
      - eve-log:
          enabled: yes
          filetype: regular
          filename: alerts.json
          types: [alert]

Snort 3 has to be told to write how serious an attack is, in `snort.lua`.
Without `priority` Wardeon keeps what Snort saw, but raises no alert for it:

    alert_json = { file = true, limit = 100, fields =
      'timestamp action class priority gid sid rev msg proto src_addr src_port dst_addr dst_port' }

Their lines are read as well: `fast.log` of Suricata, `alert_fast` of Snort, and
what both write to syslog. On OPNsense turn on "Enable syslog alerts" in the
settings of Intrusion Detection, and on pfSense "Send Alerts to System Log" at
the interface of Suricata; then send the system's log to the hub as above.
JSON over syslog is often cut on the way, and then cannot be read.

A serious attack (priority 1) that was not stopped raises an alert, and so does
malware that talks over the network, stopped or not. What is less than that
counts: five different kinds from one address within ten minutes are an alert
too. And an address that attacked and later logs in over SSH or to Windows is a
critical one.

### Zeek

Zeek knows few attacks and writes down everything: who spoke to whom, which
names were asked for, which files went by. Have it write JSON, with this line in
`local.zeek`:

    @load policy/tuning/json-logs.zeek

Then name the logs you want on the host it runs on. These are the ones that come
with rules:

    WARDEON_AGENT_FILES=/opt/zeek/logs/current/notice.log,/opt/zeek/logs/current/dns.log,/opt/zeek/logs/current/conn.log,/opt/zeek/logs/current/dce_rpc.log,/opt/zeek/logs/current/smb_files.log,/opt/zeek/logs/current/kerberos.log

`conn.log` and `dns.log` are large on a busy network: an entry for each
connection and each name. Begin with the others if the disk of the hub is small.
Every other log of Zeek is read as well, for searching and for rules of your
own, and Sigma rules with `product: zeek` work as they are.

The rules find what Zeek calls an attack, a computer that searches your network,
programs put on other computers and started there, tickets collected to guess
passwords from, and data hidden in DNS. The addresses in all logs and the names
in `dns.log` are held against your threat lists; add `files.log` for files that
went by, and `ssl.log` for the names of web servers.

### Who ran what on Linux

Linux can record every command, with who typed it: also once they are root,
and also those of a web server that somebody broke into. Its audit service
writes that down, and the agent sends it. On each host that has an agent:

    sudo apt install auditd
    sudo cp /usr/share/wardeon-agent/audit.rules /etc/audit/rules.d/wardeon.rules
    sudo augenrules --load

On Red Hat, Fedora and SUSE the package is `audit`. The agent sees by itself
that the log is there.

`eve as root ran cat /etc/shadow` is then an event, with the two names, the
program, its parent and its folder in fields of their own. Besides commands,
that file has the kernel record modules that are loaded, another kernel that is
started, processes that take hold of others, and programs that from then on run
as their owner. Ten rules look at it, for instance for a web server that runs a
shell, or a program that is in no file. Rules of Sigma with `service: auditd`
work too. Searching for `user.audit.name = "eve"` shows what eve did, under
whatever name.

What is typed on a command line is in there, and so are passwords that somebody
types there. Where programs connect to can be recorded as well, which is a lot:
take away the `#` in the last line of that file.

### What Docker does

Whoever may use Docker is root on its host, so Wardeon tells what is done with
it: which containers start and what of the host they have, what is run in them
with `docker exec`, files that are copied out of them, images that are fetched
or written to a file, and containers that fail. There is nothing to set up. The
package brings a second service, `wardeon-agent-containers`, that runs as long as
Docker does. It has Docker's socket and no network; the agent has the network
and not the socket.

`Container shop was started from image shop:4, with all the rights of this
host` is such an event. Twelve rules look at them, for instance for a container
that can write to `/etc` of its host, one that can give orders to Docker, and a
shell that is opened in one. A dashboard of its own shows the rest. Commands
that a container runs to see whether it is well are left out, for they come
every few seconds.

It reaches the agent through the journal. Where that is not read
(`WARDEON_AGENT_JOURNALD=off`) nothing of it is sent. Podman and a Docker that is
not root's are not told of yet.

### Containers, functions and your own programs

What can send JSON over HTTP needs no agent. Add it on the Agents page, which
gives a key, and have it send to the hub:

    curl https://siem.example.com/intake -H "Authorization: Bearer KEY" \
      -d '{"service":"shop","level":"warning","message":"login failed","user":"ann","client_ip":"203.0.113.9"}'

One object, many after another, a list of them, or plain lines: all are taken,
packed with gzip or not, up to 4 MiB at once. Time, host, level, program, user
and addresses are recognised by the names that common loggers give them, and
fields of ECS are kept as they are. Every other field can be searched for by its
own name. If the message is a line that Wardeon knows, such as one of a web
server, it is read as that.

The agent reads what the containers of Docker write, if it is told to. In
`/etc/wardeon/agent.env`, `on` for all of them or some by name:

    WARDEON_AGENT_CONTAINER_LOGS=shop,web-*

Each is found within two seconds after it starts, and is read from its first
line. Only one that Docker removes again before that is missed. Its events carry its name, and what a web server in it
writes is read as that of any other. It is off until you turn it on, because
containers can write a lot and the hub keeps events as long as they fit. This
reads the files that Docker keeps by itself (its log drivers `json-file` and,
with the journal, `journald`), not those of the driver `local`.

Containers can also send their output themselves, which needs no agent, each
under its name:

    docker run --log-driver=splunk --log-opt splunk-url=https://siem.example.com \
      --log-opt splunk-token=KEY --log-opt tag={{.Name}} ...

In a network of your own they can send it as GELF to where
[syslog](#firewalls-routers-and-switches) goes. That needs no key, but the host
of Docker has to be on the Devices page, and nothing on the way is secret:

    docker run --log-driver=gelf --log-opt gelf-address=udp://siem.example.com:514 \
      --log-opt gelf-compression-type=none ...

Fluent Bit:

    [OUTPUT]
        Name    http
        Match   *
        Host    siem.example.com
        Port    443
        Tls     On
        Uri     /intake
        Format  json
        Header  Authorization Bearer KEY

| Address | Takes |
| :--- | :--- |
| `/intake` | JSON in any shape, and lines |
| `/gelf` | Graylog's GELF, from its libraries for most languages |
| `/services/collector`, `/services/collector/raw` | What Splunk's HTTP Event Collector takes. Anything that can send there can send here |

The answer is 200, or 202 for GELF, once the events are stored. 503 means to
send them again later. Give each program a key of its own: then each has its
name on the Agents page, and one that was given away can be taken back alone.

## Inventory

The Inventory page lists the hosts with an agent, and finds on which of
them a package, an open port, a process, an account or a container is. The page
of a host shows what machine it is and how it is connected too. An agent looks once a minute at
packages, ports, accounts and containers, and once an hour at the rest, and tells only what
changed. "Look again" on the page of a host makes it look at all of it at once.

What is new, gone or changed of packages, ports and accounts is an event with the
source `wardeon.inventory`, and rules run on it: another account with the user ID
of root, one that signs in without a password, a port the web server's account
opened, a tool of attackers or one to control the host from afar that was
installed, and a defence that was removed are alerts.

Passwords in the commands of processes are left out as far as the agent can tell
them. Whoever may look at the console sees all the rest.

Containers are those of Docker, running or not: what each runs and as whom, its
image, since when it runs or how it ended, the ports that lead into it, and what
it has of its host. The filter `privileged running` finds those that may do all
their host may, and `docker.sock` those that can give orders to Docker. The
agent reads that from Docker's own files and needs no right to use Docker. It
never tells what is in the environment of a container. If Docker keeps its files
elsewhere, say so with `WARDEON_AGENT_CONTAINER_FOLDER`.

On Windows, packages are what the list of installed programs shows, also of one
person, apps of the Store and the updates of Windows. Accounts are those of the
host itself and whoever else administers it, such as a group of its domain.
Whether an account has a password is not known if Windows says that it may have
none.

On Linux, which program has a port is not shown for most: the kernel tells that only to
who may look into every process, and the agent may not. To let it, run
`sudo systemctl edit wardeon-agent` and add the lines below. Whoever breaks into
the agent can then read all that is in memory, too.

    [Service]
    AmbientCapabilities=CAP_SYS_PTRACE
    CapabilityBoundingSet=CAP_SYS_PTRACE

## Configuration

The Configuration page shows how each host is set up. 61 checks are about Linux: who
can sign in over SSH and how, who becomes root, how passwords are kept, who may
read and change the files that matter, what the kernel and the network let
through, and whether there is a firewall, updates and a log. 44 are about Windows:
SMB, NTLM and Remote Desktop, what keeps passwords in memory, UAC, services,
printing, domain controllers, and whether the firewall, Defender, updates and
recording are on. One is about the agent: whether it watches files. Each check says why it matters, what to do, and which controls of NIST SP 800-53 it is part of. Those that
fail come first, the worst before the others.

Agents tell the settings and the hub judges them, so a new check holds at once for
every host, also for one that is turned off. An agent runs no command for it, and no
hub can ask it to. It looks once a minute, and tells only what changed. What could not
be read is shown as not known, and never as passed.

A host that gets worse or better is an event with the source `wardeon.configuration`. What
makes a check of medium severity or more fail is an alert. What an administrator decides to
live with, on one host or on all, no longer counts and raises no alert. It stays on
the page with who decided it and why.

To write checks of your own, or to change one of these, put them into the folder that
`WARDEON_HUB_CHECKS` names. [doc/checks.md](doc/checks.md) says how, and names every
setting that agents tell.
[ADR 0023](doc/adr/0023-the-hub-judges-settings-that-agents-tell.md) says how it works.

## Unusual behaviour and risk

The hub remembers from which countries, on which hosts and at which hours each account
signs in, and which programs run on each host. After two weeks a sign-in from a new
country, to a new host or in the middle of the night raises an alert, and so does a
program that never ran on a host. Only sign-ins that succeed count, so whoever guesses
passwords teaches it nothing. It keeps hashes, in at most 2 MiB. The rules are in
`rules/behavior.yml`, and can be changed or turned off like any other. To find the
events, search for `exists(wardeon.first)`.

The Risk page says where to look first. Each host and each account gets a score from 1
to 100 from its open alerts of the last seven days: the more severe and the more recent,
the more each adds, and closing an alert takes it off. Select one to see which rules it
comes from, each with its latest alert.
[ADR 0035](doc/adr/0035-the-hub-remembers-what-is-usual-and-adds-up-what-is-not.md) says
how both work.

## Compliance

The Compliance page holds what the hub knows against PCI DSS, HIPAA, GDPR, NIST SP
800-53, ISO 27001, SOC 2, CIS Controls and NIS 2: how hosts are set up, whether rules run
that look for what is asked for, whether somebody is told of alerts and takes them up,
and how long events are kept. Each requirement fails, holds or is not known, and the
page says why, and what people have to show themselves. Filter it by the name of the
hosts that a framework is about, and print it or save it as a PDF.

It lists only what Wardeon can see something of. Each framework asks for more, so nobody
complies because everything on the page holds.

To write a framework of your own, or to change one of these, put it into the folder that
`WARDEON_HUB_COMPLIANCE` names. [doc/compliance.md](doc/compliance.md) says how.
[ADR 0034](doc/adr/0034-a-standard-is-held-against-what-the-hub-knows.md) says why it
works this way.

## Vulnerabilities

The Vulnerabilities page shows what is known to be wrong with the packages of each
Linux host: how bad it is, whether attackers use it, and which version removes it.
Those that attackers use come first, then those that can be fixed. The page of one
host says what to do there, and when a restart is all that is left to do.

Once a day the hub gets a small list of what Debian, Ubuntu, Red Hat, AlmaLinux,
Rocky Linux and SUSE say about their own packages, and compares each host with it. It
does so again when the packages of a host change. Agents have nothing more to do, and nothing
about your hosts leaves the hub. What it fetches says which systems they run, and no more.

What is found, can be fixed since, or is gone is an event with the source
`wardeon.vulnerability`. Two rules raise alerts: a host has one that attackers use, and
a critical one can be fixed. When a host is compared for the first time, the rest
is told in one event.

A hub that cannot reach the internet takes the list from a folder. Make it on
another machine, which downloads 1.2 GB, and copy the folder over as often as you like:

    packaging/vulnerabilities.sh /srv/vulnerabilities
    WARDEON_HUB_VULNERABILITIES=/srv/vulnerabilities   # in hub.env

Or copy the [published one](https://github.com/gsoultan/wardeon/releases/tag/vulnerabilities)
to a web server of your own and give its address. A hub takes from the web only what is
signed with the key in [list-keys.txt](crates/wardeon-update/list-keys.txt).

What is not found: programs that did not come as a package, and packages from
anybody else than who publishes the system. Windows is to come.
[ADR 0022](doc/adr/0022-hosts-are-compared-with-a-small-signed-list-of-vulnerabilities.md)
says how it works.

To publish the lists, make their key once and keep its file safe:

    cargo run -p wardeon-vuln-list -- new-key FILE

Add the line it prints to `list-keys.txt`, and make what is in the file the secret
`WARDEON_LIST_KEY` of the environment `lists` on GitHub. From then on the workflow
"Vulnerabilities" publishes them each night.

The lists are made from these, cut down to the systems, packages, versions, scores and
the start of each description, and stay under the same licences:

| From | What | Licence |
| :--- | :--- | :--- |
| [Debian](https://security-tracker.debian.org), [Red Hat](https://access.redhat.com/security), [SUSE and openSUSE](https://www.suse.com/security) | What is wrong with their packages, and what fixes it | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) |
| [Ubuntu](https://ubuntu.com/security) | The same | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| [AlmaLinux](https://errata.almalinux.org) | The same | MIT |
| [Rocky Linux](https://errata.rockylinux.org) | The same | BSD |
| [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | What attackers use | Free for all |
| [FIRST](https://www.first.org/epss) | The chance that one is used within 30 days (EPSS) | Free for all, with its name |

[OSV](https://osv.dev) gathers the first four.

## Threat lists

Others publish which networks criminals use, which servers command stolen computers and
what bad files are like. The hub holds every event against the lists you choose on the
Threat lists page, and raises an alert when

- a host of yours talked to an address or a domain on one, or asked for the address of
  such a domain,
- somebody signed in from an address on one,
- a file on one turned up.

That an address on a list knocked at your door is no alert, as on the internet they do all
day. The event says so, in `threat.feed.name`, and a rule of your own can use it.

Spamhaus DROP, Feodo Tracker and the exits of Tor are offered by name and need no account.
Any other works that is text with an address, a network, a domain or the MD5, SHA-1 or
SHA-256 of a file in each line, as CSV and JSON lines are too. If its address has a key of
yours in it, nobody is shown it again. You can also write a list of your own. There can be
20 lists with 500,000 entries together, and they are kept in `threats` in the hub's data.
No list is got unless you add it, and what your hosts do is told to nobody.
[ADR 0027](doc/adr/0027-every-event-is-held-against-lists-of-what-is-bad.md) says how it
works.

## Countries

Events say in which country their addresses are, in `source.geo.country_iso_code` and
`destination.geo.country_iso_code`, and the console shows its name. Rules, exceptions and
searches can use it: `source.geo.country_iso_code = "NL"`.

Once a month the hub gets a list of all addresses for that and looks in it itself, so
nobody is told which ones you meet. It is [IP Geolocation by DB-IP](https://db-ip.com),
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). A hub without the internet
takes it from a file, which you copy there each month from
[DB-IP](https://db-ip.com/db/download/ip-to-country-lite):

    WARDEON_HUB_COUNTRIES=/srv/dbip-country-lite-YYYY-MM.csv.gz   # in hub.env, as it stands here

`YYYY-MM` stands for the month. Any other file or address works as well whose lines are
the first address, the last one and the two letters of the country, packed with gzip or
not. `off` does without. [ADR 0028](doc/adr/0028-the-hub-knows-the-country-of-an-address-by-itself.md)
says why it is done like this.

## Rules

The console lists every rule with what it looks for. An administrator writes
new ones there in the [Sigma](https://sigmahq.io) format, changes those that
come with Wardeon, and turns off what says nothing useful. Before a rule is
saved it can be tried on up to 30 days of stored events: it shows how often it
would have matched, and on what. From then on it runs, without a restart and
without losing what other rules have counted so far. A rule that another one
counts cannot be turned off alone, and every change is itself an alert.

Files in the folder of `WARDEON_HUB_RULES` work as well, for rules that you
keep in version control. Choose Read the folder again after you change them.
[ADR 0031](doc/adr/0031-rules-change-while-the-hub-runs.md) says what takes the
place of what.

The ATT&CK map shows which of the 227 techniques of
[MITRE ATT&CK](https://attack.mitre.org) your rules look for and which of them
alerts told of, and leads to both. © 2026 The MITRE Corporation. This work is
reproduced and distributed with the permission of The MITRE Corporation.

## Dashboards

Five come with Wardeon: security at a glance, sign-ins, web and WAF, changes on hosts,
and firewalls and network. Analysts add their own on the Dashboards page, from nothing or
as a copy of another, and everybody who can sign in sees them. A panel shows one number,
how something was over time, the largest groups of a field, or the latest events, of the
events a search finds or of alerts. Each leads to what it counted, and can be shown as a
table or downloaded as CSV.

The hub counts when somebody looks, for at most three seconds a panel and the latest
first. If there was more than it had time for, the panel says since when it counted.
[ADR 0032](doc/adr/0032-dashboards-are-questions-the-hub-counts-when-asked.md) says why it
works like this.

A search that is needed again is kept under a name with the button Keep on the Search
page, for everybody.

To keep one as it is now, print it or save it as a PDF from its page.

## Reports

An administrator can have a dashboard sent every day, week or month, at a time of their
choice, through one of the channels below. Each report is of the time since the one before.
An email shows it in full, Telegram gets the most important of each panel, and a webhook
gets every number. A channel can be for reports alone, without alerts.

A report that is due while the hub is off is sent once it is back. One that cannot be sent
is tried again, and after four times in a row that is an alert. The time is kept as so many
hours ahead of UTC, so it does not follow clocks that change for the summer.
[ADR 0033](doc/adr/0033-a-report-is-a-dashboard-sent-when-it-is-due.md) says why it works
like this.

## Notifications

The Notifications page has new alerts sent to a Telegram chat, by email or to
a webhook, each from the severity you choose. For Telegram, write to
[@BotFather](https://t.me/BotFather) to make a bot, add it to a group or write
to it, and the page finds the chat. For email, give your provider's SMTP
server; many want an app password. A test shows at once whether it works.

A webhook gets each alert as JSON, signed as
[Standard Webhooks](https://www.standardwebhooks.com) says, whose libraries
check it in most languages. The key for that is shown once, when the webhook
is added. The body looks like this:

```json
{
  "type": "alert.opened",
  "timestamp": "2026-12-29T14:03:09Z",
  "data": {
    "id": "1885919459049947136",
    "severity": "high",
    "severity_number": 4,
    "title": "SSH password guessing",
    "description": "…",
    "rule_id": "…",
    "tags": ["attack.credential-access", "attack.t1110"],
    "about": [{ "name": "source.ip", "value": "203.0.113.7" }],
    "about_many": false,
    "hosts": ["web-01"],
    "source": "sshd",
    "message": "Failed password for root from 203.0.113.7 port 52222 ssh2",
    "matched": [{ "field": "message", "value": "…", "test": "…" }],
    "events": 10,
    "opened": "2026-12-29T14:03:09Z",
    "first_event": "2026-12-29T14:02:58Z",
    "last_event": "2026-12-29T14:03:09Z",
    "url": "https://wardeon.example.com/alerts/1885919459049947136"
  }
}
```

What is in `message`, `about` and `matched` was written by whoever caused the
event. While a server is away the hub waits, for up to a day. A report comes as
`report.sent`, with `panels` of the same numbers that the console shows.
[ADR 0013](doc/adr/0013-new-alerts-are-sent-to-people-and-programs.md) says
how it works.

## Working on alerts

A new alert is nobody's. Take it, and it is in progress with your name on it;
hand it over, and it is with somebody else; close it, and say whether it was
handled, expected or a false alarm. Notes stay with it, and its page shows who
did what and when. On the Alerts page you select several and do the same for
all of them. What happens again after an alert was closed is another alert.
[ADR 0015](doc/adr/0015-what-people-do-about-an-alert-is-kept-with-it.md) says
how it works.

If an alert needs nobody, such as that of a scanner of your own, an
administrator opens it and chooses Do not raise again: for which rule, for
which address, network, account or host, until when, and why. Such events are
still stored and found. The Exceptions page lists them with how much each held
back, and every change to them is itself an alert.
[ADR 0016](doc/adr/0016-an-exception-holds-back-the-alert-and-not-the-event.md)
says what an exception can and cannot cover.

### Incidents

An attack raises several alerts: passwords being guessed, then a login, then a new
account with root's rights. The hub puts them together as they are raised, and the
Incidents page shows each attack as one line, and what happened in order of time, with
what people did about it in between.

An alert joins an incident that changed within the last day and is about the same
address, or one that changed within the last hour and is about the same host or the same
account. Two addresses on one host stay two incidents, as a gateway sees those of
everybody. Accounts that every host has, such as `root`, say nothing. Alerts that are no
attack, such as an update that is missing, take no part. What alerts share is a guess, so
an incident hides none of them, and an analyst can move alerts to another incident, to a
new one or to none. The hub leaves those where they were put.

Taking an incident up, handing it over and closing it does that to all its alerts. Once
all are closed it is over, and what happens next is another incident.
[ADR 0030](doc/adr/0030-alerts-of-one-attack-are-one-incident.md) says why it works like
this.

## Acting on a host

From an alert, from the page of a host and on the Responses page the hub has a host
block an address, stop a process, lock an account, or cut itself off from all but the
hub. Each host's owner has to allow it first, in `/etc/wardeon/agent.env`, or on
Windows in `C:\ProgramData\Wardeon\agent.env`:

    WARDEON_AGENT_RESPOND=all
    WARDEON_AGENT_RESPOND_KEEP=198.51.100.0/24

then `sudo systemctl restart wardeon-agent`, or `Restart-Service wardeon-agent`. Instead of `all` it can be some of
`block,stop,lock,isolate`. The second line names addresses that are never blocked and
that still reach the host when it is cut off: put in where you administer it from.
On Linux blocking and cutting off need the package `nftables`.

A Gateon gateway blocks addresses too, and there on every entrypoint and route: turn on
Let the hub block addresses in its dashboard, under Settings, Integrations, Wardeon. Its
token is the key of an agent you add here under the gateway's sender name.

An analyst blocks an address alone. For all else an administrator has to agree. It is
done about a second later and ends by itself after the time you choose, also if the hub
is gone. The Responses page shows what is in force, and undoes it. So does the host
itself:

    sudo wardeon-agent respond --list
    sudo wardeon-agent respond --undo

and as an administrator on Windows
`& "$env:ProgramFiles\Wardeon\wardeon-agent.exe" respond --list`.

[ADR 0024](doc/adr/0024-a-host-acts-on-what-the-hub-asks-if-its-owner-lets-it.md) says
how it works, and what is refused whoever asks, and
[ADR 0026](doc/adr/0026-on-windows-the-agent-acts-itself.md) what is different on
Windows.

A playbook has hosts do that by themselves as soon as one of its rules raises an alert:
block the address, lock the account, or cut off the host that the alert is about.
An administrator sets one up on the Playbooks page, and can try it on the alerts of the
last seven days first. It asks an administrator each time unless told not to, acts on
so many alerts an hour and no more, and leaves alone whom you name and where anybody
who is signed in comes from. What somebody undid, here or on the host, it does not do
again within a day.
[ADR 0025](doc/adr/0025-a-playbook-acts-on-what-an-alert-is-about.md) says why.

## Updates

The hub looks for a new version once a day and raises an alert when one is
out. The Updates page installs it, and then brings the agents to the same
version, one first and more once that went well. A version that does not work
on a host is undone there. From a shell on the hub's host:

    sudo wardeon-hub update
    sudo wardeon-hub update --undo

and `sudo wardeon-agent update --undo` on that of an agent. Nothing is
installed that was not signed with the key in
[release-keys.txt](crates/wardeon-update/release-keys.txt), wherever it came
from. [ADR 0012](doc/adr/0012-wardeon-updates-itself-from-signed-releases.md)
says how it works.

To publish a version, set it in `Cargo.toml`, merge that, and push the tag
`v` and the version. The first time, make the key and keep its file safe:

    cargo run -p wardeon-update --bin wardeon-release -- new-key FILE

Add the line it prints to `release-keys.txt`, and make what is in the file the
secret `WARDEON_RELEASE_KEY` of the environment `release` on GitHub.

## Settings

Installed from a package, they are in `/etc/wardeon/hub.env` and
`/etc/wardeon/agent.env`, and on Windows in
`C:\ProgramData\Wardeon\agent.env`. A value that makes no sense stops the program and names the setting.

| Hub | Default | |
| :--- | :--- | :--- |
| `WARDEON_HUB_LISTEN` | `127.0.0.1:7880` | Where it listens |
| `WARDEON_HUB_DATA` | `/var/lib/wardeon` | The folder for events and alerts |
| `WARDEON_HUB_DISK_MIB` | `5120` | The most disk events may take; the oldest are deleted first |
| `WARDEON_HUB_KEEP_DAYS` | `90` | How long events are kept |
| `WARDEON_HUB_RULES` | none | A folder with Sigma rules of your own, read at the start and when you ask for it in the console. One with the id of a built-in rule takes its place |
| `WARDEON_HUB_CHECKS` | none | A folder with checks of your own of how hosts are set up. One with the id of a built-in check takes its place |
| `WARDEON_HUB_COMPLIANCE` | none | A folder with frameworks of your own for the Compliance page. One with the id of a built-in framework takes its place |
| `WARDEON_HUB_WORKERS` | `1` | Threads that answer requests |
| `WARDEON_HUB_CONNECTIONS` | `500` | The most connections open at once. About twice as many agents fit, since each needs one for half of the time |
| `WARDEON_HUB_CONNECTIONS_EACH` | `100` | The most of them from one address, other than from the hub's own host |
| `WARDEON_HUB_TLS_CERT` | none | Its certificate, then those up to a root, in PEM. With a key too, it speaks TLS and nothing else |
| `WARDEON_HUB_TLS_KEY` | none | The certificate's private key, in PEM |
| `WARDEON_HUB_SYSLOG` | none | Where devices send their log as syslog or GELF, over UDP and TCP, such as `0.0.0.0:514` |
| `WARDEON_HUB_SYSLOG_TLS` | none | Where they send it over TLS, such as `0.0.0.0:6514` |
| `WARDEON_HUB_SYSLOG_TLS_CERT` | the hub's | The certificate for that, if the hub itself has none or another |
| `WARDEON_HUB_SYSLOG_TLS_KEY` | the hub's | Its private key |
| `WARDEON_HUB_UPDATES` | `tell` | `tell` looks for a new version once a day and raises an alert, `install` also installs it, on the agents too, and `off` never looks |
| `WARDEON_HUB_UPDATES_FROM` | the releases on GitHub | Where it looks: a folder on a web server with the files of a release |
| `WARDEON_HUB_COUNTRIES` | DB-IP's list | Where the list of the countries of addresses is: an address on a web server, a file on this host, or `off` |
| `WARDEON_HUB_VULNERABILITIES` | the list on GitHub | Where the list of known vulnerabilities is: an address on a web server, a folder on this host, or `off` |
| `WARDEON_HUB_TELEGRAM` | `https://api.telegram.org` | Where Telegram's bot API answers, if you run a server of your own for it |

An agent calls every minute, whether it has something to send or not. One that
has not for three minutes raises an alert, and so does its return.

Connections past the limits are refused at once, which raises an alert with the
address they came from. Raise the second one if many agents reach the hub
through one address, as behind a NAT or a proxy on another host.

Keep the hub on `127.0.0.1` behind Gateon, or give it a certificate: without
either, passwords and keys cross the network as they are. A proxy that is not
on the hub's host is not believed about who it speaks for, so failed sign-ins
through it count for all its clients together.

| Agent | Default | |
| :--- | :--- | :--- |
| `WARDEON_AGENT_HUB` | `http://127.0.0.1:7880` | The hub |
| `WARDEON_AGENT_KEY` | none | The key the hub gave this agent. It does not start without one |
| `WARDEON_AGENT_NAME` | the host's name | The name its events carry; the one the key was made for |
| `WARDEON_AGENT_CA` | the system's | Certificates to check an `https://` hub with, in PEM, if the hub's is your own |
| `WARDEON_AGENT_INSECURE_HTTP` | `off` | Whether it may send its key to another machine without TLS |
| `WARDEON_AGENT_FILES` | none | Log files to follow: absolute paths with commas between them, at most 256 |
| `WARDEON_AGENT_JOURNALD` | on where systemd runs | Whether to read the journal |
| `WARDEON_AGENT_AUDIT` | `on`, on Linux | Whether to send what Linux's audit service writes to `/var/log/audit/audit.log`, or where else that is |
| `WARDEON_AGENT_AUDIT_SKIP` | what the journal tells too, if that is read, and `NETFILTER_CFG,BPF` | The kinds of its records to leave out, with `*` for all that begin so |
| `WARDEON_AGENT_CONTAINERS` | `on`, where Docker runs | Whether to tell what Docker does, or where its socket is |
| `WARDEON_AGENT_CONTAINER_LOGS` | `off` | Whether to send what containers write: `on`, or names with commas between them, where `*` is any text. At most 128 at once |
| `WARDEON_AGENT_CONTAINER_FOLDER` | `/var/lib/docker/containers` | Where Docker keeps its containers. On Windows `C:\ProgramData\docker\containers` |
| `WARDEON_AGENT_INTEGRITY` | `on` | Whether to tell of files that are created, changed or deleted |
| `WARDEON_AGENT_INTEGRITY_PATHS` | `/etc`, `/boot`, the folders of system programs and of systemd's units, crontabs, and `.ssh` of root and of each `/home/*` | Which, with all that is below them: absolute paths with commas between them, at most 64. A `*` is any one name |
| `WARDEON_AGENT_INTEGRITY_SKIP` | what changes by itself, such as `/etc/mtab` | Which of those not |
| `WARDEON_AGENT_INVENTORY` | `on` | Whether to tell what is on the host |
| `WARDEON_AGENT_RESPOND` | `off` | What the hub may have done here: `all`, or some of `block`, `stop`, `lock` and `isolate` with commas between them |
| `WARDEON_AGENT_RESPOND_KEEP` | none | Addresses and networks that are never blocked, and that still reach the host when it is cut off |
| `WARDEON_AGENT_START` | `end` | Where to begin a file it has not seen: `end` or `beginning` |
| `WARDEON_AGENT_MAX_LINE` | `16384` | The longest line kept, in bytes; longer ones are cut |
| `WARDEON_AGENT_STATE` | `/var/lib/wardeon-agent/positions` | Where it saves how far it has read, or `off`. What files were like is saved next to it, in `baseline` |

On Windows there are these as well, no journal, and other defaults for what is
checked:

| Agent on Windows | Default | |
| :--- | :--- | :--- |
| `WARDEON_AGENT_EVENT_LOGS` | Security, System, Application, PowerShell, Defender, the firewall, Sysmon, tasks, Remote Desktop, WMI, AppLocker and OpenSSH | The event logs to send, by the names `Get-WinEvent -ListLog *` shows |
| `WARDEON_AGENT_EVENT_SKIP` | what Windows writes again and again | The events to leave out, as `Security:4634,4658,System:7036` |
| `WARDEON_AGENT_INTEGRITY_PATHS` | drivers, scheduled tasks, the programs Windows starts with and those that can be started before anybody signs in, what runs when somebody signs in, PowerShell's profiles and the keys of SSH | As above |
| `WARDEON_AGENT_REGISTRY` | `on` | Whether to tell of values in the registry that are created, changed or deleted, where files are checked |
| `WARDEON_AGENT_REGISTRY_PATHS` | `usual`: what starts by itself, services, how people sign in, and the switches of Defender, the firewall and Remote Desktop | Which: a key, `KEY:value\|value` for some of its values, or `KEY\**` for all below it |
| `WARDEON_AGENT_REGISTRY_SKIP` | none | Which of those not |
| `WARDEON_AGENT_STATE` | `C:\ProgramData\Wardeon\positions` | As above. The programs of people who are not signed in are kept next to it, in `programs` |

## License

MIT. See [LICENSE](LICENSE).
