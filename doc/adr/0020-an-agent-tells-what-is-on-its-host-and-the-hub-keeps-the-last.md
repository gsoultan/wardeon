# ADR 0020: An agent tells what is on its host, and the hub keeps the last

Status: accepted, 2027-01-01

## Context

Whoever runs more than a few hosts asks where a package is installed, which ports
are open and to whom, and who can sign in. Wazuh answers that with what it calls
system inventory, and finds vulnerabilities and bad settings with the same data.
And a package, a port or an account that was not there yesterday is often the
first that is seen of an attacker.

Wazuh's agent looks at everything once an hour and sends all of it. Its hub keeps
it in a database for each agent, and a copy in the indexer. That takes more memory
than our hub has for everything.

## Decision

**The agent reads files and asks the kernel.** `/etc/passwd`, `/var/lib/dpkg/status`,
`/proc` and `/sys` say nearly all of it, without another program and with the right
to read that the agent has anyway. Only `rpm` is asked, where it is there: its
database has had three formats, and two of them are libraries of their own.

**It looks once a minute at what may have changed, and once an hour at all of it.** Who
listens costs little to ask. For packages and accounts a look at the time of a few
files is enough to know that nothing changed. So a new account is an alert
within a minute and not within an hour. A TCP port is gone when two looks miss it, so
that a service that restarts is no news. A UDP port is open when two looks find it:
every program that asks for a name has one for a moment.

**A part is sent only if it is not what the hub has.** There are six: system, network,
packages, ports, processes and accounts. Each is sent whole, for a difference
would need both sides to agree on what there was before. The agent keeps a number
of 64 bits for each, not the part itself. The hub says in its answer to events
that it wants all of it, when it has nothing of a host or somebody asked.

**The hub keeps a file for each part of each host, and nothing in memory** but the names
of the hosts. They are read when somebody asks. TalusDB holds what happened and
deletes the oldest first. The inventory is what is, and must not be deleted so.

**What changed is an event, and rules run on it.** The hub compares what it is told with
what it has. It does that and not the agent, because an agent that was off or is new
knows of no difference. The first time nothing is new. First the events are
stored and then the file is written: if the hub dies in between, the change is
told twice and never not at all. Processes come and go all the time, so they are
no events.

**What cannot be read is not told.** Otherwise a file that is locked for a moment would
be a hundred accounts removed. What did not fit is counted, and then nothing is
told as gone or as new that may be one of those.

**An agent may be in an attacker's hand.** So a list is counted before anything is made
of it: 10,000 packages, 5,000 accounts, 2,000 ports and processes. Two parts at most
are taken at once. A text is cut at 256 bytes, and a command at 1,024. An agent
can only tell of its own host, as with events.

**Commands are told without what looks like a password**, by the name of the option and in
addresses. That is a help and no promise: a program should not be given a
password so.

## Alternatives

- **Looking once an hour, as Wazuh.** An account that is added, used and removed within
  the hour is then never seen.
- **Asking `dpkg-query`, `ss` and `getent`.** Each is a process every minute, on a host
  that is there for something else, and its words change with its version.
- **The inventory in TalusDB**, as events. The newest of each thing would have to be
  looked for among all that were, and the limit on disk would delete a package that
  was installed long ago and is still there.
- **Giving the agent the right to see which program has a port** (`CAP_SYS_PTRACE`). With
  it the agent could read the memory of every process, and so could whoever breaks
  into it. The README says how to give it where that is wanted. Without it the
  account is shown, which the kernel tells everybody.

## Consequences

- Windows tells the same with the same messages (ADR 0021).
- Packages of snap, flatpak, pip and npm are not seen, nor what is in containers.
  Accounts of a directory (LDAP, SSSD) are not either: they are not in the files.
- A hub that is older does not know the call. The agent then waits until a newer one
  asks. A newer hub shows no inventory of older agents.
- There are 8 rules on it, and vulnerabilities can be looked for next.

## Measured (release build, this container: 1,018 packages, 4 cores)

| The agent | |
| :--- | ---: |
| The look once a minute | 0.36 ms of CPU |
| All of it, once an hour | 7.4 ms of CPU |
| More memory, at its highest | 0.1 to 0.5 MiB |
| Sent for a whole host, before gzip | 95 KB |

| The hub, with 100 such hosts | |
| :--- | ---: |
| Taking all of one host | 3.5 ms of CPU |
| The same when nothing is new | 4.8 ms of CPU |
| Finding a package among 101,800 | 38 ms |
| A page of hosts | 2.5 ms |
| More memory | 4 MiB |
| On disk | 98 KB a host |
