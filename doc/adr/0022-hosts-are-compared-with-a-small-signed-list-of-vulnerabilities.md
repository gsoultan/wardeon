# ADR 0022: Hosts are compared with a small signed list of vulnerabilities

Status: accepted, 2027-01-01

## Context

The hub knows every package of each Linux host (ADR 0020). What is known to be wrong
with them is published, but as 1.2 GB in half a million files, and most of it is about
systems that nobody here runs. Wazuh has each server download it all and keeps some
gigabytes of it in a database. On a host with 2 GB of memory that is not possible.

## Decision

**What the makers of a system say about their own packages counts, and nothing else.** They
fix a vulnerability without changing to the version that the program's authors fixed
it in, so the number of the version alone says nothing. Debian, Ubuntu, Red Hat,
AlmaLinux, Rocky Linux and SUSE publish in which version of their own each one is
gone, and where there is no fix. OSV gathers all of it in one form. A match by
the name of a product, as a scanner from outside has to make, is not done.

**The work of reading it is done once a day for everybody, on GitHub.** It makes one
file for each version of a system, at most 400 KB, and one of 5.6 MB with what each
vulnerability is: its score, whether attackers use it (CISA), the chance that they
will within 30 days (EPSS), and the start of its description. A hub fetches the second and
those of the first that its hosts need.

**The list is signed, with a key of its own.** A false list hides what is wrong, or has people
chase what is not. The key is not that of releases, because it is used each night without
anybody looking, and whoever steals it must not be able to install programs. An index
names each file with its SHA-256 and has the signature in it, so there is never a new
index with an old signature. A list older than the one the hub has is refused.

**A folder on the hub's own host is believed without a signature.** It is for hubs without the internet.
Whoever can write there, or change the hub's settings, can do more than that.

**The files are read from disk, a piece at a time.** They are sorted tables that are
searched without loading them, so the hub's memory does not grow with them. In the one
with what each vulnerability is, all the numbers come before all the descriptions. A
comparison needs only the numbers, which are a tenth of it, and was four times slower
when it had to unpack the rest.

**A host is compared when something changed**: its packages, its system, or the files that are
about it. What is found is one file for each host, 16 bytes for each, and only the totals
stay in memory. What the console asks for is read from those files, for at most three seconds.

**What changed is an event, and the hub alone writes it.** An agent cannot say that
something is fixed by sending such an event, only by telling of other packages. Two rules
raise alerts: for what attackers use, and for what is critical and can be fixed. They are about
one package of one host, since that is what somebody then updates.

**A new host does not raise a thousand alerts.** When a host is compared for the first time
there is one event with the totals. Of the rest only what those two rules are about is
told, at most 100.

**A kernel that is installed and not running is told apart.** What the host runs counts, and if what
is installed has the fix, a restart is what is to be done.

## Alternatives

- **The National Vulnerability Database.** It names products and the versions of their authors,
  so most of what it finds on a Linux host was fixed long ago by who publishes the system.
- **Asking OSV about each package.** It works, and tells somebody else what is installed on
  every host, every day.
- **Having each agent compare its own host.** Then each of them needs the list, and a
  host that was broken into says itself that nothing is wrong with it.
- **A database such as SQLite for the list.** It needs a crate that is not ours, in C, for
  what is a search in a sorted file.
- **The signature of releases for the lists too**, as above.

## Consequences

- Programs without a package, and packages of anybody else than who publishes the
  system, are not looked at. They are not shown as free of vulnerabilities either.
- Windows is not in the list. Microsoft publishes the same about its updates, in another
  form, which is a step of its own.
- Red Hat sells support for one minor version for longer. A host that stays on one is
  shown what its updates fixed already, as if it had none of them.
- Systems that are built from another, such as Linux Mint, are not in the list and are shown so.
- The lists are published only once there is a key in `list-keys.txt`. Until then a hub
  says that it has none.

## Measured

A release build, with the settings of its systemd unit, on 4 cores of a Xeon at 2.6 GHz,
and the lists of 2027-01-01: 92,898 vulnerabilities, 66 systems.

| | |
| :--- | ---: |
| Making the lists of the 1.2 GB, 4 cores | 50 s |
| What a hub with Debian 12 and Rocky Linux 9 fetches | 5.8 MB |
| Memory of the hub at its start, without lists and with them | 14.4 and 15.3 MiB |
| While it fetches them over HTTP, at most | 27.6 MiB |
| After it compared two hosts | 18.9 MiB |
| Finding what 1,028 packages of Ubuntu 24.04 have (2,371) | 5 ms |
| The same for a host with 11,539, kept and told of | 26 ms |
| A hundred such hosts: on disk | 18.6 MB |
| A hundred such hosts: memory after comparing them, and after searching | 29 and 31 MiB |
| A page of all of it, and of one host | 0.12 and 0.05 s |
| A search by words, which reads every description | 0.26 s |
| CPU while nobody asks for anything | as without |

What was found was compared with a second program that reads OSV's own files: the same
2,371 on that Ubuntu host. Hosts with 11,539 of them are made up. They run Debian 12 with the
kernel of its first day, whose 10,000 are most of it.
