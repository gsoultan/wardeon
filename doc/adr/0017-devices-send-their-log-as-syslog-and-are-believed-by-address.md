# ADR 0017: Devices send their log as syslog and are believed by their address

Status: accepted, 2027-01-01

## Context

A firewall, a switch or a wireless controller sees what no host does: who knocks
at every door, who logs in to the thing that guards all others, and that the log
was turned off. No agent can be installed on one. What they all can do is send
their log as syslog, and every product Wardeon is measured against takes it.

Syslog is a name for several things. RFC 3164 wrote down what was in use, RFC
5424 is a format few devices send, and most makers write something of their own
behind a number in angle brackets. Over UDP each datagram is a line; over TCP
lines end with a line feed, or have their length before them (RFC 6587), and
nothing says which. And none of it says who sent a line. The source address of
a datagram is whatever its sender wrote there.

## Decision

**Only devices an administrator added are believed, by the address they send
from.** A device has a name and 1 to 16 addresses or networks; where two fit, the
smaller network wins. Everybody else is thrown away after one look into a table,
counted, and shown with their first line, so that adding a device is a click
and no search for its address. Nobody is listened to at all until the operator
sets where.

**An event is of the device, whatever its line says.** `host.name` is the name the
administrator gave, and what the line calls itself is kept as `observer.name`.
Otherwise whoever holds one device could write events of every other host. One
that is added as a relay, a server that passes on the syslog of others, is
believed in this too, because there is no other way to tell its lines apart.
`log.source.address` always says where a line came from. An agent and a device
never have the same name.

**What is in the lines of the common makers is named**, as ADR 0004 does for the
logs of a host: who, from where, to where, what was done, and whether it was
allowed. Cisco ASA, Firepower, IOS and NX-OS, FortiGate, Palo Alto, Sophos,
SonicWall, Juniper, MikroTik, UniFi, pfSense, OPNsense, and CEF and LEEF. Each is told
by its own marks in the line and not by a setting, so there is nothing to get
wrong. The line of anything else is stored and found as it is. Twenty rules
come with it, about the devices and about what passes through them.

**One thread reads, and only reads.** Over UDP nobody waits: what the hub does not
read in time is gone. So that thread finds the device, puts the line into the
device's batch and reads on. Naming, rules and the store are done by the thread
that does it for agents (ADR 0005), a batch at a time. At most 4 MiB wait for
it. A connection is not read from while half of that waits, which slows the
sender down and loses nothing; the other half is for datagrams.

**No loss is silent.** What the system threw away before it was read is counted
from `/proc/net/udp`, what found no room is counted for each device, and both
raise an alert, at most one a minute. What cannot be stored yet, as when the
disk is full, is tried again until the hub stops.

**A device can be missed.** Turning the log off is the first thing somebody does
who got into a firewall, and no rule on events can see it. An administrator may
say how long a device is quiet at most, from 5 minutes to 30 days. Nobody else
knows, so there is no default that raises an alert.

**A connection is never closed for being quiet.** What a device says first after a
quiet night would be lost, since it learns only then that nobody is there.
Instead there are at most 20 for an address and 1000 in all, fewer where the
system lets the hub open fewer files, and the one that was quiet for longest
makes room.
TLS has 10 seconds to begin.

**How a connection begins settles how its lines are told apart.** Deciding it for
each line would let somebody who gets a line feed and a number into a log line
swallow the next one.

**TLS only says who the hub is.** Most devices can check a certificate and few can
present one. Whoever can reach the port and send from a device's address is
still taken for it.

## Alternatives

- **Taking lines from anybody**, as most products do with a port that is open.
  Then whoever reaches the port writes the history, and fills the disk until
  what matters is deleted.
- **rsyslog in front, and an agent that reads its files.** It works today, and
  is a second program to set up and watch, files to rotate, and no way to tell
  that a device went silent.
- **A setting for what a device is.** Products ask for it because their decoders
  are large and overlap. It is one more thing to get wrong, and a wrong one
  fails silently.
- **Gathering lines for 5 ms before they are stored.** It saves about a fifth of
  the CPU time between 1,000 and 10,000 lines a second and nothing above or
  below, for a delay on everything. Not done.
- **io_uring with many buffers for datagrams**, which would lose less in a burst.
  One at a time already keeps up with more than such a host is for.

## Consequences

- **Over UDP and TCP without TLS, anybody on the network in between can read and
  write lines, and over UDP anybody who can send from a device's address.** The
  settings and the README say to let only the devices' network reach the port.
  Nothing better can be had from a device that speaks nothing else.
- A device behind an address that changes cannot be told from others there. Its
  network can be added, and then everybody in it is that device.
- Devices behind one NAT share an address. They can be added as one relay, if
  their lines name them.
- The hub may now listen on ports below 1024 (`CAP_NET_BIND_SERVICE`), because
  many devices send to 514 and to nothing else. It has no other right.
- `net.core.rmem_default` decides how much of a burst the system keeps for the
  hub. Linux has 208 KiB, which is about 300 lines. Wardeon does not change it.
- Time is when the line came. Devices write theirs in local time, often without
  a year or a zone and often wrong. The line keeps what it said.

## Measured (release build, this container, FortiGate lines of 337 bytes)

| | |
| :--- | ---: |
| Over TCP, as fast as they come | 116,000 lines/s |
| CPU time a line, all included | 19 µs |
| of it for reading and finding the device | 1.3 µs |
| Over UDP at 10,000 lines/s | none lost |
| Over UDP at 50,000 lines/s | 15 of 300,000 lost, and told |
| On disk, once merged | 20 to 35 bytes a line |
| CPU while nobody sends | 0 |
| Memory with syslog on, before the first line | +0.5 MiB |
| Memory after 1 million lines as fast as they come | 95 MiB |
| The same after 6 million, when stored files are merged | 185 MiB at most |

The last one is above the 100 MiB the hub should stay under. It is not syslog's:
events of agents take it there as well (120 MiB after 12 million). Merging files
keeps the words of the whole new file in memory, and the allocator keeps what
was freed. That is to be put right in the store.

About a fifth of a core at 10,000 lines a second, which is more than a few
hundred busy firewalls of small offices send together. Once warm, a line costs no
allocation, however many come.
