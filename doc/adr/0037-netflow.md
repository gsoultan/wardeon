# ADR 0037: NetFlow is read into events, and only from devices

Status: accepted, 2027-01-02

## Context

A log says what a device thought worth a line. NetFlow says of every connection
who spoke to whom, when, for how long and how much, and nearly every router,
managed switch and firewall can send it. It shows what no host and no log does: a
computer without an agent that goes from one to the next, and a gigabyte that
leaves at night. Version 5 has one fixed record, version 9 and IPFIX (RFC 7011)
say now and then what is in theirs.

## Decision

**The hub reads versions 5 and 9 and IPFIX itself**, at an address of its own
(`WARDEON_HUB_NETFLOW`), over UDP, on the thread that takes syslog. Each record is an
event of the device, as a line of its log is, with the fields other events have
for the same: `source.ip`, `destination.port`, `source.bytes` and so on. So threat
lists, countries, search, dashboards and rules work on it at once, and there is no
second store.

**A device is believed by its address, as in ADR 0017**, and nobody else. Of those
who are no device nothing is remembered but that they sent.

**What records mean is kept for each device, and each part of one**, as two may use
a number for different things: 128 descriptions for a device and 1024 in all, the
one not used for longest making room. A record of more than 128 fields, or of no
length, is refused. Records that come before their description are left out. That
is so for the first minutes after a start, for as long as a device takes to say it
again, and raises no alert until it has lasted 40 minutes.

**The time of an event is when it came**, as for a line. A device tells of a
connection when it ends or after some minutes, its clock may be wrong, and the
rules count what happens within a minute. How long it took is in
`event.duration`.

**The way back is marked.** Most devices tell the two ways of a connection as two
records, and nothing in them says who asked. A server that answers 100 clients
would look like a computer that searches the network. So `netflow.reply` is `true` on a
record from a low port to a high one, unless it has the first packet of a TCP
connection and nothing that answers one: somebody who searches from port 53 is
still seen.

**NetFlow does not count as the log of a device that has one.** Turning the log off is
what somebody does first who got into a firewall, and the connections would go on
being told. A device that sends both is missed when its log stops. One that sends
only NetFlow is missed when that stops.

## Alternatives

- **Counting instead of storing**, as a program for traffic does: bytes for each pair
  and minute. It takes a tenth of the space, and cannot answer with whom a computer
  spoke before it was known to be taken over, which is what one asks afterwards.
- **A collector beside the hub**, such as nfcapd. A second program to install, and its
  files would be of no use to the rules.
- **sFlow.** It samples packets, one in a thousand or so. That is good for how much
  goes by and useless for whether somebody knocked. The Devices page says when
  somebody sends it.
- **Options records**, which name interfaces and how much is sampled. Left out until
  somebody needs them. A device that looks at one packet in many therefore tells
  less than there was, and its bytes are not multiplied.

## Consequences

- Nothing proves who sent a packet, as with syslog over UDP. Let only the devices'
  network reach the port.
- Somebody who comes from the internet out of port 443 to remote desktop looks like
  an answer, and that rule does not see it. A firewall's own log does.
- It is a lot: an event for each way of each connection. Where 100 connections end
  each second, day and night, that is about 600 MB a day. On a small disk, have only
  the router to the internet send it.
- A firewall of Cisco's that is asked to tell when connections begin tells each
  twice. The README says to have it tell the end.

## Measured (release build, this container, IPFIX with 25 records a packet)

| | |
| :--- | ---: |
| At 2,000, 10,000 and 50,000 records/s | none lost |
| CPU time a record, all included | 15 to 18 µs |
| On disk, once stored, of addresses and ports picked at random | 35 bytes a record |
| Memory after 750,000 records in 15 seconds | 78 MiB |

The thread allocates nothing for a record. A buffer grows with what waits, as it does
for lines.
