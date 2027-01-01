# ADR 0019: GELF is taken where syslog is, and believed like it

Status: accepted, 2027-01-01

## Context

Docker sends the output of containers as GELF with one setting, and libraries
for most languages write it, because Graylog has had it for over ten years. The
hub takes it over HTTP (ADR 0018), but Docker cannot send it that way: it knows
UDP and TCP.

GELF is JSON with four names of its own. Over TCP a zero byte ends each message.
Over UDP it is more than that: a message is packed with gzip or zlib, and one
that is too long for a packet comes in up to 128 pieces, each with the number of
its message and its place in it. Docker packs and cuts unless told otherwise.

## Decision

**It comes to the address for syslog.** What a line is can be seen: `{` begins
JSON, `<` begins syslog, and two bytes that are no text begin a piece or what is
packed. A port of its own would be one more to open and to explain, for nothing.

**A sender is a device, and believed by its address like any other** (ADR 0017). GELF
says which host a message is from, and nothing proves it. So it is of the device,
and what it calls itself is kept as `observer.name`. Of one that passes on what
others say it is believed, as the host in a line of syslog is. Only the outermost
object can say so: what a program wrote that is inside another never can.

**Nothing of a stranger is unpacked or kept.** Pieces wait and packing costs work, so
the address is looked up first. The Devices page shows that GELF came and from
where, and not what it says.

**A message that is not whole after five seconds is given up**, as in Graylog, counted
for its device and told as an alert like every other loss. Until then its pieces
wait in at most 2 MiB, half of that for one address, and 256 messages. When more
comes the oldest goes, of the one who has too much if somebody has.

**What is small cannot become much work.** A message has at most 128 KiB, as it came
and once it is unpacked, and past 16 KiB it becomes at most 32 times what it came
as. Otherwise 168 bytes cost a millisecond, and anybody who can send from a
device's address over UDP could keep the hub from hearing all others with a
megabit a second.

**A long message is read before it is cut.** An event holds 16 KiB, and JSON that is
cut there has lost the name of the container at its end. So what is longer is
read by the thread that listens, and only then cut. That is rare, so the thread
is still free to listen. All others are read by the thread that stores, as lines
are.

## Alternatives

- **The port 12201, as Graylog has it.** Whoever wants it can have the hub listen
  there: the setting takes any port, and syslog then comes there too.
- **Recommending the Splunk driver of Docker only.** It goes over HTTPS with a key,
  and is the better choice over a network that is not one's own. But it stops a
  container from starting when the hub cannot be reached, unless told not to, and
  many have GELF set up already.
- **Checking the sum at the end of zlib's format.** Each datagram has one already.
- **Unpacking on the thread that stores.** A batch holds text. It would have to
  learn what else a message may be, for a cost that only those pay who pack.

## Consequences

- Over UDP and TCP without TLS everybody on the way can read and change it. The
  README says so, and how to send to the hub over HTTPS instead.
- Over TCP a message longer than 16 KiB is cut like a line, and what comes last in
  it is lost. Docker cuts the output of a container at 16 KiB, so few are.
- A network that loses packets now raises an alert, at most one a minute. For
  lines of syslog nobody can know that it does.
- JSON that comes over the network has the source `json` if it does not name a
  better one. Before, it had `syslog`.

## Measured (release build, this container, an access log of a container in GELF)

| | CPU time a message, all included |
| :--- | ---: |
| Over TCP, as fast as they come (63,000 a second) | 16 µs |
| Over UDP at 10,000 a second | 26 µs |
| The same, packed with gzip | 48 µs |
| 2,000 bytes each, in two pieces, at 5,000 a second | 51 µs |

Memory stayed under 81 MB. Once warm a message costs no allocation, in pieces or
not; unpacking makes about five small tables each time. In a network of one's own
Docker is better told not to pack (`gelf-compression-type=none`).
