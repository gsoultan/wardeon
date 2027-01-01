# ADR 0018: Programs send events over HTTP with an agent's key

Status: accepted, 2027-01-01

## Context

Not everything worth watching is a host with an agent or a device with syslog.
Containers come and go with their logs on standard output, a function in a
cloud has no disk, and a program somebody wrote knows best itself that somebody
tried to log in. What they have in common is that they, or what collects for
them, can send JSON over HTTP: Fluent Bit, Vector, Logstash, Docker itself, and
every language with its standard library.

They do not agree on the shape. Fluent Bit sends a list, Vector objects with
line feeds between them, Graylog has a format of its own, and most can send to
Splunk's HTTP Event Collector, because that is what customers asked for. Every
product Wardeon is measured against takes several of these.

## Decision

**Three addresses, for what programs send already.** `/intake` takes JSON in any
shape, and lines. `/gelf` takes Graylog's format. `/services/collector` and the
addresses below it answer as Splunk's collector does, so that whatever can send
there can send here by changing the address and the key.

**They are not the API.** The rule that the API is Connect from `proto/` stands:
what the console or a script asks of the hub is a service. These addresses only
take what was fixed by others long ago, answer with a number, and can do
nothing else. They come before the services, since to a server a JSON body at
`/services/collector` looks like a call.

**The key is an agent's key.** A program is added on the Agents page like a host,
has a name, and can be taken away. It is sent as a bearer token, as `Splunk KEY`,
or as a password, for programs that know nothing else. It is checked before what
is sent is read. A session of somebody signed in is no key: otherwise a page of
another site could have a browser send events.

**A program may say which host an event is of**, because what collects for many
hosts has one key. An agent of ours may too, and as with it `agent.name` is always
who has the key, which the hub adds itself and nobody can send. So an event that
names another host still tells who said so. Sources that are the hub's own
cannot be taken.

**What is in the JSON is named as if an agent had read it.** Time, message, host,
level, program and the fields of ECS and of the common loggers get their names,
everything else keeps its own. If the message is a line of something the hub
knows, such as a web server in a container, it is read as that line, so the same
rules see it. The same reader now does it for log files that have JSON lines in
them.

**Nothing is refused for what it says.** What is no JSON is kept as a line. A line
is taken for JSON only if objects are all there is on it: in many logs the start
of a line is for whoever causes it to choose, and one that begins with an
object and goes on must not say what it is with it.

**Everything is bounded.** At most 4 MiB at once, packed or not; 16 MiB held for
all that are sending, and half of it for one; 30 seconds for a body to come. What
is over is refused before it is held. A body is stored in pieces of 256 KiB by
the thread that stores for agents (ADR 0005), and the next piece waits for the
one before, so a large one cannot keep others out. Reading what is broken costs
at most a few times its size, whatever it is made of.

**An answer of 200 means stored.** If a piece cannot be stored, the answer is 503
with `Retry-After`, and all of it should be sent again. Then the pieces that were
stored are there twice, which is better than not at all.

## Alternatives

- **A method of the API for it.** No program in the world would send to it.
- **A listener of its own.** One more port to open, and one more certificate.
  Nothing is won: the key keeps them apart.
- **Keys that can only send to these addresses.** An agent's key can do nothing but
  send events as it is. A second kind would be a second list to look after.
- **Only what Splunk's collector takes**, as most can send it. A program somebody
  writes should not have to know it, and Graylog's libraries cannot.
- **Elasticsearch's `_bulk` and OTLP.** Both are wanted. They are to come after
  this, on top of it.

## Consequences

- A program does not call every minute as our agent does, so nobody is told when
  one goes silent. The Agents page shows it as quiet, and when it last sent.
- What sends with the key of an agent that runs as well does not count as that
  agent calling, or a collector on a host would hide that its agent was stopped.
- Who has a key can send events about any host, as it can with an agent. It is to
  be kept like a password, and the hub is to be reached over TLS.

## Measured (release build, this container, two cores, events of 150 bytes)

| | CPU time an event, all included |
| :--- | ---: |
| `/intake`, 10,000 at once | 3.7 µs |
| `/intake`, 100 at once | 5.1 µs |
| `/intake`, one at a time | 108 µs |
| `/services/collector`, 10,000 at once | 7.2 µs |

What an agent sends costs 4 µs. Memory stayed under 60 MiB for a million events.
A request allocates about 30 times, however many events are in it.
