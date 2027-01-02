# ADR 0036: A helper without a network listens to Docker

Status: accepted, 2027-01-02

## Context

Most servers run their applications in containers now. What Docker is asked to
do there is worth knowing: a container with all the rights of its host is that
host, a shell in one is somebody at work, and whoever finds a Docker that
anybody may use starts a miner. The audit of Linux sees programs, and cannot say
which container they are in or what it was given.

Docker tells it to whoever asks at its socket. That socket has no rights of its
own: who may connect may start a container with the whole disk in it, and is
root. The agent runs as a user of its own, reads files and nothing else, and
talks to the network.

## Decision

- **A program of its own has the socket.** `wardeon-agent containers` is the same
  binary under a unit of its own. It has no network, no rights beyond being the
  owner of the socket, cannot write to the disk, and nobody can talk to it. It
  asks Docker for three things: what happens, how a container is set up, and
  what a volume is. There is no code in it for anything else.
- **It writes to the journal**, one line for each thing worth knowing, and the
  agent reads that as it reads the rest. Nothing new has to keep what the hub
  has not taken yet.
- **Nobody else can say what Docker did.** Anybody on a host may write to the
  journal under any name. The unit an entry is from is journald's word, so only
  lines of this unit become events with the source `wardeon.docker`.
- **It lives as long as Docker.** systemd starts it with `docker.service` and ends
  it with it. A host without Docker runs nothing, and asking can never start a
  Docker that somebody stopped, which connecting to its socket does.
- **What a container has of its host is asked when it is made and when it
  starts.** One that is removed the moment it ends may be gone by the second
  time. Bind mounts are told, and volumes that are in truth a folder of the
  host.
- **Health checks are left out**, by what the container says they are. They come
  every few seconds from every container.
- **HTTP 1.0, written here.** In it an answer is not cut into pieces and ends with
  the connection, which leaves one line to send and a few to skip. The client of
  kinetio-http reads whole answers, and this one never ends.
- **After a pause it goes on where it was.** Docker keeps its last 256 events.

- **What containers write the agent reads itself**, from Docker's own files. It
  may read them already, and nothing that is in them needs the socket. Each
  container's file is followed like any other, from its first byte if it began
  while the agent ran, and let go once it was read to its end and the container
  is gone. Off by default: it can be more than all else a host sends.

- **Which containers there are the agent reads from the same files**, as one more
  part of the inventory (ADR 0020). Once a minute it asks for the time of two files
  of each, and reads them only if one changed. Up to 1,000 on a host, running or
  not. Their environment is left out, for it is where passwords are.

## Alternatives

- **The agent in the group `docker`.** One line in its unit, and whoever finds a
  hole in the agent, or in what it reads, is root on every host.
- **Reading Docker's files.** The agent does that for what containers write. What is run in a container is not in them.
- **A proxy for the socket** that lets only reading through. Another program to
  install and to keep, for what this does by having no other words.
- **eBPF.** See ADR 0029.

## Consequences

- Measured: the helper has under 4 MiB resident, of which 0.3 its own, and no processor time while nothing
  happens.
- A wrong line in Docker's own daemon would be believed. It is root.
- What somebody does through containerd itself, past Docker, is not told.
- Podman has no daemon, writes its events to the journal itself and says less in
  them. It is for another time, as is a Docker that runs as a user.
