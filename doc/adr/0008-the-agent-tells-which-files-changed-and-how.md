# ADR 0008: The agent tells which files changed, and how

Status: accepted, 2026-12-29

## Context

Whoever breaks into a host wants to stay on it, and nearly every way to do so
changes a file: a key in `authorized_keys`, a line in sudoers, a job for cron,
a systemd unit, a program put in the place of another. Logs do not say so.
Wazuh finds such changes by reading every file again twice a day, and nearer
to the moment only where that is turned on, folder by folder.

## Decision

- **It is on from the start**, for how the host is set up (`/etc`, `/boot`),
  the programs it runs (`/usr/bin`, `/usr/sbin`, `/usr/local/bin`...),
  systemd's units, crontabs, and the `.ssh` folder of root and of each user.
  Three settings turn it off, or name other paths and exceptions.
- **The kernel says when to look.** Every folder on the list is watched, so an
  agent with nothing to do does nothing. A change is told half a second after
  it began: the few steps in which an editor or a tool replaces a file are one
  change by then.
- **What a file was like is kept**: type, mode, owner, size, times and SHA-256.
  An event says what is different and what it was before. A file is read again
  only if its times, size or number on disk differ. The time its record
  changed is among them, and that one cannot be set back without moving the
  clock of the whole host.
- **It is saved next to the agent's positions**, only once the hub has the
  events. A change is told at least once: also one made while the agent was
  stopped or the hub was away. Everything is looked at when the agent starts
  and once an hour, for what the kernel does not tell of.
- **One thread of its own**, so a slow disk cannot hold up the lines of a log.
- **Nothing waits for the first reading.** The agent looks at what each file is
  like, which takes a second or two, and from then on tells of changes. The
  contents are read after that, a piece at a time between looks at what has
  changed and 25 MB a second at most: half a minute and about 3% of a core on a
  server with 850 MB of programs, and several minutes on one with a few GB.
- **A user cannot use up what the host needs.** Of a path with a `*` in it,
  such as `/home/*/.ssh`, at most 1,000 files are kept track of for each user,
  none larger than 1 MiB is read, and those folders have a watcher of their
  own: however many changes a user makes there, a change to `/etc` is told as
  soon as ever. A test makes tens of thousands to show it.
- **A package being installed is told by its result.** `dpkg` and RPM unpack
  each file next to the old one and then rename it. A file with such a name
  (`ls.dpkg-new`) is left alone for two minutes and told of if it is still
  there. Without this, installing 100 programs that are the same as before
  made 300 events; now it makes none.
- **Rules decide what is an alert**, as for any other event: 20 come with
  Wardeon. Updates of the system change programs too, so that is one alert of
  medium severity for a host however many files are in it.

## Limits

- It says what changed and when, not who did it. Linux tells that only through
  its audit system or fanotify, which need root; alerts from the journal next to it
  (`sudo`, SSH sign-ins) usually answer it.
- Someone with root can stop the agent, or change what it has saved. The hub
  then has the events from before, shows the agent as silent, and gets a
  "File checks began from nothing" if the record is deleted.
- Until a file has been read for the first time, a change to it is told by its
  size and times. The event then has no hash of what it was before, and one that
  was written again just as it was counts as changed.
- A file over 256 MB is told by its size and times only.
- A file is not shown, only its hash and size: a hub that keeps the contents of
  `/etc/shadow` would be worth more to a thief than the host is.
- Folders over 4,096 for the host and as many for users are not watched but
  looked at every 5 minutes. The same goes for all of them where the system has
  no watches left. The agent says so when it starts.

## What it costs

| | |
| :--- | :--- |
| Memory of the agent | 5.9 MB with 3,200 files (4.2 MB without the checks); 20 MB with 50,000, which is the most it keeps track of |
| CPU with nothing changing | none that can be measured |
| Disk | 0.16 KB for each file |
| Allocations for each look at a file, or change told | none, once warm |
