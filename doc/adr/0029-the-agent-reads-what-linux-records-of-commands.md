# ADR 0029: The agent reads what Linux records of commands

Status: accepted, 2027-01-02

## Context

On Windows the agent sends every process that starts, as Windows records it.
On Linux it had the journal, where only `sudo` says which command it ran. What
a web server starts once somebody is in it, or what an administrator does after
`sudo -i`, was seen by nobody. Every product Wardeon is measured against shows
it.

## Decision

- **Linux's own audit, through the service that hosts have for it.** `auditd`
  writes `/var/log/audit/audit.log` and the agent follows that file as it
  follows others. It needs no right that it has not already, and where the file
  is missing it waits for it.
- **The agent puts the lines together.** The kernel writes one thing in five to
  seven lines, with texts as hexadecimal digits. The agent makes one event of
  them, with a sentence and the fields that other commands have. A rule
  about a command line then works on it.
- **An event ends at its last line**, or a quarter of a second after the latest
  line if there is none that says so. While one is half read, the position in
  the file is not saved: after a crash some events come twice, and none is cut
  in half.
- **Text is believed only where the kernel writes it.** Names of files and
  programs are chosen by whoever is recorded. They are read as what they are,
  between quotes or as digits, so a file called `uid=0` changes nothing.
- **Everything is bounded**: 16 events open at once, 12 arguments and 4 KiB of
  each text. What is over is cut, and the event says so.
- **Which things are recorded is a file in the package, that nobody loads by
  itself.** The rules of the audit belong to the host. It may have its own, and
  some are made so that they cannot be changed without a restart.
- **What the journal tells too is left out**, such as who signs in, unless the
  journal is not read.

## Alternatives

- **Asking the kernel without the service** (netlink). It needs
  a right over the audit, which an agent that only reads files does not have,
  and a host that has the service would do the work twice.
- **eBPF.** It sees more and costs less for each call. It needs nearly all
  rights, code that is not Rust or a large crate, and a kernel it fits. Worth
  another look for containers.
- **Sending the lines as they are**, for the hub to put together. That is
  more on the network, and the work of all hosts on one.

## Consequences

- Measured: a hundred commands a second, all sent at once, cost the agent 1.8 %
  of one core, where as many lines of any log cost 1.5 %, and no more memory.
  After a pause it catches up at 57,000 commands a second. The service and the
  kernel need time of their own.
- Passwords that somebody types on a command line are stored with it, as on
  Windows.
- A host where the audit has no rules tells little more than before.
