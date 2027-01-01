# ADR 0024: A host acts on what the hub asks, if its owner lets it

Status: accepted, 2027-01-01

## Context

An alert says that somebody guesses passwords, and then a person signs in to
the host to keep them out. Every product Wardeon is measured against can do
that from its console. It is also the most dangerous thing one can: whoever
takes over such a hub can stop every host it watches, and an agent that can
do anything as root is a better prize than most of what it protects.

Until now no agent could do anything. It may read every file, for the log and
the checks, and it runs as an account of its own without any other right.

## Decision

- **Four things and no others.** An address is blocked, a process is stopped,
  an account is locked, or the host is cut off from all but the hub. There is
  no command to run and no script to send, so a hub that was taken over can
  get in the way and can not get in.
- **The host's owner says which, and by default it is none.**
  `WARDEON_AGENT_RESPOND` is in a file that only root can write. The hub
  cannot change it, and shows for each host what it allows.
- **The agent does not get the right to do it.** systemd listens on a socket
  that only the agent's account may open, and starts a helper for each
  request: one line in, a few out, and it ends. The helper may change the
  firewall, end processes and change the file with the accounts, and nothing
  else. It believes the agent as little as anybody: it reads the same setting
  itself and looks whether what it is asked for makes sense. An idle host has
  no process for it.
- **Some things are refused whoever asks.** An address of the host itself, its
  gateway, whom it asks for names, the hub, and what
  `WARDEON_AGENT_RESPOND_KEEP` names are never blocked. No account with the
  rights of root is locked, nor the agent's. The first process, the kernel's
  and the agent's are never stopped. A host that the hub runs on is never cut
  off.
- **Everything ends by itself**, after at most 31 days, except for a process
  that was stopped. The end is in the kernel's own table, and for an account
  in the file of the helper, so it comes too if the hub is gone for good.
- **A process is named by its number, its name and when it began**, so that
  nobody else's is stopped who got the number meanwhile.
- **The firewall is nftables, in a table of Wardeon's own**, written anew as a
  whole in one step. What others have there is not touched, and cannot let
  through what this drops. A connection that is open already is cut too. After
  a restart of the host or of nftables it is put back. An account is locked by
  an end date in the past, which SSH with keys respects too, unlike a locked
  password, and what it had before comes back.
- **The agent asks and the hub does not call.** One call waits at the hub until
  there is something to do, for up to 5 minutes. A block is in force within a
  second or so, no port is open on the host, and a host with nothing to do
  wakes up once in 5 minutes. Each call says what stands on the host, so the
  hub shows what is so, and what it does not know of is undone.
- **An analyst blocks an address alone; for all else an administrator has to
  agree**, for that stops work. What nobody decides about is dropped after a
  day, and what a host does not come for is after 15 minutes: a block that
  arrives the next morning surprises everybody. Nobody can block the address
  they are at themselves.
- **Nobody does it unseen.** Each step is an event with who, what, where and
  why. What waits for somebody and what failed is an alert. On the host the
  helper writes what it did to the journal, and
  `wardeon-agent respond --list` and `--undo` work there without the hub.

## Alternatives

- **Scripts that the hub sends**, as most do. They can do more, and so can
  whoever gets hold of the hub.
- **The agent as root**, or with the right to change the firewall. It reads
  hostile text all day. What can go wrong there is now one line away from
  root, behind a parser of 100 lines, and not zero.
- **Routes to nowhere, `hosts.deny`, or the firewall that is there**. The first
  do not stop what comes in, the second reaches few programs, and the third
  means to change what somebody else looks after.
- **iptables** for hosts without nftables. Every distribution that is still
  looked after has nftables, and one way is tested better than two.

## Consequences

- It is off until somebody edits a file on each host. The Responses page says
  how while no host allows it.
- It needs the package nftables to block and to cut off. The host says so if it
  is missing, and the package of the agent recommends it.
- Between a restart of nftables and when it is put back, about a second passes.
  A *reload* of a firewall that empties everything, such as `nft flush
  ruleset` by hand, is not seen: then the block is gone until the helper runs
  the next time.
- Whoever can become `wardeon-agent` on a host can ask the helper for what its
  owner allowed there.
- Removing the package undoes what is in force. An agent that is removed in the
  console leaves it to end by itself.
- Windows does the same in another way:
  [ADR 0026](0026-on-windows-the-agent-acts-itself.md).
