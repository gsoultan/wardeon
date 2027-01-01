# ADR 0026: On Windows the agent acts itself

Status: accepted, 2027-01-01

## Context

ADR 0024 has a host block an address, stop a process, lock an account or cut
itself off when the hub asks and its owner lets it. On Linux the agent has no
rights and passes that to a helper that systemd starts as root. Windows has no
nftables, no end date that is fit for a lock of an hour, and nothing that
starts a program of the system for each line on a socket.

## Decision

- **The agent does it itself.** It is a service that runs as the system,
  because nobody else may read the Security log and watch the registry. A
  second service would keep nobody out who has the first, and would be one
  more that runs all the time. What is asked for goes through the same code as
  on Linux: what is allowed, what is refused whoever asks, and that it is
  written down before it is done.
- **The setting is the same**, `WARDEON_AGENT_RESPOND` in
  `C:\ProgramData\Wardeon\agent.env`, which only administrators can read and
  change. By default nothing is allowed.
- **Blocking and cutting off go through the Windows Filtering Platform**, on
  which the firewall of Windows is built, in a sublayer of Wardeon's own that
  is asked before all others. So it holds when that firewall is off or a
  policy of the domain replaces its rules, and no rule of somebody else lets
  through what it drops. Each packet is looked at, so a connection that is
  open already is cut. All of it is replaced in one transaction.
- **The filters stay when the agent ends and go when Windows starts again.**
  The agent puts them back when it starts. Filters that only last as long as
  the program would let somebody in who can make it fall over, and filters
  that outlast a restart could cut off a host for good.
- **The agent ends them in time**, for nothing in Windows does. It wakes up
  when the first is over, and it sees to that also after the setting was taken
  away, or else a lock would stay for ever. Linux does so now as well.
- **A process is held by a handle while it is looked at and ended**, so its
  number cannot be somebody else's. Refused are the kernel, the agent, and
  what Windows stops without. An antivirus that Windows protects cannot be
  ended, and the answer says so.
- **An account is disabled**, and what runs for it is ended, at the screen,
  from afar and in the background. Only accounts of the host itself, or of the
  domain on a domain controller. Refused are the built-in administrator,
  `krbtgt`, and the last one who can administer the host. One that was
  disabled before stays so afterwards.
- **Removing the agent undoes all of it**: the installer runs `wardeon-agent
  respond --undo` once the service has stopped. An upgrade does not.

## Alternatives

- **Rules of the Windows Firewall** (`netsh`, `New-NetFirewallRule`). They do
  nothing when it is off, a policy can have them ignored, a connection that is
  open stays open, and to cut off a host means to change the rules of others.
- **A route to nowhere**, as others do. What comes in still arrives.
- **Filters that end with the agent's connection** to the platform. Windows
  cleans up by itself then, which is tempting, but to end the agent would end
  the block.
- **Logon hours** for a lock. They do not put anybody out.

## Consequences

- If the agent is stopped for longer than a block was to last, the block stays
  until it runs again, until Windows starts again, or until an administrator
  runs `respond --undo`.
- A host that passes on packets for others, such as one with virtual machines,
  passes on nothing while it is cut off, for `WARDEON_AGENT_RESPOND_KEEP`
  neither.
- A block needs no program once it is in force. How many there are is bounded
  as on Linux, and a hundred addresses
  share a filter.
- Whoever is signed in through a share or with a ticket of the domain keeps
  that until it ends. The account of a domain is locked at its controller.
- The library with `unsafe` in it (ADR 0014) has two more files, and no more
  dependencies: only more of what `windows-sys` declares.
