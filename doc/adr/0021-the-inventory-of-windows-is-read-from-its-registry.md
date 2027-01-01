# ADR 0021: The inventory of Windows is read from its registry

Status: accepted, 2027-01-01

## Context

ADR 0020 has the agent tell what is on a Linux host. Windows has no files that say
it. What it has are several ways to ask, and some of them cost a lot, change the
host, or look like an attack.

## Decision

**Programs are read where the list of installed programs reads them**: the `Uninstall` keys
of the registry, for 64 and for 32 bits. Each key says when it was changed, so
once a minute it is enough to look at the names and times of the keys. Updates of
Windows are read among the parts it is made of, and apps of the Store in the list
of who has which.

**What one person has installed counts too**, with whose it is. Many programs install
themselves so, because that needs no administrator, and attackers do it for the
same reason. They are in that person's part of the registry, which Windows has
open only while they are signed in. The agent keeps what it saw last of each, in
a file of its own beside its positions, until the person is removed from the host.

**A change to the programs is told when two looks see the same.** An installer removes the
old version before it brings the new one. So a change is told within two
minutes. If it goes on for more than five minutes it is told as it is.

**Accounts are asked for, and passwords are not.** Windows gives the list of accounts,
groups and members to any program. It does not say whether an account has a
password, only that one may have none. The hashes that would say it are in the
SAM, and a program that opens that is what every antivirus looks for.

**Who administers a host is told even if they have no account on it.** On a computer in
a domain that is mostly a group of the domain. On a domain controller the
accounts are those of the whole domain, which are not of this host, so only its
administrators are told.

**The hub knows an account of Windows by its number** and not by its name: no other one
ever had that number. So a renamed account is told as renamed, and one that
nobody could name while the domain was away is not told as another.

## Alternatives

- **WMI.** `Win32_Product`, which many tools ask, has Windows Installer check and repair
  every program that it lists. The rest of WMI takes a service and a second of
  CPU to say what the registry says at once.
- **Opening the registry files of people who are signed out.** Windows then cannot sign
  them in until the file is closed, and gives them an empty profile.
- **Running `wmic`, `netstat` and `net`.** Each is a process every minute, says things in
  the language of the host, and is what rules of this project look for.
- **The SAM**, as above.

## Consequences

- Programs without an installer are in no list, here as in Windows. They are seen as
  processes, and in the events of programs that start.
- People who have not signed in since the agent was installed are not looked at until
  they do.
- An update of Windows that waits for a restart is not installed yet, and is told
  after it.
- Which program has a port is shown, because the agent runs as the system.
- There is one more rule, for programs that control a host from afar. The names of
  Windows are in the rules that there were.

## Measured (Windows Server 2025 and 2022 in CI)

| The agent | 2025 | 2022 |
| :--- | ---: | ---: |
| Programs, updates and apps | 461 | not counted |
| The look once a minute, in a debug build | 2.4 ms | not measured |
| All of it, in a debug build, besides the 2 s between two looks at the ports | 63 ms | not measured |
| Sent for a whole host, before gzip | 66 KB | 84 KB |
| Memory of its own, the installed agent after all of it | 6.4 MiB | 6.5 MiB |
| The same with the libraries of Windows | 13.2 MiB | 12.0 MiB |
| CPU since it was started, with the first check of 1,000 files | 0.41 s | 0.28 s |
