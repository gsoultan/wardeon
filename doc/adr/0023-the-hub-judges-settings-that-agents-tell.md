# ADR 0023: The hub judges the settings that agents tell

Status: accepted, 2027-01-01

## Context

Most hosts that are broken into were not attacked with anything new. Root could sign in with a
password, an account became root without one, or there was no firewall. Wazuh checks
for that with files of rules that it sends to its agents, and a rule may name a command that the agent
then runs as root. Whoever takes over the manager, or writes such a file, runs commands
on every host. Agents of Wardeon take no command from the hub, and run without the
rights of root.

## Decision

**An agent tells settings, and does not know what is right.** It reads the files and the parts
of `/proc` that say how the host is set up, and tells what is set by name, such as
`sshd.permitrootlogin`, with the file it is in and for whom it holds. That is one more part of the
inventory (ADR 0020), so it is looked at once a minute and sent when it changed. It takes
0.8 milliseconds and is about 4 KB. Which names there are is fixed in the agent. A
hub cannot ask for another file, and no value is told that could be a secret.

**What programs make of their files is worked out on the host.** The SSH server takes the first
value it finds, sudo the last, and both read further files. A search for a line, as
checks of other products do, is wrong whenever there is an `Include` or a `Match`.

**On Windows the settings are values of the registry**, with what the accounts of the host need to sign in. A policy of the
domain comes before what was set on the host. Much of what nobody set depends on which Windows it is: since 24H2
it signs SMB by itself, in some editions and in one direction on servers. The agent knows which Windows it
is on, so it tells what holds there. Where Windows leaves no trace of what it chose, as for the protection of
LSASS on Windows 11, it says that nobody knows.

**The checks are data, on the hub.** A check says on which hosts it is about something, what each setting has to be, and
what holds when it is not set. There are 105 in the program, 61 for Linux and 44 for Windows. A file in a folder of the operator can add
some and replace these. They are written for Wardeon in its own words. The benchmarks of CIS may be
copied only for what earns no money, so each names the controls of NIST SP 800-53 instead, which are in the public domain.

**Nothing of what comes of it is stored.** Judging a host takes about as long as reading its file,
so it is done when somebody asks. A new check holds at once for every host, and for one that is
turned off as well.

**What is not known is not passed.** A file the agent could not read, or a setting that is nothing that could be
judged, makes a check unknown. So does a pass when not all settings of a host fit.

**What got worse or better is an event, and the hub alone writes it.** The settings before and
after are judged by the same checks, so a new version with more of them raises nothing. An agent
cannot say that it passes other than by telling other settings. The first time a host is
looked at there is no event: what was wrong before is on the page, not in two hundred alerts.

**A risk is accepted by an administrator, with a reason**, for one host or all. The check is
still done and shown. It goes when the agent of the host is removed.

## Alternatives

- **Checks that agents run, sent by the hub.** Then a new check can look at anything, and a hub that
  was broken into can read anything.
- **OpenSCAP.** It has far more checks. It has to be installed on each host, runs for a minute,
  and takes hundreds of megabytes of memory.
- **Keeping what came of each check over time.** The events say what changed and when. A curve of the
  score can be made of them later.

## Consequences

- A setting that no agent tells yet needs a new version of the agent. Checks that
  need no new one are a file on the hub.
- An agent that was taken over can tell settings that are not so, as it can with everything else it tells.
- What is set in a running program and not in its files is not seen, except for the
  kernel, which is asked itself.
- What Windows keeps nowhere in the registry needs a function of its own in the agent: whether a password
  has to be complex, what is audited, and whether a disk is encrypted are not told yet.
