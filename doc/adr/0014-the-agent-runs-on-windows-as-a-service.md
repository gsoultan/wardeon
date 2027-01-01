# ADR 0014: The agent runs on Windows as a service

Status: accepted, 2027-01-01

## Context

The owner asked for Windows Server. Everything the agent does on Linux leans
on Linux: the journal, inotify, a user with one extra right, a package
manager that replaces a running program, and systemd. Windows has something of
its own for each, and attacks on it leave traces in places Linux does not
have: the Security log and the registry.

## Decision

- **One library asks Windows, and it is the only one with `unsafe`.**
  `wardeon-windows` holds every call of a function of the system, small, next
  to why it is right, and behind a function that cannot be used wrongly. What
  is found means nothing there: that is for the agent, which has no `unsafe`.
  The declarations come from Microsoft's `windows-sys`, in the version that
  rustls' certificate check brings already, so the build gets nothing new.
- **Nobody looks again and again.** Windows signals when an event log has
  something new, when something in a watched folder happens and when a watched
  key changes, so the agent sleeps in between. The registry of people who are
  signed in is the exception and is looked at every 10 seconds: a key that is
  listened to is open, and an open key keeps Windows from putting a person's
  registry away when they sign out.
- **What was missed is made up for.** For each log the number and the time of
  the last event are saved, and what files and values were like, so what
  happens while the agent is stopped is told when it is back. A log that was
  cleared is read from its beginning.
- **It runs as LocalSystem, without the rights it does not use.** The
  Security log and other people's files can be read by no lesser account
  without changing rights all over the host. The service asks for one
  privilege of about thirty, so the agent cannot load a driver, read another
  program's memory or act as somebody else, even if it is made to run what it
  should not.
- **Its settings are in `C:\ProgramData\Wardeon`**, which is made with its
  rights from the beginning: the system and administrators, and nobody else.
  A folder by that name that somebody else made is not used.
- **An installer (`.msi`) puts it on a host**, because that is what
  administrators of Windows and their tools hand out to many hosts. It takes
  the hub, the name and the key as properties, and the key is kept out of its
  log. `packaging/msi.sh` makes it on Linux with `wixl` from GNOME's msitools.
- **Windows starts the service again** 5, 30 and then 60 seconds after it falls
  over. With wrong settings it ends and stays so, as on Linux.
- **An update is the program alone.** The agent runs as what may replace it,
  so there is no second service: it checks the signature as everywhere (ADR
  0012) and starts another process of itself that installs. A program that runs
  cannot be overwritten on Windows, but it can be renamed. So the old one is
  put aside, the new one takes its place, and if the new one does not stay up
  the old one is renamed back. It is deleted once nothing runs it. The
  version that Windows lists is changed along with it. An installer takes over
  from whatever is there, unless that is later than its own: it looks at the
  program for that, because Windows only knows of the last installer.
- **The program is one file.** Microsoft's C library is linked into it, so a
  host needs nothing else, and control flow guard is on.
- **Uninstalling keeps the settings and what was seen**, as removing a package
  does on Linux. Delete `C:\ProgramData\Wardeon` to be rid of the key.

## Alternatives

- **An account of its own with the group *Event Log Readers*.** It could
  read the Security log, but not the files that matter, and every folder of
  logs would have to be opened to it by hand.
- **Updates through the installer.** Windows Installer runs one at a time and
  waits for others, cannot tell whether the new version stays up, and needs
  the old installer to go back.
- **WiX, Microsoft's own way to make an installer.** It needs Windows and
  .NET, and its makers ask for a fee. What `wixl` cannot say is four lines of
  SQL.
- **A kernel driver or event tracing** for what programs do. A driver has to
  be signed by Microsoft and can stop the host. Sysmon does it well, and its
  log is read if it is there.

## Consequences

- Windows does not write down everything by itself. Which programs start, and
  with what, is only known with Sysmon or after an administrator turns on
  *Audit Process Creation* and its command lines; the README has the commands.
  The rules that need that say so.
- While the agent runs, the folders above a watched folder cannot be renamed.
- Until the program is signed with a code-signing certificate, Windows names
  no publisher, and an antivirus may take a program that reads logs and
  replaces itself for something else. The agent does not hide from one or
  turn it off: the folder is excluded there by whoever runs it.
- CI installs, updates and removes the agent on Windows Server 2022 and 2025,
  and attacks a real one to see that the rules find it.

## Not yet

- Signing the program and the installer with a certificate.
- Windows on ARM.
- The logs of IIS, which put a day into the name of each file.
