# ADR 0012: Wardeon updates itself from signed releases

Status: accepted, 2026-12-29

## Context

A program that takes events from machines an attacker may control has to be
kept up to date, and one that has to be updated by hand on every host is not.
The owner asked for it on the hub and on the agents. An update is also the
best way in there is: whoever can publish one, or pass one on, runs a program
of their own on every host, as root if the update asks for that.

## Decision

- **Only the signature of a release is believed.** A release is a short text
  that names the version and the size and SHA-256 of each package, and an
  Ed25519 signature of that text. The keys that may sign are compiled in, from
  `crates/wardeon-update/release-keys.txt`. So a mirror may be on plain HTTP,
  an agent may get its package from the hub, and none of them, nor GitHub, can
  do more than hold a release back.
- **Never to an earlier version**, and never past one that a release says it
  needs first. An old release with a known hole stays signed for ever.
- **The hub and the agent still cannot change their own program.** They fetch
  a release, check it, and put it in a folder of theirs. systemd watches one
  file there and starts a service that runs as root, has no network, and
  believes the program that asked as little as anybody: it copies the package
  to a folder only root can change, checks the copy against the signature, and
  installs that copy with `dpkg`.
- **What does not work is undone.** Before it installs, the service makes a
  package of what is there. If the new version does not run for ten seconds as
  one process, the old one is put back and has to do the same. What came of it
  is in a small file that everybody may read. `update --undo` goes back by
  hand, as root, also later; an agent that was put back so is not asked again
  until an administrator has the agents updated anew.
- **The hub looks once a day and tells.** A release that is out raises a low
  alert, once. `WARDEON_HUB_UPDATES=install` has it go there by itself, and
  `off` has it never look. It sends its version and nothing more, and the
  first look is some minutes after the start, not the same for every hub. A
  version that did not work is not tried again until an administrator asks.
- **Agents follow the hub, and get their package from it**, since many can
  reach nobody else. The hub asks them in its answer to a push. One goes
  first; each that comes back with the new version lets one more go at the same
  time, so a hundred take about as long as seven. If more than one in ten
  fail, or one does not come back within 15 minutes, no further one is asked.
  An agent checks the signature itself: a hub that was broken into cannot run
  a program on every host.
- **A downgrade must be possible, so a release may only write what the one
  before it can read.** Adding is fine. Taking something away takes two
  releases: one that no longer needs it, and one that removes it.
- **It is all recorded.** Who asked for an update, what came of it, each agent
  that was updated, and four rules: a version is out, an update of the hub was
  undone, something that is not a release was refused, and an agent could not
  be updated.
- **A release is made by a tag.** A workflow builds the packages, installs
  them as a person would, signs them, and publishes all files at once. The
  private key is a secret of the repository that only that workflow gets, and
  the owner has the file. Its public half has to be in the tree, or signing
  fails.

## Alternatives

- **An `apt` repository.** The right answer for who runs many servers, and
  still possible. It needs a place to keep it and a second signature, does not
  notice that a new version fails, and does not take agents along that cannot
  reach it.
- **The program replaces its own file.** Then whoever takes over the hub can
  replace it as well, and the folder of system programs has to be open to it.
- **Trusting TLS and GitHub instead of a key.** One stolen account would then
  be enough to run a program on every host.

## Consequences

- **Whoever has the private key owns every host.** It is as valuable as all of
  them together. Changing it takes one release that knows both the old and the
  new one.
- **While `release-keys.txt` is empty, nothing updates.** The hub says so on
  the Updates page and does not look.
- The service that installs runs `dpkg` as root, which runs the scripts of the
  package. The signature is what stands before that.
- A hub that is updated is away for a few seconds, and everybody signs in
  again. Agents keep what they have and send it after that.
- Ten seconds of running is what "it works" means. A version that starts and
  then does something wrong is not undone by itself.
- Installed another way than from a package, neither updates itself, and the
  console says so.

## Not yet

- Trying each release against the one before it, in both directions, in CI.
  There is no release to try it with.
- RPM packages.
