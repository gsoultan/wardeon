# ADR 0031: Rules change while the hub runs

Status: accepted, 2027-01-02

## Context

A rule could only be written in a file on the hub's disk, and turned off by
writing another with its id. Either took a restart, in which events wait and
half-counted logins are forgotten. So nobody tuned rules, and what a new rule
would find was known only once it raised alerts.

## Decision

- **Three places, each over the one before**: the rules that come with
  Wardeon, those of the operator's folder, and those written in the console. A
  rule takes the place of another by its `id`. The one under it is not
  touched, and runs again when the one over it is removed.
- **A change is read and tested whole before anything is stored.** All rules
  are compiled anew and their own tests run, which takes about 30 ms for those
  that come with Wardeon, on another thread than the one that takes events.
  Then that thread changes over between two batches, and whoever saved waits
  until it has.
- **What was counted stays.** A rule that counts others and is the same as
  before keeps what it has counted, and alerts that are open go on.
- **Refused if a rule that runs would stop.** To turn off a rule that another
  one counts would silence that one too, and nobody would see it. The same for
  a name that another rule refers to. Files that are read again are the
  exception: what cannot run is listed with the reason, as at a start.
- **Tried on what is stored.** A draft is held against up to 30 days of events
  for at most three seconds, and says how often it matches, what it matched
  and how far it got.
- **Only an administrator, and never in secret.** Each change is an event that
  raises an alert with who did it. That one rule cannot be turned off or
  changed: whoever takes over an account would begin there.
- **The text is the rule.** The console stores what somebody typed, comments
  included, so it can be copied to a file and back.

The map of ATT&CK counts what the rules say of themselves in their tags. ATT&CK
19 gave some techniques another id. Rules go on naming the old ones, those of
others for years, so the hub reads both as the one there is now.

## Alternatives

- **A form with fields and conditions** in place of text. It covers the simple
  rules only, and what it makes cannot be shared. Text in the Sigma format can
  be taken from others as it is.
- **Writing into the operator's folder.** Then the hub changes files that
  somebody keeps in version control, and needs the right to.
- **Starting the detection anew with each change.** Simple, and an attacker who
  is guessing passwords gets another nine tries with each.

## Consequences

- While rules change there are two sets in memory for a moment.
- The names and places of techniques are in the console, from ATT&CK 20.2. A
  newer one needs an update of Wardeon; what it does not know is shown apart.
- A technique with a rule is not one that is always found. The map says so.
- No more than 1,000 rules are written in the console, of 64 KiB each at most
  and 4 MiB together. More belong in the folder.
