# ADR 0016: An exception holds back the alert and not the event

Status: accepted, 2027-01-01

## Context

Some of what rules match is meant to happen: a scanner of one's own, a backup
that logs in every night, a host used for tests. Closing its alert says so once,
and since ADR 0015 the next one comes back as new. Without a way to say "not
this again", people stop reading alerts, or turn the whole rule off. All
products Wardeon is measured against have one, as exceptions, suppressions or
tuning.

It is also the first thing an attacker with an administrator's account would
use. An exception is a hole in what Wardeon watches, and a hole that is too
wide or that nobody remembers is worse than the noise it ended.

## Decision

- **Only the alert is held back.** The event is stored, named and found as if
  there were no exception, so whoever looks into something later finds all of
  it. Removing an exception raises alerts from then on, not about what was
  before.
- **An exception is for one rule or for every rule, and has 1 to 5 conditions
  that all have to hold.** There is none without a condition: that would be a
  rule turned off, which should be said as such. A condition compares a field
  of the event: is, starts with, ends with, contains, or is in a network.
  There are no patterns, so nobody writes one that matches more than they see.
  A part has at least 3 characters, and a network that holds every address is
  refused.
- **For a rule that counts events, a condition can only be about what it counts
  them by.** The alert is raised by the event that happened to be the last.
  If an exception asked for its user name, whether the alert comes would
  depend on which of a hundred names was tried last.
- **What is excepted from every rule is not counted by any.** Otherwise a rule
  that counts by address would still raise its alert about the backup that was
  excepted by address and name together. Other events of that address are
  counted as before, and only those.
- **It has an end unless somebody says otherwise**, 30 days if nobody chooses,
  and a reason that everybody who can sign in can read. One that ended stays
  in the list and says so, until room is needed.
- **Only an administrator makes or removes one.** An analyst works on alerts,
  but what raises none concerns everybody. All can read the list.
- **Nobody makes one unseen.** Making or removing one is an event with what it
  covers and why, and a rule makes an alert of it, which goes out through the
  channels like any other. No exception covers that rule, whether it was made
  in the console or written into the file. One for every rule never covers
  what the hub itself reports, such as guessed passwords to the console or an
  agent that went silent: that takes an exception for the one rule.
- **They are in a file of the hub's folder**, readable for its account only,
  like accounts and channels, in text with a first line that says which
  version wrote it. One with a condition that this version does not know is
  kept and not used: leaving the condition out would make it wider. At most
  500.
- **Each says how often it held something back** and when last, counted from
  when the hub started. One that holds back nothing can go, and one that holds
  back far more than it should is seen. Counting in the store as well would
  write with each such event.

## Alternatives

- **Not storing what is excepted.** It saves room and loses what happened. The
  store drops its oldest by itself.
- **Changing the rule**, as with Sigma's own filters. Rules come with Wardeon
  and are replaced by an update, and a file on the server is not where somebody
  who looks at an alert at night can change something.
- **Closing such alerts by themselves**, as some products do. People are still
  told of each, and the list of closed ones fills up with them.

## Consequences

- A rule that is changed so that it counts by something else, or that is
  removed, leaves its exceptions without effect. The console says so on each,
  and the alerts come again, which is the safe way to fail.
- A condition on something an attacker writes, such as a user agent, covers the
  attacker too. The console says so if no condition names an address or a host.
  It does not refuse it: sometimes there is nothing else.
- A hub older than this one knows nothing of the file and raises all alerts.

## Measured (release build, this container)

Time for one event from the socket to the log, when every event matches a rule
and no exception covers it, which is the most they can cost:

| Exceptions for every rule | Time |
| :--- | ---: |
| none | 3.2 µs |
| 10 | 3.4 µs |
| 100 | 6.5 µs |
| 500 | 19 µs |
| 500, each of five conditions, all but the last holding, in the message | 69 µs |

An event that no rule matches is never compared with one, and exceptions for
one rule cost one look into a table where another rule matches. Looking
allocates nothing.
