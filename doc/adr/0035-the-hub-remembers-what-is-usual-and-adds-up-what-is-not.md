# ADR 0035: The hub remembers what is usual, and adds up what is not

Status: accepted, 2027-01-02

## Context

A rule knows what is bad for everybody. It does not know that Ann works from
Jakarta, by day, on two hosts, so a stolen password that works the first time
raises nothing. Products that learn what is usual answer this with models of each
person that take gigabytes of memory, weeks of work and a score nobody can
explain. And once there are many small alerts, somebody has to say which host to
look at first.

## Decision

**The hub remembers what it saw, and a rule says what of it is worth an alert.**

- It remembers from which countries, on which hosts and at which hours each
  account signs in, and which programs run on each host. Not how often.
- Once it has known an account or a host for 14 days and saw it on 5 of them, an
  event with something that was not there in the last 90 days says so, in the
  field `wardeon.first`: `country`, `host`, `hour` or `program`. An hour needs 15
  days, and the hours beside one that is known are known too.
- What raises the alert are four Sigma rules of the category `first_time`. They
  can be turned off, excepted or replaced like any other, and carry their tests.
- Only sign-ins that succeed teach something. Whoever guesses names or passwords
  does not make a country or an account usual.
- On a host that is new itself everybody is new, and on an account that is new
  everything is. Neither raises anything.
- What is kept is a keyed hash, two days, a bit for each hour and a count: 16
  bytes, in two tables of 65,536 entries, at most 2 MiB of memory and as much on
  disk. One is for sign-ins and one for programs, so a host on which every program
  has another name makes nobody's sign-ins forgotten. What was not seen for
  longest gives way.

**The score of a host or an account is the sum of its open alerts.**

- Each alert of the last seven days adds what its severity weighs: 5, 15, 40 or 80.
  It counts in full for a day and then less until it is a week old.
- Of several alerts of one rule each adds half of the one before. A rule that is
  noisy adds less than two of its alerts would.
- An alert about one address that attacks many hosts adds to each host that told of
  it. What a relay passes on adds to the device it is about, not to the relay.
- What is closed adds nothing, so the score falls as people work.
- 100 is the most. Every point leads to a rule and its latest alert.
- Accounts are listed only if the hub saw them sign in or a host told of them.
  The names that somebody guesses would fill the list otherwise.

It is worked out when somebody asks, from the alerts that are there, within three
seconds. Nothing is stored for it.

## Alternatives

- **A model for each account** (the mean and the spread of everything). It finds
  more, explains less, and needs more memory than the whole hub has.
- **Searching the events for what was there before.** The store would be read for
  each sign-in. A table in memory answers in well under a microsecond.
- **Learning from the events that are stored already** when the hub starts for the
  first time with this. It would save the two weeks. It can come later.
- **A score that goes up with each event.** An attacker who is loud would hide one
  who is quiet, and nobody could say why it is 73.

## Consequences

- For two weeks after it is installed the hub raises none of these alerts.
- Somebody who already is in when the hub starts to learn is usual.
- Somebody who travels raises an alert once for each country. It asks for a call,
  not for a block: none of the built-in answers acts on these rules by itself.
- The file `habits` in the hub's data is written ten minutes after something
  changed and when the hub stops. A crash forgets those minutes. A damaged file
  is said in the log and learned again.
- An event keeps one value of a field, so several things that are new stand in
  one: `country, hour`.
