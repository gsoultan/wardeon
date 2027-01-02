# ADR 0030: Alerts of one attack are one incident

Status: accepted, 2027-01-02

## Context

Each rule raises its own alert, so one attack is a handful of lines in a list
with others between them. Who looks at the list puts them together in their
head, and hands them on and closes them one by one. Every product Wardeon is
measured against groups alerts, and has cases that people work on.

## Decision

- **One thing, not two.** An incident is a group of alerts and nothing more.
  Status, owner, verdict and notes stay with the alerts (ADR 0015), and the
  incident shows what they add up to. So nothing can be closed in one place
  and open in the other.
- **Simple reasons that can be said in a sentence**: the same address within a
  day, or the same host or account within an hour. No score that nobody can
  explain.
- **Two addresses on one host stay apart**, or the alerts of a gateway would
  all be one incident. An address in the own network that something is sent to
  is a server many use, and says nothing. Neither does an account that every
  host has.
- **Only alerts about attacks**, which their ATT&CK tags tell.
- **Shown once a second rule has matched.** An alert by itself is in the list
  of alerts already.
- **It hides nothing.** Who attacks decides what is in an alert, and could try
  to have it put with others. All alerts stay in their list and notify as
  before, and an analyst can move them. What a person decided the hub does
  not change.
- **In memory, with a ceiling**: 4,096 incidents and alerts that wait for one,
  200 alerts in each. Beyond that the oldest alerts that wait are forgotten
  first. The store of alerts has every version as a row of its own, so a crash
  loses nothing that was shown.

## Alternatives

- **Cases that people open and fill**, apart from alerts. It doubles the work
  and the places to look at, and is empty until somebody has time.
- **A graph of everything that is related.** It finds more and ends with one
  incident that has everything in it.
- **Asking the store for related alerts when a page is opened.** It costs
  nothing before, but the list of incidents would be a search through all
  alerts, and where somebody moved one has to be stored anyway.

## Consequences

- An alert that opens costs about 60 µs more with the table full, and events
  that add to an open alert cost nothing more.
- Somebody who attacks from a new address each time and touches each host
  once in an hour is several incidents. An analyst can put them together.
- An incident has no name of its own but that of its most severe alert, and
  notifications do not mention it yet.
