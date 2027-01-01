# ADR 0025: A playbook acts on what an alert is about, and on nothing else

Status: accepted, 2027-01-01

## Context

Since ADR 0024 a person can block an address from an alert. At three in the
morning there is no such person, and who guesses passwords does not wait. All
the products Wardeon is measured against can act by themselves, and all of
them have been used to lock out the people they protect: an attacker writes
the address of a customer, of the name server or of the office into a log,
and has the product cut it off.

## Decision

- **A playbook is a few rules and one thing to do** when one of them raises an
  alert: block the address, lock the account, or cut off the host. Not stop a
  process, which no alert names well enough. There are at most 50, kept in one
  small file, and only an administrator sets them up.
- **It acts on what the alert is about, and on nothing that an event merely
  mentions.** An alert is about the values that its rule groups by. A rule
  whose alerts are not about one `source.ip` cannot be followed by a playbook
  that blocks, and the form does not offer it.
- **It asks first unless somebody says otherwise.** What waits is on the page
  Responses and an administrator is told, as with what an analyst asks for.
- **It has a limit of alerts an hour**, from 1 to 200. It is counted from the
  actions that are kept, so a restart of the hub does not begin it anew. All
  playbooks together leave room for what people ask for.
- **It leaves alone** the networks, accounts or hosts it is told to, addresses
  that no other host has (loopback, link-local, multicast), and the address
  of anybody who is signed in to the console. What the host itself refuses
  (ADR 0024) it refuses here too.
- **People have the last word.** What somebody undid, or did not agree to, is
  not asked for again within a day.
- **It does not act on the past.** What happened more than an hour ago, as when
  an agent was away, is left: the address may be somebody else's by then.
- **Alerts are followed by a task of their own.** The thread that takes events
  puts an alert in a queue of 256 and goes on. What does not fit is not done
  and is told as an event, so a flood of alerts cannot slow the hub down.
- **It can be tried.** The hub goes through the alerts of the last seven days
  and says what the playbook would have done, with the same code that decides
  it live.
- **Nobody is surprised.** What it asked for, what it left alone and why, that
  it reached its limit, and that somebody changed it are events; the last two
  are alerts.

## Alternatives

- **Steps and branches**, as in products that are only this. Each of them is a
  program somebody has to test, and what a small team needs is one step.
- **Scripts**: see ADR 0024.
- **Acting on any field of an event**, which covers more rules. Then whoever
  writes a log line chooses whom to block.
- **Playbooks in the files of the rules.** They would be with what they follow,
  but who may edit rules could then act on hosts.

## Consequences

- An alert about several addresses blocks none of them.
- An attacker with many addresses reaches the limit of a playbook. The alert
  that says so is when a person has to look.
- Who can have a rule name a chosen address, as with UDP or a header that
  nobody checks, can have it blocked. The form says so when a playbook does not
  ask.
