# ADR 0015: What people do about an alert is kept with it

Status: accepted, 2027-01-01

## Context

Until now an alert was something to read. Whoever looked at it could not say
that they had it, what it turned out to be, or that it is dealt with, so two
people looked at the same one and nobody at the next. Every product Wardeon is
measured against has this: a status, an owner, notes, and doing it for many at
once. It also asks for a role between seeing everything and changing
everything.

## Decision

- **An alert is new, in progress or closed.** New means that nobody has it.
  Whoever takes it up is its owner, and so is whoever gets it handed or closes
  one that nobody had. Closing asks what it turned out to be: handled,
  expected or a false alarm. Without that nobody can tell later which rules
  are worth their noise. A closed one can be taken up again.
- **Each thing done is a row of its own** in the store of alerts (ADR 0005),
  next to the alert and kept as long. Nothing that was written is changed or
  removed, so the rows are the history the alert's page shows, with who and
  when. What somebody writes is at most 4,096 bytes, and 200 alerts can be
  changed at once, all of them or none.
- **Where every alert stands is in memory as well**, in a table of at most
  131,072 alerts, read from the store when the hub starts. So the list is
  narrowed by status or owner without a second query for each row. What is
  older than the table holds counts as closed.
- **A closed alert is over.** Until now an alert ended after ten quiet
  minutes. Closing it ends it at once, and if the same happens again that is
  another alert, which people are told of. Otherwise somebody who closes an
  alert during an attack would never hear of the rest of it.
- **The thread that takes events waits for no list.** It needs the open alerts
  only. Whoever needs both locks the table of what people did first, and the
  open alerts only while an alert is closed: what was counted last is stored
  and the alert forgotten in one step, so that no event is lost or counted
  twice. A test closes alerts while 20,000 events arrive.
- **A third role, analyst**, sees everything and works on alerts. An
  administrator can do that too, a viewer cannot. `need` (ADR 0006) lists it
  like any other, so the page hides only what the hub refuses anyway.
  An alert can only be handed to an account that may work on it.
- **What people do is also an event** with the source `wardeon.hub`, like
  signing in, without the note: whoever reads events elsewhere sees who closed
  what.

## Alternatives

- **The status in the alert itself.** Then a person and the thread that takes
  events would write the same row, and each could undo what the other did.
- **A file of its own, as for accounts.** It would be rewritten whole with each
  change, and would have to forget alerts when the store does.
- **Cases, which group alerts.** They come later and need this first.

## Consequences

- An alert that is closed while its cause goes on comes back at once as another
  one. That is right for an attack and a nuisance for a scanner somebody
  allowed: for that, exceptions come next.
- Notes take room in the store of alerts, which drops its oldest when it is
  full. Somebody who may work on alerts could push old ones out with notes
  without end. Each call is an event, so it is seen who did.
- An account that is removed keeps its name in what it did. An alert it had
  stays with it until somebody takes it.
- A hub older than this one shows every alert as it did before and leaves what
  people did alone.

## Measured (release build, this container)

With 50,500 alerts in the store, somebody having worked on each:

- Closing 200 at once takes 11 ms at the median and 19 ms at most.
- The list of what is to do takes 14 ms when nearly all are closed, and the
  history of the oldest alert 0.6 ms.
- The table is read in 20 ms when the hub starts and takes 5 MiB. A hub on
  which nobody has worked on an alert yet needs nothing for it.
