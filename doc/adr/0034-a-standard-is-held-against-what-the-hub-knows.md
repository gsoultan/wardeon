# ADR 0034: A standard is held against what the hub knows

Status: accepted, 2027-01-02

## Context

Whoever takes payments by card, keeps the records of patients or sells to large
companies has to show what they do for security. Much of it the hub knows: how
hosts are set up, what it looks for, whether somebody is told, how long events
are kept. Other products tag each rule with the number of a requirement and show
how many alerts it had. That says what happened and not whether anything holds,
and many alerts can mean that it does or that it does not.

## Decision

- **A framework is a file** that names, for each requirement, what it is held
  against: checks of how hosts are set up, techniques of ATT&CK that a rule has
  to look for, questions about how the hub is used, and for how many days events
  are kept. Eight come with Wardeon, in `compliance/`. A folder can add others
  or replace them.
- **Only what Wardeon can see something of is listed.** The page says that there
  is more. Where people have to show something beside it, it says what.
- **A requirement fails, holds, or is not known.** It fails if anything speaks
  against it: a host that fails a check, no rule that runs, nobody who is told.
  What was not looked at is not known: no host has it, a host did not tell, the
  time was up. Nothing holds because nobody looked.
- **Nobody is called compliant.** No percentage either: it would be read as one,
  and one requirement that fails can matter more than thirty that hold.
- **Alerts are shown and do not decide.** An attack that was seen is what is
  asked for. What decides is that a rule looks, and that severe alerts do not
  wait longer than a day.
- **A risk that somebody accepted holds**, and is counted apart, with its reason
  one click away. That is what auditors ask for.
- **Frameworks name checks, not the other way round.** A check keeps its controls
  of NIST SP 800-53, and a framework can name those too, so a check that is
  added later counts where its control does.
- **In our own words.** The texts of ISO and PCI DSS may not be copied. Each
  requirement has its number, what it asks for in a few words, and a link to who
  wrote it.

Everything is worked out when somebody opens the page, from what is there
already, once for all requirements and within three seconds. Nothing is stored
and nothing runs in between.

## Alternatives

- **Tags on rules, as in Wazuh.** See above. The tags of ATT&CK that rules have
  already say what they look for, and eight numbers on each of hundreds of rules
  are eight more to keep right.
- **A record of every day.** An auditor asks how it was in May. The console
  prints a page with its date, and events tell when a host got worse or better.
  A curve can come later and needs no other model.

## Consequences

- An agent tells whether it watches files, in the setting `wardeon.integrity`,
  because most frameworks ask for it. Agents from before do not, and no check
  fails or holds for that.
- A requirement that names a check or a technique that nobody has is refused when
  the hub starts: it would hold, or fail, for ever.
- Alerts are looked at for the last 30 days at most.
