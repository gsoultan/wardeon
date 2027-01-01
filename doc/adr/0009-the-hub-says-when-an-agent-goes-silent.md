# ADR 0009: The hub says when an agent goes silent

Status: accepted, 2026-12-29

## Context

Rules see events. A host that is down, cut off, or whose agent somebody
stopped sends none, so the one moment nobody is watching is the one no rule
can tell of. The console already shows such an agent as silent, to whoever
happens to look. An agent calls every minute, with or without something to
send, so its absence is a fact and not a guess.

## Decision

- **After three calls missed the hub records an event of its own**,
  `agent-silent`, and another, `agent-back`, when the agent calls again. Two
  built-in rules make alerts of them, so they are searched, tuned and replaced
  like everything else.
- **Each silence is told once**, however long it lasts.
- **Only agents of this project are missed.** Gateon and other senders call
  when they have something, and their silence means nothing.
- **Who should call is kept in a file**, `calls`, in the hub's folder. A hub
  that starts gives each of them three minutes, so an agent stopped while the
  hub was down is missed too, and one whose silence was told is not told
  again. The file is written when who should call or who is silent changes,
  not with every call.
- **A hub that was not running blames nobody.** If it wakes 20 seconds or more
  after it meant to, as in a virtual machine that was paused, everybody gets
  three minutes again. The clock used is the one that nobody can set.
- **One task sleeps until the first moment an agent could be silent.** Every
  call moves that on, so it wakes every two to three minutes at most, however
  many agents there are, and never in a hub that has none.

## Consequences

- An agent is missed three minutes after its last call. Sooner would raise an
  alert for every restart of a host.
- A host that is shut down on purpose raises an alert. Removing the agent
  first, or a rule of one's own with the same id, avoids it.
- Whoever is root on a host has its agent's key, and can keep calling in the
  agent's place without sending what happens there. No call from that host
  can prove the opposite.
- An event that cannot be stored, as with a full disk, is tried again every
  half minute.
