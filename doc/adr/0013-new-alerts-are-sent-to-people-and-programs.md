# ADR 0013: New alerts are sent to people and programs

Status: accepted, 2026-12-29

## Context

An alert that waits in the console until somebody looks protects nobody. The
owner asked for Telegram, email and webhooks. Whoever attacks a host decides
how many alerts there are and what is written in them, a mail server may be
away for a day, and the hub has one thread that takes events, which must wait
for none of this.

## Decision

- **A message says that an alert opened**, with what it is about, the host and
  the event. That an alert goes on or closes is told to nobody: it is one
  thing to look at, once.
- **The stored alerts are the queue.** For each channel the hub remembers the
  number of the last alert it told, in the file `told`, and looks for what
  came after it. So nothing is held in memory twice, what opened while the
  hub or the other side was away is told once it is back, up to a day and
  20,000 alerts, and two channels cannot hold each other up. The thread that
  takes events only sets a number and wakes the task that sends.
- **A person gets one message for all that is new**, the worst alerts first,
  ten in a chat and twenty in a mail, and how many more there are. The first
  comes two seconds after the alert. While more keep coming the time to the
  next doubles from ten seconds to ten minutes, so an attack that lasts a day
  is about 150 messages. One that is worse than any before it does not wait
  for that.
- **A program gets every alert, one by one, in the order they opened**, signed
  as [Standard Webhooks](https://www.standardwebhooks.com) says. The same
  alert has the same `webhook-id` each time. After a stop at the wrong moment
  a message may come twice; none is left out.
- **What fails is tried again** after 30 seconds, twice as long each time up
  to 15 minutes, or when the server says. After four times in a row it is an
  alert itself, which goes through the other channels, and it is on the page.
- **A secret stays where it belongs.** A bot's token, a mailbox's password and
  a webhook's address are in the file `channels`, which only the hub's user
  can read, and are never shown again. Changing the mail server, its port,
  its TLS or the name takes the password again, and another address for a
  webhook gets another key. So a stolen session cannot have one sent
  elsewhere. A password is never sent without TLS.
- **Where alerts go is not changed quietly.** Only an administrator can. Each
  change is an event and raises an alert, and where a channel led before is
  told who turned it off, removed it, led it elsewhere or made it send less.
- **What an attacker wrote stays text.** It is cut short, on one line, without
  characters that are not seen or turn the text around. In a chat it is shown
  as code, in which nothing becomes a link, and in a mail `https://` is
  written `https[:]//`. Mails are plain text. A program gets it as it was, in
  JSON.
- **A channel may lead into the own network**, since that is where many such
  servers are. An administrator could use that to find out what is there, so
  they are told the status of an answer and never what is in it, and a
  webhook that sends on to another address is not followed.
- **mailo speaks to the mail server** and writes the mail. It is the
  project's own, has no dependency the hub did not have, and adds 220 KiB.
- **An unknown kind of channel is kept and not used**, so that going back to
  an earlier version loses none. The page says how many there are.

## Alternatives

- **A queue in memory, or in a file.** Either is a second copy of the alerts
  that has to be bounded, and what it drops at its bound nobody is told of.
- **A message for each alert.** A password guesser with a thousand addresses
  would send a thousand messages, and the one that matters is among them.
- **A digest every so many minutes.** Then the first alert is late.
- **Following Telegram for commands**, such as closing an alert from a chat.
  Then whoever is in the chat could change what the hub knows.
- **Asking Telegram for the updates of a bot all the time** to find chats. The
  hub asks once, when an administrator wants the list.

## Consequences

- Telegram and the mail server read the alerts. A hub that must not tell
  anybody outside uses a webhook in its own network, or Telegram's bot API
  server on a host of its own (`WARDEON_HUB_TELEGRAM`).
- Each turn starts a thread and, for HTTP, reads the system's certificates,
  which takes some milliseconds and is gone after it. An idle hub does
  neither.
- A receiver that does not check the signature believes anybody.

## Not yet

- Slack, Teams, Discord and PagerDuty as kinds of their own. Most of them
  take a webhook, but in a form of theirs.
- Quiet hours, and channels for some hosts or rules only.
- A message when an alert closes.
