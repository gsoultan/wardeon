# ADR 0011: Every account has a second factor

Status: accepted, 2026-12-29

## Context

A password can be guessed, read over a shoulder, or taken from another site
where it was used too. The console shows what every host does and can remove
the agent that would tell of an intruder, so a password alone must not open
it. The owner asked for a second factor that is mandatory.

## Decision

- **A right password begins no session.** It gives a cookie that is good for
  the next step only and for ten minutes. Such halves are in a table of their
  own that no other check looks in. `need` has a level for them, and a test
  calls every method with one and fails if any but the four of these steps
  answers.
- **An account without a second factor sets one up, and can do nothing else
  first.** There is no setting that turns this off, for one account or for
  all.
- **The factor is TOTP** (RFC 6238): six digits from an app, new every 30
  seconds, the kind that every authenticator app and password manager has. It
  needs no server of anybody else's. A code of the step before or after is
  taken too, for clocks that are a little off. SHA-1 is what the apps support,
  and its known weaknesses do not touch HMAC.
- **A code is good once.** The hub remembers the last step each account used
  and takes only later ones, so a code that was read on its way is worthless.
- **Ten recovery codes** of 75 random bits stand in for a lost phone, once
  each. The hub keeps their hashes and deletes each as it is used.
- **Wrong codes make the account wait**, whatever address they come from:
  after five the next try waits 5 s, then twice as long each time, up to 5
  minutes. That is at most about 290 tries a day, of which each has a chance
  of 3 in a million. ADR 0006 says an account is never locked, because then
  anybody could lock the administrator out; here only somebody who has the
  password can, and another password ends both that and the wait.
- **An address is forgiven its failed sign-ins only when somebody is in**, not
  for a right password.
- **Changing the factor or the recovery codes takes the password and a code**
  once more, since a browser that was left open is not enough. It ends the
  account's other sessions.
- **Whoever lost everything asks the host.** `wardeon-hub account reset-2fa`
  forgets the factor. There is no way to do that in the console, and no mail
  with a link: who can write in the hub's folder is the administrator already.
- **All of it is an event**, and seven rules watch them. Three wrong codes in
  ten minutes are an alert that somebody has the password, and so is a right
  password after guessing.
- **The console draws the QR code itself**, in 270 lines without a package.
  The link holds the secret, so no other site may draw it.

## Consequences

- **The secret is kept as it is**, in the file only the hub's user can read,
  because the hub needs it to make the code. Everything else in that file is a
  hash. A copy of the file, as in a backup, gives the second factor away but
  not the password. Encrypting it with a key next to it would only look safer.
- **Whoever knows a new account's password first can set up its factor.** The
  password is printed once on the host, and the first factor of an account is
  an alert, so its owner finds out: by that alert, and because their own
  sign-in asks for a code they do not have.
- The step last used is in memory. A code can be used again if the hub is
  restarted within the minute and a half it is good for.
- The hub's clock matters. With one that is wrong by more than 30 seconds no
  code fits, and only recovery codes sign in. The message says so.
- A hub of a version before this one does not start on accounts that have a
  factor. None was released.

## Not yet

- Passkeys (WebAuthn). They also withstand a copy of the sign-in page that
  passes codes on, which TOTP does not. They need the console to be reached
  under one name with TLS, so they can only be a second way.
