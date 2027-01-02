# ADR 0033: A report is a dashboard that is sent when it is due

Status: accepted, 2027-01-02

## Context

Whoever wanted to know how the week was had to sign in and open a dashboard.
Many of those who want to know have no account and need none. Other products
draw the page in a browser on the server and send a PDF: a browser alone needs
more memory than the whole host has.

## Decision

- **A report names a dashboard, a channel and a time.** It has no content of
  its own. What is shown is changed on the Dashboards page, where somebody
  sends it on the Notifications page, and neither has to be learned twice.
- **Each tells of the time since the one before it was due**: the day, the week
  or the month. Nothing falls between two of them, however late one is sent.
- **Written for where it goes.** A mail has a page of tables and bars, as
  programs for mail show them, and the same as plain text. Telegram gets the
  largest five of each panel, as many panels as a message holds and how many
  were left out. A webhook gets every number. No picture, no file, no browser.
- **The numbers are compared with those of the time before**, but only if the
  hub has all of that. One that was installed yesterday would make today look
  bad.
- **What is missing is said**: a panel the hub had no time to count in full says
  since when it did, and one that could not be counted says why. The report is
  sent all the same.
- **Due while the hub was away: the last one is sent, once.** Not those before
  it. What was due while a report was off is not made up for.
- **One that is not taken is tried again** after 1, 5 and 15 minutes and then
  every hour, until the next one is due, which covers its own time only. After
  four times in a row that is an event, which a rule makes an alert.
- **A channel can be for reports alone**, so that a manager gets the week and no
  alert at night.
- **Only administrators see and change reports**: each sends what the hub knows
  to somebody else, again and again. Every change is an event and raises an
  alert.
- **A channel or a dashboard that a report needs can still be removed.** The
  report then says what it lacks. To refuse would keep somebody from cutting
  off a leaking channel at once.

Panels are counted one after the other with the limits of ADR 0032, in turn
with those who look at a dashboard, so a report never costs more than one
panel at a time.

## Alternatives

- **A PDF.** The console prints a dashboard, or saves it as one, in the browser
  of whoever looks. In a mail a page is read on a phone without opening
  anything.
- **Time zones by name.** The hub would need the rules of every zone, and
  updates of them. It keeps how far the clock is ahead of UTC, so a report
  comes an hour earlier or later once clocks change for the summer. The form
  says so.
- **A schedule as in cron.** Nobody needs one every five minutes, and few can
  read it back.

## Consequences

- At most 50 reports are kept, in the file `reports` of the hub's data folder.
- What hosts sent is in a mail now. It is cut short, is text and never markup,
  and an address in it is not one to press.
- A version before this one leaves a channel for reports alone unused, as it
  would otherwise send alerts through it.
