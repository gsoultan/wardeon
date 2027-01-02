# ADR 0032: Dashboards are questions, and the hub counts them when somebody looks

Status: accepted, 2027-01-02

## Context

The console listed events and alerts and counted neither. Which address fails
to sign in most, or whether there is more of it than last week, took reading
pages of a search. Other products answer with a store made for it
(OpenSearch under Wazuh) that alone needs more memory than the whole host has.

## Decision

- **One question, four looks.** A panel asks how many events or alerts there
  are, or for the sum, average or largest of a field, for each value of another
  field. The same answer is shown as a number, over time or as the largest
  groups; a fourth look lists the latest events. Everything a panel can show,
  `DashboardService.Count` tells a program too.
- **Counted when asked, never kept.** Nothing is added up as events arrive, so
  a dashboard nobody opens costs nothing, and one that is made today answers
  for last month. The console does not ask again by itself.
- **The latest first, and honest about the rest.** A count has three seconds.
  It goes backwards in parts of a thirty-second of the range, so what was
  reached is whole, and the answer says since when it counted.
- **Bounded by what the hub has, not by what hosts send.** At most 4,096 values
  of a field are held. When more come the smaller half is dropped, and the
  answer says so. One count runs at a time and 16 wait; the console asks for
  two at a time.
- **Totals from the blocks, groups by reading.** TalusDB knows how many events
  of each level a block holds without reading it, so a total over two million
  takes 7 to 50 ms. Grouped by a field, its own aggregation keeps every value
  there is: 1.2 to 6 s and memory without a bound for a field that is always
  different. Reading just that field takes 0.17 to 0.23 s with the table above.
- **Five come with the hub and stay as they are.** They can be copied. An
  update may improve them, and it must not touch what somebody made.
- **Everybody sees all of them**, and who works on alerts may change them.
  Every change is an event. So is one of a search that is kept.

An alert counts once, at the time something was last added to it, as in the
list of alerts. An alert with two hosts counts for both, so such groups are
drawn as lines and not on each other.

## Alternatives

- **Adding up while events arrive.** Fast to open, but each panel costs on
  every event, and there is nothing to look at for what came before it.
- **A chart library.** The smallest that does this is larger than all the code
  of these pages. They need columns, lines and bars.
- **Dashboards of one person.** Then a colleague cannot be shown one. Private
  ones can be added later.

## Consequences

- On a store with many millions of events a grouped panel over 30 days may
  reach back only some of them. It says since when.
- At most 100 dashboards of 20 panels and 200 searches are kept, in files of
  the hub's data folder like the other settings.
- A file downloaded from a panel may hold what an attacker sent. A value that a
  spreadsheet would run as a formula gets a quote before it.
