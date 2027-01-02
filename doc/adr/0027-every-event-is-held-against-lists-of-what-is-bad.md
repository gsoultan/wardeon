# ADR 0027: Every event is held against lists of what is known to be bad

Status: accepted, 2027-01-02

## Context

A rule knows how an attack looks. It does not know that the address a server
called last night commands a botnet, and somebody else does: Spamhaus,
abuse.ch and others publish what they find, most of it for nothing. Every
product Wardeon is measured against can use such lists. Many ask a service
about each address instead, which tells that service what one's computers do.

## Decision

- **The hub gets whole lists and looks in them itself.** Nobody is told what
  was looked for. An administrator chooses the lists; none is got unasked, and
  the form names a few that anybody may use, with who publishes them.
- **Lines of text are enough.** Of each line the first word that is a network,
  a domain or a hash is taken, so plain lists, hosts files, CSV and JSON lines
  all work without a format to choose. A page for people, something packed and
  something that is mostly no list are refused, and the last good copy stays
  in use.
- **A list cannot name what would be noise.** Of lists that others publish,
  private addresses and networks wider than /8, or /16 of IPv6, are left out
  and counted. In one that is written here each line has to be right.
- **One table for all lists**, made anew when one changes and swapped in
  between two batches. Networks are sorted ranges that do not overlap; domains
  and hashes are 64-bit numbers made with a random key, so nobody can make a
  name that is taken for another. Looking allocates nothing, and takes some 20
  steps whether there are ten entries or the most, 500,000 on 20 lists.
- **The event says what was found**: which list, in which field, and what, in
  the three fields `threat.feed.name`, `threat.enrichments.matched.field` and
  `threat.enrichments.matched.atomic`. A sender that gives them itself is not
  believed.
- **Rules decide what it means.** Five are built in, and a new kind of log
  source, `category: threat_list`, lets one's own do the same. That a host
  talked to such an address is an alert. That such an address called is none:
  on a server on the internet it happens all day, and who reads it a hundred
  times reads nothing any more. If it signs in, that is one.
- **Of several things in an event the worst is told**: a file, then where
  something went, then where it came from.
- **An address with a key in it stays here.** Some lists are had with a key in
  their address. It is in a file that only the hub reads; the console, events
  and errors name the host only.

## Alternatives

- **Asking a service about each address**: see above. It also needs an answer
  before an event is stored.
- **STIX and TAXII.** They carry reports, of which the hub would use the
  addresses, and those who publish them have a plain list as well.
- **Lists in the program**, as with the vulnerabilities. They would be old by
  the day they are installed, and some may not be given on by others.
- **A Bloom filter**, which is smaller. It is wrong at times, and each time is
  an alert at night.
- **Addresses of pages** (`https://host/path`). Most hosts on such lists are
  honest ones that were broken into, and a log seldom has the whole address.

## Consequences

- What happened before a list had an address on it is not looked at again. The
  search finds it.
- A full table takes about 5 MiB of memory, 16 if it is all networks of IPv6,
  and making it 0.3 s when the hub starts or a list changes. Holding an event
  with two addresses and a name against it takes half a microsecond, and
  nothing that can be measured while there is no list.
- An address on a list may have another owner by now. Each alert says so, and
  an exception or removing the list ends it.
- A hub without the internet can have its own lists only, or those of a mirror
  in its network.
