# ADR 0028: The hub knows the country of an address by itself

Status: accepted, 2027-01-02

## Context

Who looks at an alert asks first where the address is. A sign-in from a
country where nobody of the company is says more than the address does. Every
product Wardeon is measured against shows it, from a database of a company or
by asking a service.

## Decision

- **The hub has a list of all addresses and asks nobody about one.** It is
  DB-IP's list of countries, the one that needs no account and no key: a new
  one each month, 4 MB packed, under CC BY 4.0. The console names DB-IP with a
  link on every page, as that asks for.
- **It is got by default**, once a month, as the lists of vulnerabilities are.
  DB-IP learns that there is a hub and nothing else.
  `WARDEON_HUB_COUNTRIES` is `off`, another address, or a file for a hub
  without the internet. `YYYY-MM` in it stands for the month.
- **Only countries.** The list of cities is ten times as large, and wrong more
  often than it helps.
- **A table of where each country begins.** What is next to each other in one
  country is one stretch of 5 bytes, or 9 for IPv6, which is told apart down to
  one network (/64). Looking is a search by halves and allocates nothing.
- **Each event says it itself**, in `source.geo.country_iso_code` and
  `destination.geo.country_iso_code`, before the rules see it. So rules,
  exceptions and searches use it like any other field. What a sender says of it
  stays only for addresses that the hub knows nothing of.
- **No rule by itself.** Which countries are strange is for each to say. To
  learn where somebody usually signs in from is a later step.

## Alternatives

- **MaxMind's GeoLite2**: better known, and needs an account, a key and a
  reader for its format.
- **Looking when the console shows an address.** It is less to store, and then
  no rule can use it. A country of an address may also be another one by then.
- **The list in the program**, which makes it 4 MB larger and old.

## Consequences

- Measured with a list as large as the real one: 5 MiB of memory and 4.5 MB on
  disk, 0.4 s of one core once a month, and up to 60 MiB for that moment.
- An event with an address on the internet is some 30 bytes longer before it is
  packed.
- An address behind a VPN or a cloud is where that is. The list is right about
  the country most of the time and not always.
- Events that were stored before the hub had the list have no country.
