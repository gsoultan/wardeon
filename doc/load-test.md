# What Wardeon costs a gateway on a 2 core / 2 GB host

ADR 0001 asks for proof that Wardeon and Gateon fit one small host together,
with Gateon's p99 measured during a flood of logs, before release 0.1.

**They fit.** Up to 10,000 events a second, Gateon's p99 is what it is without
Wardeon. At 100,000 a second it goes from about 1 ms to 4 ms, and when
senders push as hard as they can, to about 12 ms. No request failed in any
case.

## Measured on 2027-01-01

Gateon 1.4.0 with its firewall blocking, Wardeon 0.0.1, and 2,000 requests a
second for 10 s in each case. The median of 5 rounds:

| | p50 | p99 | p99, lowest to highest | Slowest | Events a second | CPU of Gateon | CPU of the hub | CPU of the agent | Memory of the hub | Memory of the agent |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Without Wardeon | 0.4 ms | 1.1 ms | 0.9 to 1.3 | 7.6 ms | | 61% | | | | |
| Wardeon, no flood | 0.4 ms | 1.1 ms | 1.0 to 1.5 | 9.2 ms | | 62% | 0.2% | 0.1% | 26 MiB | 6.3 MiB |
| 10,000 events a second from other hosts | 0.4 ms | 1.1 ms | 1.0 to 4.5 | 6.9 ms | 10,048 | 58% | 4.0% | 0.1% | 59 MiB | 6.0 MiB |
| 10,000 lines a second in a log of this host | 0.4 ms | 1.2 ms | 1.0 to 2.1 | 7.7 ms | 9,992 | 59% | 3.8% | 1.3% | 43 MiB | 6.4 MiB |
| 100,000 events a second from other hosts | 0.4 ms | 4.0 ms | 2.0 to 4.4 | 17.5 ms | 100,037 | 59% | 39% | 0.1% | 68 MiB | 6.0 MiB |
| As many events as the hub takes | 0.5 ms | 11.8 ms | 6.9 to 24.2 | 42.4 ms | 263,029 | 58% | 121% | 0.1% | 87 MiB | 6.0 MiB |

CPU is in % of one core, of the 200% there are. Memory is the most that was
resident. Gateon had at most 153 MiB. All of the small host together used at
most 679 MiB of its 2 GB, the files that the system keeps in memory included.

An agent that is new to a host reads every file it watches once. That took 36 s
and 2.5 s of CPU time here, and is in none of the cases.

## What the table does not say

- **The hub can slow the gateway down.** With as many events as it takes, it
  uses more than one of the two cores, although it answers requests on one
  thread: others store the events and run the rules. Gateon's median hardly
  changes, but its slowest requests take longer.
- **It is a container on a shared machine, not a host.** The limits and weights
  of the systemd units were set as cgroups, on two cores of an Intel Xeon at
  2.8 GHz. There was no systemd, so the agent read log files and not the
  journal, and the disk was not a small host's. One round in five had a p99 of
  4.5 ms at 10,000 events a second; what is below a few ms is in the noise.
- **Visitors, the website and the senders ran on two other cores.** On a real
  host the website would want some of the two.
- **The events were made up and are alike**, and no request had a body. Ten
  seconds say nothing about days.
- **Gateon writes at most 100 lines a second to its access log** as it comes, so
  the flood came from other hosts and from another log.

## Measure it again

`packaging/load-test.py` says how at its top. It needs root, four cores, a
Gateon release and [vegeta](https://github.com/tsenart/vegeta), and takes about
80 seconds a round. It was run with cgroups version 1; the code for version 2,
which current systems have, has not been run yet.
