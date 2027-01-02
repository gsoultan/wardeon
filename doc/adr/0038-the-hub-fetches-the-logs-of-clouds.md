# ADR 0038: The hub fetches the logs of clouds, AWS from its bucket

Status: accepted, 2027-01-02

## Context

What is done in a cloud is in no log of a host: who signed in to the console, who
made an access key, who opened a port. Each cloud writes that down, and every SIEM
reads it. AWS has it in CloudTrail, and what it thinks of it in GuardDuty. Both
come out in several ways: an API, a stream, a queue, or files in a bucket.

## Decision

**The hub asks; nothing calls it.** It needs no address on the internet and no
program in the cloud, and stays where it is.

**AWS is read from the bucket.** Nearly everybody who runs CloudTrail has one, one
bucket has all accounts and regions of an organization, and files stay there for
months, so a hub that was away misses nothing. Two calls are enough, `ListObjectsV2`
and `GetObject`, and a policy of two lines lets a user do that and nothing else. They
are signed here (Signature Version 4, some 40 lines on `aws-lc-rs`, which the hub
has for TLS), and the secret itself is never sent.

**Files are told apart by when they came.** Their names have the time in them, but
they do not come in that order. For each folder of a region the hub remembers when
the newest file came and which came in the hour before it; what is older was read.
That is written down after each pass and every 200 files. If the hub is stopped
between storing a file and writing that down, it reads the file again: something
may be stored twice, and nothing is lost.

**One task reads one account after another**, every five minutes, on a thread for
things that wait. So no more than one file is in memory however many accounts there
are, and the events go to the thread that stores in pieces of 256 KiB, each waiting
for the one before. Whatever a cloud has to say, agents get their turn.

**An account is an origin of events, as an agent or a device is.** Its name is in
`agent.name`, and no two of the three may share one.

**Fields keep the names AWS has for them, unless a rule or a page needs one it knows
from elsewhere**: `user.name`, `source.ip`, `event.action`, `event.outcome`. So threat
lists, countries, what is usual for a person, and risk work at once, and the rules
others write for CloudTrail run as they are, because the reader of Sigma rules
knows both names. Much of an entry is what somebody asked for, and may be as long as
they like; twenty fields are kept free for what rules follow.

**The secret is in the hub's folder**, in a file only the hub reads, as those of
channels are. The console never gets it back. It stays only with the access key it
belongs to.

**An account that cannot be read raises an alert after an hour**, and the console
says at once what AWS answered and what to do about it.

## Alternatives

- **The API `LookupEvents`.** No bucket is needed, but it gives 50 entries for each
  call, two calls a second, for one region and one account at a time, and leaves
  out what is read from S3.
- **A queue (SQS) that says which file came.** What the large ones do. It saves
  listing, and needs three more things set up in AWS and a policy for each. With the
  few files of a small company listing costs cents a month. It can come later for
  large ones.
- **Amazon's own library.** It brings tokio and some hundred crates.
- **A Lambda that sends to `/intake`.** Works today for who wants it, and needs the
  hub on the internet.

## Bounds

20 accounts, 6,000 folders in each, files of 16 MiB and 64 MiB unpacked (AWS begins
another at 50 MB), 90 days back. A file that is larger or broken is left out, counted,
and named in the console.

## Consequences

- An alert comes five to twenty minutes after what it is about. That is AWS's pace.
- Whoever can write to the bucket can write events. They can do no more than that:
  what is in a file is data, and its origin is the account.
- Listing costs money: a request for each region, log and account every five minutes is
  about 9,000 a month, which AWS sells for five cents.
- The roles of AWS's own machines, which need no key, are not used yet.

## Measured (release build, this container, against SeaweedFS and RustFS, which check signatures)

| | |
| :--- | ---: |
| 60,000 entries in 1,200 files | all stored, each file read once, in under 5 s |
| CPU time an entry, all included | 31 to 40 µs |
| On disk, an entry, of 320,000 | 50 bytes |
| Memory after that | 71 MiB |
| Memory at most, for files of 40,000 entries and 50 MB one after another | 121 MiB, and 76 MiB after them |
