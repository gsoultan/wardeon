# Compliance

Wardeon holds what it knows against what laws and standards ask for: PCI DSS,
HIPAA, GDPR, NIST SP 800-53, ISO 27001, SOC 2, CIS Controls and NIS 2. The
console shows each of them under **Compliance**, with what speaks for and
against every requirement.

## What it says, and what it does not

Only requirements are listed that Wardeon can see something of. Each framework
asks for more: contracts, training, locked doors, decisions that people write
down. So no number on the page says that somebody is compliant, and where people
have to show something themselves beside what Wardeon sees, the requirement says
so.

| State | What it means |
| --- | --- |
| Fails | Something speaks against it: a host fails a check, no rule runs that looks for it, or the hub is not used as it asks |
| Not known | Nothing speaks against it, but something could not be looked at, or no host has what it is about |
| Holds | Everything that is looked at is as it should be |

A risk that somebody accepted under **Configuration** counts as holding. How many
there are is shown beside it, because an auditor asks for the reasons.

Nothing is stored. What the page shows is what is so when it is opened, and its
print button makes a PDF of it to keep.

## A framework of your own

`WARDEON_HUB_COMPLIANCE` names a folder with files that end with `.yml`. Each has
one framework. One with the `id` of a framework that comes with Wardeon replaces
it, and the files of those are in [`compliance/`](../compliance). The hub reads
them when it starts, and says in its log which it does not use and why.

```yaml
id: our-rules
name: Our own rules
about: Everything that customers reach.
source: https://example.org/rules
requirements:
  - id: "1.1"
    title: Nobody becomes root without a password
    area: Accounts
    checks: [sudo-password, AC-6]
    yours: Who may become root, and who decided that.
  - id: "1.2"
    title: Guessed passwords are noticed, and somebody is told
    area: Accounts
    watches: [T1110]
    proofs: [told, handled]
  - id: "2.1"
    title: Events are kept for three months
    area: Records
    keeps-days: 90
```

| Name | What it is |
| --- | --- |
| `id`, `title`, `area` | The number, what it asks for, and what it is about. Those of one area are shown together, so keep them together |
| `checks` | Checks, by their `id`, that no host may fail. A control of NIST SP 800-53, such as `AC-6`, stands for all checks that are part of it |
| `watches` | Techniques of MITRE ATT&CK. At least one rule has to run that looks for one of them |
| `proofs` | How the hub is used: see below |
| `keeps-days` | For how many days events have to be kept |
| `yours` | What people have to show themselves. May be left out |

Each requirement has at least one of `checks`, `watches`, `proofs` and
`keeps-days`, and everything it has must hold.

| Proof | When it holds |
| --- | --- |
| `heard` | No agent is silent |
| `inventory` | Every agent told what is on its host |
| `compared` | Every host is compared with the list of vulnerabilities |
| `patched` | No vulnerability that is high or critical is left that an update closes |
| `told` | At least one channel is told of alerts, and none that is fails |
| `handled` | No alert of severity high or critical of the last 30 days waits for somebody longer than a day |
