# DefSIEM rule language

Rules are YAML. A file holds one rule, several YAML documents, or a list of rules. The server loads, in
order:

1. the built-in pack (`src/defsiem/rules/`);
2. each directory in `rules.dirs`, including the `bundle/` subdirectory written by signed bundles.

A later rule with the same `id` replaces an earlier one, which lets a site override a built-in rule.

## Anatomy

```yaml
id: SITE-0001                  # required, unique: [A-Za-z0-9][A-Za-z0-9_.-]{2,63}
name: Admin login outside change window
description: Long explanation shown to analysts.
level: 9                       # 0-15 -> info(0-3) low(4-6) medium(7-9) high(10-12) critical(13-15)
groups: [authentication, policy]
mitre: {tactics: [TA0001], techniques: [T1078]}
summary: "{user.name} logged in to {host.hostname} from {source.ip}"   # {field} placeholders
enabled: true
suppress: 30m                  # optional cool-down after firing...
suppress_by: [user.name]       # ...per entity (default: global for the rule)
match:                         # condition tree (required unless `sequence`)
  all:
    - {field: event.action, equals: logged_in}
    - {field: user.name, in: [root, admin]}
```

## Conditions

`all: [...]`, `any: [...]` and `not: {...}` nest to any depth. A leaf is `{field: <dotted.path>, <operator>: <value>}`.
If the field holds a list, a leaf matches when any element matches.

| Operator | Value | Matches when |
|---|---|---|
| `equals` / `not_equals` | scalar | value is equal (numbers also compare as strings) |
| `in` | list | value is one of the list |
| `contains` / `startswith` / `endswith` | string or list | substring test, any needle |
| `regex` | string or list | Python `re.search`, any pattern |
| `cidr` | CIDR or list | IP value inside any network (IPv4/IPv6) |
| `gt` / `gte` / `lt` / `lte` | number | numeric comparison |
| `exists` | `true` / `false` | field present / absent |
| `ioc` | `ip` / `domain` / `hash` / `url` | value is in the threat-intel store; the indicator is attached to the alert |

Add `nocase: true` to a leaf for case-insensitive string operators.

## ATT&CK mapping from the event

A product that already mapped its alert puts the ids in `threat.technique.id` and `threat.tactic.id`. With
`mitre_from_event: true` the alert carries those, and the rule's own `mitre` is used when there are none.

## Correlation

**Threshold.** Fires when `count` matching events arrive within `within`, separately for each value of
`group_by`:

```yaml
threshold: {count: 8, within: 2m, group_by: [source.ip], suppress: 10m}
```

**Distinct threshold.** Counts *unique* values of a field instead of events:

```yaml
threshold: {count: 10, within: 5m, group_by: [source.ip], distinct: user.name}   # password spraying
```

**Sequence.** Ordered steps, each with an optional count, completed within `within` per `by` key:

```yaml
sequence:
  within: 15m
  by: [source.ip]
  steps:
    - count: 5
      match: {field: event.outcome, equals: failure}
    - match: {field: event.action, equals: logged_in}
```

Durations use `s`, `m`, `h` or `d` (`30s`, `5m`, `1h`, `7d`).

## Testing rules

```bash
defsiem rules validate my-rules/                      # compile and list
defsiem rules test --rules my-rules/ --logs sample.log
defsiem rules test --intel ./intel --logs fw.log      # include IOC lists
```

The console's **Detection → Rule tester** runs the same replay against pasted logs without storing
anything. The API endpoint is `POST /api/v1/rules/test`.

## Shipping rules to a closed network

Put rules under a directory and publish them in a signed bundle (see [airgap.md](airgap.md)):

```bash
defsiem bundle create --key signing.pem --sequence 42 --rules ./rules --output defsiem-content-42.tar.gz
```

The server compiles every rule in a bundle *before* installing it. One invalid rule rejects the whole
bundle, and the running rule set is left untouched.

## Built-in coverage

| Area | Rules |
|---|---|
| Authentication | SSH failure, invalid user, brute force, password spraying, success-after-brute-force, root login, login from outside the closed network |
| Privilege | root shell via sudo, not-in-sudoers, repeated sudo failures, failed su |
| Accounts | user created, added to privileged group, user deleted |
| File integrity | auth files, sudoers.d, cron/timers, authorized_keys, systemd units, any monitored change |
| Network | port scan (distinct ports), blocked management access, boundary traffic |
| Web | SQL injection, path traversal, XSS, scanners, content discovery |
| Threat intel | source IP, destination IP, domain, file hash |
| Platform | agent stopped, monitored log truncated |
| Windows (23) | see [windows.md](windows.md#detection-content) |

List them with `defsiem rules validate`, or in the console under **Detection**.
