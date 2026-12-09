# Fettle

To fettle: to fix something up and put it right.

Fettle tells people when a device of theirs has a vulnerability that CISA lists as actively
exploited, tells them exactly what to do about it, and follows up. It sits alongside Skerry (risk
discovery), Cairn (incident management) and Stile (the shared Nginx gateway) under `~/source`.

## How it works

```
CrowdStrike Spotlight ─┐   daily, findings in scope (open, reopened, expired, recently closed)
Falcon Hosts API ──────┤   serial numbers
Oomnitza ──────────────┤   who owns each device: Falcon AID first, then serial    (read-only)
Entra ID ──────────────┘   each owner's manager
          │
          ▼
   Notices & waves         oldest first: 120+ days, then 90–120, 60–90, 30–60, under 30
          │                every wave is a dry run to the security team before release
          ▼
   Day 0   first notice to the person: plain steps, no links, replies go to the Service Desk
   Day 7   re-check  ── still open ──▶ second notice, manager copied
   Day 14  re-check  ── still open ──▶ security queue: an analyst follows up in person
```

At each re-check every finding gets one of four outcomes: **remediated** (Spotlight says closed),
**exception** (approved, in date), **can't verify** (expired, no longer reported, suppressed, or the
device hasn't checked in for `STALE_DEVICE_DAYS`), or **still open**. Can't verify is never counted
as fixed.

One person gets one notice per cycle covering every KEV finding on every device they own, with one
step per fix: five Chrome CVEs are one "update Chrome" line.

## Scope: KEV first, then High and Critical

Fettle starts on **CISA KEV only**. KEV is never Fettle's judgement: it is CrowdStrike's
`cve.cisa_info.is_cisa_kev` flag on each Spotlight record, set from CISA's catalog, the same flag
Skerry reads.

Once the KEV backlog is cleaned up, an admin widens the scope on **Admin > Finding scope** to KEV
plus High and Critical. The panel shows open KEV findings and how many are older than 30 and 120
days, so the switch is made on numbers. High and Critical are decided by `SEVERITY_SOURCE`: `cvss`
(Spotlight's severity, the same rating Skerry uses, so the two apps count alike) or `exprt`.

With the scope widened:

- The ingest pulls KEV plus High and Critical. Medium and Low are never pulled.
- The same day 7 / day 14 clock applies to everything.
- Each person still gets one email. Steps that fix a KEV finding come first, marked "Actively
  exploited". A notice with no KEV in it never says attackers are using the weakness.
- Findings, the device page and the CSV export carry a KEV / Critical / High class.

Narrowing back to KEV leaves High and Critical findings already pulled exactly as they were. They
drop out of the pages and new waves, and are never marked "not seen". Open cycles finish as they
started. Every change of scope is in the audit log.

Version 1 notifies and encourages. It never contains a host. Containment is a version 2 decision,
to be evaluated about 90 days after go-live (ROADMAP.md).

## Pages

| Page | What it's for |
|---|---|
| Dashboard | Open KEV findings, age buckets, waves, latest results, most widespread CVEs |
| Findings | Group by CVE or by device; filter by age bucket, platform, search |
| Device | Owner, manager, match method, notice timeline, findings, exceptions |
| Notices & waves | Prepare a wave (dry run), preview every notice, release, recipient CSV |
| Review queues | Security queue (assign, log the conversation), can't verify, unmatched devices, stale AIDs, exceptions |
| Reports | Printable one-page leadership summary, IT detail CSV, Service Desk list, notice log and audit log CSVs |
| Admin | Connection status and tests, run ingest or reviews now, schedule, failed notices, who has signed in |

## Roles

From Entra group membership at each sign-in. Someone in none of the four groups can't sign in.

One exception: the **break-glass** admin, a local account for when Entra sign-in is down. It is
created only on the host (`flask breakglass create`), needs a password and an authenticator code,
lasts 60 minutes a session, shows a red banner, and emails the security team every time it's used.
SETUP.md section 8.

| Role | Can |
|---|---|
| admin | Everything, including **releasing** waves, connection tests, deactivating people |
| analyst | Prepare and cancel waves, work the security queue, record exceptions, run ingest |
| servicedesk | Read everything, record exceptions |
| viewer | Read everything |

## Running it

See **SETUP.md**. In short: add Fettle to Stile on port 5443, fill in `.env`, put the Graph
certificate in `secrets/graph.pem`, `docker compose up --build -d`. Mail stays off
(`MAIL_ENABLED=false`) until you turn it on: notices are built and logged, and nothing leaves.

## Development

```sh
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest                      # SQLite in memory; 45 tests
```

For a local look at the pages, point `DATABASE_URL` at a scratch Postgres and run with
`ALLOW_INSECURE_SECRET_KEY=true FETTLE_DEV_LOGIN=true SESSION_COOKIE_SECURE=false`, then
`python tools/demo_data.py` for invented devices and findings. Both refuse to run without
`ALLOW_INSECURE_SECRET_KEY=true`.

Versioning: `VERSION` and CLAUDE.md.
