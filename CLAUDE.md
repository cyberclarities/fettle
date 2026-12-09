# FETTLE: notes for Claude

## What this is

Fettle notifies people about CISA KEV findings on their devices and follows up. CrowdStrike
Spotlight supplies the findings, Oomnitza says who owns each device, Entra ID supplies the
manager, and Microsoft Graph sends the mail. Version 1 notifies and encourages. It never
contains a host; containment is a version 2 decision (see ROADMAP.md).

The decisions behind the design live in the "User Update Notification" Claude project
(`claude/kev-notifier-decisions.md`). Read it before changing workflow behaviour.

## Versioning

The version lives in `VERSION` at the top of the repo, as `MAJOR.MINOR.PATCH`. It is shown under
the logo in the sidebar, to signed-in users only.

- **PATCH:** every time you write a set of changes to this source folder, add one to PATCH in the
  same delivery (0.1.0 becomes 0.1.1). One bump per set of changes, not one per file.
- **MAJOR.MINOR:** the owner decides these. Never change them yourself. When the owner sets a new
  MAJOR.MINOR, PATCH starts again at 0.
- Do not bump for changes that never reach the source folder (scratch work, tests run elsewhere).
- Say the new version number in your reply when you bump it.

## Rules that are easy to break

- **Oomnitza is read-only.** Nothing in Fettle writes to it. Problems found there go on the
  Unmatched queue for the Oomnitza owner to fix.
- **Never count "can't verify" as fixed.** An expired, unseen or offline finding is its own
  outcome. A device that stopped checking in is not a patched device.
- **One digest per person per cycle.** Never one email per CVE.
- **Every wave is a dry run first.** Real notices go out only from the Release button.
- **Notices never ask anyone to sign in or click a link.** Plain steps, Reply-To the Service Desk.
- **KEV is CrowdStrike's flag, never inferred.** `cve.cisa_info.is_cisa_kev` on the Spotlight record.
  Only a notice with a KEV finding in it may say attackers are using the weakness.
- **Break-glass stays narrow.** One local admin, created only by `flask breakglass create` on the host;
  password and authenticator code both required; never reachable through Entra sign-in; every use
  audited and alerted. Never add a web form that creates or resets it.
- **The scope is an admin's switch** (Admin > Finding scope), not a setting in `.env`. Narrowing it
  must never mark out-of-scope findings "not seen".
- The CrowdStrike key needs read scopes only (Spotlight vulnerabilities, Hosts). If a change
  seems to need a write scope, stop and ask.

## Tests

`pytest` from the repo root. Tests run against SQLite in memory; the app itself refuses to start
without a PostgreSQL `DATABASE_URL`.
