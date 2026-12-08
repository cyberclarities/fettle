# Roadmap

## Version 1 (this release): notify and encourage

Everything in README.md. No action is ever taken on a device.

## Version 2 candidate: network containment, evaluated about 90 days after go-live

Not built. The design agreed so far, for when it is:

- Requested in Fettle, approved by a **second person**, then sent with a **separate** Falcon API
  credential holding Hosts: Write. The ingest credential stays read-only.
- Only when Spotlight shows a fix is available and no exception is in date.
- A 48-hour warning to the person and their manager before the request.
- A written containment policy, signed by leadership, before the first use.
- Patch sources (and VPN, for remote staff) on the Falcon containment allowlist, so a contained
  device can still fix itself, or a defined route back through the Service Desk.
- Every request, approval and release in the audit log.

What the 90 days should answer: how many findings reached the security queue, how many of those
were truly unfixable (exceptions) versus not getting fixed, and how many conversations closed them.
The exceptions list and the security queue history hold that data.

## Smaller items

- Leadership summary as a generated PDF attached to a Monday email (today: print to PDF).
- Optional server scope with routing to a named IT owner group instead of the Unmatched queue.
