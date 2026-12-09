# Fettle setup

Work through these in order. Each section says what to create and which `.env` lines it fills.
Admin > Connections shows what's ready, and each connection has a Test button.

## 1. Stile

Fettle has no proxy of its own; Stile serves it on 5443. (6443 to 8443 are Plumb, Cairn and
Skerry; 9443 is Portainer on this host.)

```sh
cd ~/source/stile
./add-service.sh fettle 5443 5000
nano .env                    # set FETTLE_SERVER_NAME to what people type
docker compose up -d --build
```

## 2. Fettle's .env and database

```sh
cd ~/source/fettle
cp .env.example .env
openssl rand -hex 32         # SECRET_KEY
openssl rand -hex 24         # POSTGRES_PASSWORD
openssl rand -hex 24         # FETTLE_DB_PASSWORD
```

Set `SERVER_NAME` and `BASE_URL` to match Stile. The web container connects as `fettle_app`, a role
with no superuser rights; `deploy/postgres-init/10-fettle-app-role.sh` creates it on first start.

## 3. Entra sign-in (app registration "Fettle sign-in")

1. Entra ID > App registrations > New. Single tenant.
2. Redirect URI (Web): `https://<SERVER_NAME>:5443/auth/oidc/callback`
3. Certificates & secrets: a client secret -> `OIDC_CLIENT_SECRET`.
4. Token configuration > Add groups claim > Security groups, emitted as Group ID.
5. Create four security groups (admin, analyst, service desk, viewer) and put their object IDs in
   `OIDC_ADMIN_GROUP`, `OIDC_ANALYST_GROUP`, `OIDC_SERVICEDESK_GROUP`, `OIDC_VIEWER_GROUP`.
6. Enterprise applications > Fettle sign-in > Properties: Assignment required = Yes, and assign
   the four groups. That also keeps the groups claim small: Entra drops the claim entirely for
   people in more than 200 groups, and Fettle then has no role to give them.
7. `OIDC_CLIENT_ID` = Application (client) ID. `OIDC_DISCOVERY_URL` = the v2.0 well-known URL
   with your tenant ID.

This registration has no API permissions beyond sign-in. It is deliberately separate from the
mail registration below.

## 4. Graph mail and managers (app registration "Fettle mail")

**Mailbox.** Create a shared mailbox `security-notices@`, display name "IT Security Notices". On Graph, the mailbox's display name is the sender name people see.
Replies go to `servicedesk@` through `MAIL_REPLY_TO`. Tell the Service Desk and whoever triages
reported phishing before the first wave goes out.

**Registration.**
1. New app registration, single tenant, no redirect URI.
2. Certificate, not a secret:
   ```sh
   openssl req -x509 -newkey rsa:3072 -nodes -days 730 -subj "/CN=Fettle mail" \
     -keyout key.pem -out cert.pem
   cat key.pem cert.pem > secrets/graph.pem
   sudo chown 10001:10001 secrets/graph.pem && sudo chmod 400 secrets/graph.pem
   ```
   Upload `cert.pem` under Certificates & secrets > Certificates, then delete `key.pem` and
   `cert.pem`. Put a reminder in the calendar for 23 months from now.
3. API permissions: Microsoft Graph > Application > **User.Read.All** (for managers). Grant admin
   consent. Do **not** add Mail.Send here: an Entra Mail.Send grant is tenant-wide.
4. Mail.Send, scoped to one mailbox, through Exchange Online RBAC for Applications. The two IDs
   come from **Enterprise applications** > Fettle mail, not from App registrations; the Object ID
   differs between the two pages.
   ```powershell
   Connect-ExchangeOnline
   New-ServicePrincipal -AppId <Application ID> -ObjectId <Object ID from Enterprise applications> -DisplayName "Fettle mail"
   New-ManagementScope -Name "Fettle sender" `
     -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'security-notices@yourdomain'"
   New-ManagementRoleAssignment -Name "Fettle Mail.Send" -App <Application ID> `
     -Role "Application Mail.Send" -CustomResourceScope "Fettle sender"
   ```
   Prove the scope. The first must show `InScope` True, the second False:
   ```powershell
   Test-ServicePrincipalAuthorization -Identity <Application ID> -Resource security-notices@yourdomain
   Test-ServicePrincipalAuthorization -Identity <Application ID> -Resource someone.else@yourdomain
   ```
   Graph can take 30 minutes to 2 hours to catch up after a change. These are the same steps as
   Skerry's ADMIN_GUIDE.md section 7.3, which explains each one.
5. `.env`: `GRAPH_TENANT_ID`, `GRAPH_CLIENT_ID`, `MAIL_FROM`, `MAIL_FROM_NAME`, `MAIL_REPLY_TO`,
   `DRY_RUN_TO` (the security team), `SERVICEDESK_LIST_TO`. Leave `GRAPH_CERT_PATH` alone in Docker.

## 5. CrowdStrike Falcon

Support and resources > API clients and keys > Create API client. Two scopes, read only:

| Scope | Permission | Why |
|---|---|---|
| Vulnerabilities | Read | Spotlight findings |
| Hosts | Read | Serial numbers |

`FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET`, and `FALCON_CLOUD_REGION` from the URL the console
shows. The wrong region returns 401 with a perfectly good key.

**Admin > Test Falcon** checks both permissions and names any that is missing. Without Hosts: Read
the ingest still keeps every finding, but serial numbers aren't refreshed, so a device whose AID
isn't in Oomnitza can't be matched by serial; the run shows a Warning saying so. Adding a permission
to the API client doesn't change its ID or secret.

Fettle starts on CISA KEV findings only. Widening to High and Critical is a switch on
Admin > Finding scope, made later, once the KEV backlog is cleaned up; `SEVERITY_SOURCE` (default
`cvss`) decides what counts as High and Critical. Neither needs a new CrowdStrike scope.

Device scope starts at workstations on Windows, Mac and Linux (`SCOPE_PRODUCT_TYPES=Workstation`). Servers
rarely have one owner and would fill the Unmatched queue; add them later on purpose.

## 6. Oomnitza

Create an API token for a read-only Oomnitza user -> `OOMNITZA_API_TOKEN`; tenant URL ->
`OOMNITZA_URL`. Then open Configuration > Integrations > REST APIs (Swagger), look at one asset, and
set the `OOMNITZA_FIELD_*` names to your tenant's: the field your Falcon connector fills with the
AID, the serial, the assigned user's email and name, the department. Admin > Test Oomnitza names
any field that comes back empty.

Fettle never writes to Oomnitza.

## 7. Start, check, dry run

```sh
docker compose up --build -d
docker compose logs -f web
```

1. Sign in. Admin > test each connection.
2. Admin > Run ingest now. Check the run messages, the Unmatched queue and a few device pages.
3. Notices & waves > prepare the 120+ wave. With `MAIL_ENABLED=false`, every notice is built and
   shows under Preview; read a handful.
4. Set `MAIL_ENABLED=true`, `docker compose up -d`, Admin > Send test notice to me.
5. Cancel and re-prepare the wave so the dry run actually goes to `DRY_RUN_TO`. Check it, then
   Release.

The scheduler runs the ingest at `INGEST_HOUR:INGEST_MINUTE` (local `TIMEZONE`), reviews 45
minutes later, and the Service Desk list on `SERVICEDESK_LIST_DAY`.

## 8. Break-glass admin (for when Entra sign-in is down)

One local admin account that signs in with a password and an authenticator code, on its own page,
for the day Entra or the sign-in app registration is broken. It exists only if you create it here,
on the host:

```sh
docker compose exec web flask breakglass create fettle-glass
```

It asks for a password (16 characters at least), shows a secret to add to an authenticator app, and
asks for a code from the app to prove it was added. Then store the password and the authenticator
where two people can reach them in an outage, apart from each other: the password in the team vault,
the authenticator on a phone or token kept by someone else, or both in a sealed envelope.

When it's used:

- A **Microsoft sign-in down? Emergency sign-in** link appears on the sign-in page.
- The session lasts `BREAKGLASS_SESSION_MINUTES` (60) and shows a red banner on every page.
- Every sign-in and every lockout is in the audit log and emails `BREAKGLASS_ALERT_TO` (the
  security team; `DRY_RUN_TO` when blank). If mail is what's broken, the alert is still logged.
- Five wrong attempts lock it for 15 minutes. Each code works once.

Housekeeping, all on the host:

```sh
docker compose exec web flask breakglass status
docker compose exec web flask breakglass reset-password
docker compose exec web flask breakglass reset-totp     # new authenticator; the old one stops working
docker compose exec web flask breakglass disable        # or Deactivate on the Admin page
docker compose exec web flask breakglass enable         # also clears a lockout
```

Test it once after setup, and again whenever the password or authenticator changes. An emergency
account nobody has tried is a guess. Set `BREAKGLASS_ENABLED=false` to turn the page off entirely.

## Backups

The database holds the notice log and audit evidence (keep 13 months). Back up the
`fettle_postgres_data` volume with the rest of `~/source`, or:

```sh
docker compose exec postgres pg_dump -U fettle fettle | gzip > backups/fettle-$(date +%F).sql.gz
```
