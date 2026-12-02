# Three accounts and administrator security logs

## What changes

Analyst and app open the same black SQL terminal. Admin opens that terminal with
two buttons: SQL terminal and Security logs. All three accounts still authenticate
against the real persistent TLS Vault userpass backend; database credentials remain
temporary and scoped. The MFA controls are an explicitly inactive visual preview.
The browser never receives the Vault token, database password or an operator token.

The terminal monitor login is deleted from Vault, its terminal-monitor ACL policy
and dynamic database role are removed, outstanding monitor database leases are
revoked synchronously, and tokens carrying its policy are revoked. Already issued
database roles become NOLOGIN through their existing revocation statements; owned
objects are retained. Historical monitor events remain filterable. The legacy
monitor_ro group, monitor schema and old AppRole laboratory tools are preserved;
they are separate from the retired web login.

## Upgrade

Apply install.py to the existing checkout and run bash scripts/run-terminal.sh
from an interactive SSH session. Existing analyst/app/admin passwords, Raft and
TLS storage, recovery volume mappings, SQL data and application event history are
preserved. No password reset is required on an already configured installation.

The first startup asks privately for the persistent terminal Vault's operator
root token to retire monitor. This is necessary because the web accounts do not
have permission to delete identities/policies or revoke other accounts' leases.
Use the root token saved from that Vault's initialization/recovery, not the
original dev Vault token. It is passed via stdin, not stored by setup or sent to
the browser. A 403 prevents startup from claiming retirement succeeded. Do not
delete the Vault volume or reset PostgreSQL to resolve a missing root token.
Keep saved unseal keys available if Vault is sealed.

The .terminal/monitor-retired-v1 marker is written only after all retirement
operations succeed; normal restarts do not need an extra root token. The migration
is repeatable after interruption. Files are backed up by the installer. It does
not deploy, commit or change the running VM until the operator starts the service.

## Log sources and filtering

The admin endpoint rechecks the server session, current Vault token and exact
terminal-admin policy on every request, using the existing CSRF and same-origin
protections. Analyst/app get 403 even if they manually request the endpoint.
Admin has read-only log access, not the persistent Vault's root/operator powers.

Filters: Critical/Normal, account, application/native source, event category,
UTC from/to timestamps and case-insensitive text search. Apply/Refresh fetches
a new snapshot; 50 records per page, newest first. There is no automatic polling
to keep a session alive. Activity still has a 300-second idle and 15-minute
absolute login limit. Database leases retain their separate five-minute limit.

Application ledger: server-recorded login, TLS connection, SQL outcome and logout
events from all terminal accounts. SQL action and SQLSTATE are stored separately
for new events. Existing SQLite history is migrated without dropping records.
The ledger is operational evidence and is not a tamper-proof external log service.

PostgreSQL/pgAudit: actual records from the read-only pglogs JSON volume, displayed
separately. Account matching uses usernames issued in retained ledger records.
Unmatched users are Other/unmapped, including activity outside this terminal.
No native Vault audit volume or root credentials are mounted in the web app.
Missing/unreadable/malformed native logs are reported; no pgAudit result is invented.

Bounds: up to 10,000 retained application rows (pruned to seven days on event write)
and the last 2 MB of each of the two newest PostgreSQL JSON files. Search, totals
and filters describe this scanned snapshot, not all historical activity. Refresh
and paging rescan live data; new events can move page boundaries. App and native
events can describe the same action and are not deduplicated incident counts.

## Warning rules

Critical means review the event, not that an attack has been confirmed:

- Rejected native password login or PostgreSQL authentication SQLSTATE 28P01/28000.
- Permission denial SQLSTATE 42501 (or a recorded SQL denied outcome).
- PostgreSQL PANIC, which is an urgent server-health event.
- DELETE, DROP, TRUNCATE or privilege/role changes recognized from the parsed SQL
  statement type (application) or actual pgAudit command (native).

Normal means no configured Critical rule matched. Successful reads, routine
connections and logouts normally receive Normal. Generic syntax, missing-object
and constraint errors are not automatically classified as attacks. Legitimate
maintenance can be Critical; an attack using an allowed SELECT could be Normal.
These are limited deterministic rules, not full threat detection. Older ledger
entries lack structured action/SQLSTATE, so classification is less complete.
Native pgAudit entries and SQL success do not prove a surrounding transaction
committed; examine COMMIT/ROLLBACK and database state for destructive changes.

Each entry shows its source, UTC timestamp, account/database identity, event,
SQLSTATE if available, reason and expandable details. Text is rendered as text,
not HTML. Password-related text and recognizable Vault token formats are omitted.
Logs can still contain SQL/business data: use the fake presentation dataset and
keep access restricted to admin; do not type secrets into arbitrary SQL literals.

## Presentation walkthrough

1. Sign in as analyst, run SELECT id, full_name, city FROM presentation.customers;
   then SELECT national_id FROM presentation.customers; the second must be denied.
2. Sign out with \logout. Sign in as admin and open Security logs.
3. Filter account=analyst, warning=Critical, source=Application ledger. Expand the
   permission-denial details and explain that access was blocked, not that an
   attack was proven.
4. Switch warning=Normal to show the authorized SELECT and TLS connection.
5. Select the PostgreSQL/pgAudit source to show separate native evidence when
   the VM log collector has flushed the corresponding records. Refresh manually.
6. Return to SQL terminal; identity/TLS/lease commands and normal admin SQL still
   use the same actual database permissions. The admin login is not a superuser.
