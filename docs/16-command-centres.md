# Personal command centres

Open /demo/ through the existing dashboard Basic login and SSH tunnel. Choose
Meryem (analyst) or Bilal (order manager). Each has one complete page; switching
between people keeps their separate accounts active in the same browser.

## Presentation sequence
1. Authenticate with AppRole: the runner obtains a single-use SecretID and exchanges
   it with a RoleID for a real Vault token. These personas represent application
   identities, not human accounts or SSO. The token fingerprint is visible.
2. Request database credentials. Choose original 30 seconds or request a bounded
   180-second presentation renewal. The page shows the actual grant and countdown.
3. Reveal or copy the token/password if needed. Neither appears in initial HTML,
   normal state JSON or cookies. Explicit POSTs fetch only the owned session's
   selected secret. Hide clears the input; tab switching hides it automatically.
   Copy places the real value on your operating-system clipboard.
4. Verify TLS or run SQL. Every operation opens a fresh verify-full connection with
   this exact username/password. The server confirms pg_stat_ssl. No connection
   is kept open between runs; session SET/PREPARE state does not persist.
5. Run a SELECT as Meryem. Try UPDATE orders SET amount_mad=1 WHERE id=0:
   PostgreSQL returns a real permission denial, SQLSTATE 42501.
6. Open Bilal's page, authenticate and request credentials. Use the INSERT example
   with Commit; note the returned ID. Update that ID. Use Preview for a second
   change, then SELECT to show it was rolled back. DELETE is denied by PostgreSQL.
7. Read actual account-filtered pgAudit entries and database errors. Refresh or
   evaluate monitoring. No browser activity is fabricated into database evidence.
8. Revoke access while the account is still active. A successful fresh login is
   checked immediately before token revocation. Retry the exact cached account:
   a real authentication refusal proves new connections are blocked. Network
   errors and natural expiry are not labelled as revocation proof.

## Permissions and transaction behaviour
Analyst: SELECT on orders and customers(id, full_name, city). No writes.
Manager: SELECT, INSERT, UPDATE on customers/orders and sequence access.
Neither has DELETE or table ownership. There is no row-level security; the SQL
editor allows any statement authorized by these existing grants, including
updates to seed rows. Committed data remains after revocation.

The editor accepts one PostgreSQL statement (8000 UTF-8 bytes maximum). Actual
PostgreSQL parsing handles semicolons in comments/literals. Direct transaction
commands, DO and CALL are unsupported; choose Commit or Preview instead. This
is an operational presentation guard, not a security sandbox for arbitrary SQL.
Preview rolls back transactional writes, but sequences and external effects
can persist. Commit saves all permitted transactional effects.

Statements have a 5-second server timeout, 2-second lock timeout and best-effort
6-second cancellation. Two editor operations may run globally at once. Results
are displayed up to 50 rows / 30 columns with cell and output bounds; this is a
display limit, not a database resource quota. Each session allows 40 editor runs.
Operation IDs prevent a retried confirmed write from executing twice. If commit
outcome is unknown, inspect records before issuing a new operation ID.

## Operation
Run scripts/run-demo.sh then scripts/run-dashboard.sh. Both containers are
rebuilt; PostgreSQL/Vault volumes are preserved. Runner stays internal, receives
only its limited broker token and has no Docker socket. Browser access remains
behind the existing dashboard credentials, CSRF and same-origin checks.

The runner installs pglast 8.9 via a separate build stage for the native machine
architecture. Its compiler is excluded from the final image. The initial build
may take several minutes, especially on ARM. pglast parses PostgreSQL 17 syntax;
the actual PostgreSQL 16 server makes the final syntax/permission decision.

Sessions live in runner memory, with finite token/database TTLs as cleanup
fallback. Restarting it loses UI sessions. The runner uses one worker with four
threads. Expiry disables new work; it does not silently issue a replacement
identity. Credentials from a revoked session can still be inspected to explain
the refusal; starting a new session discards that page reference.

The demo uses fake lab data. A person-selection link does not establish a real
human authorization boundary: the existing dashboard viewer can use both demo
personas. Real Vault tokens are kept server-side except on explicit Reveal/Copy.
Vault itself retains the project's dev-mode HTTP setup; only the PostgreSQL
connection is being demonstrated as verified TLS.

## Third-party parser
pglast 8.9: GPL-3.0-or-later. Source and license:
https://github.com/lelit/pglast/tree/v8.9
https://github.com/lelit/pglast/blob/v8.9/LICENSE
