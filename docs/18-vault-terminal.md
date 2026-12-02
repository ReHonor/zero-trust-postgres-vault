# Genuine Vault login and SQL-only terminal

Current login uses username/password only. MFA choices are a display-only preview.
Read [the current guide](21-admin-logs.md) for this update and native-MFA removal.

The three real Vault userpass accounts are analyst, app and admin. Monitor login is retired. There
is no role selector that authenticates without a password, no hardcoded password
table in the application and no root/broker token in the web service. Vault verifies
the password and issues a token with exactly terminal-<account>, no default policy.
The server derives the database role from that verified binding and requests only
database/creds/<account>. A lookup-self check validates the token before commands.

## Install and initialize
Apply the bundle installer, then run bash scripts/run-terminal.sh from an interactive
Ubuntu SSH session. On first setup it creates a private CA-signed Vault certificate,
starts a non-dev Vault with persistent single-node Raft storage and initializes
three Shamir unseal keys with a threshold of two. Save those keys offline, and
keep the initial root token separately. Setup does not save them in project files.
After confirming you saved them, setup unseals Vault in memory and asks you to
choose three distinct passwords (14–128 characters, confirmed without echo).
Use a password manager to generate and retain them.

The operator setup uses the root token only via stdin. It enables userpass, scoped
policies, hashed Vault audit logs and the database secrets engine, then rotates the
separate terminal_vault_admin database-manager password. This account has the
three business group-grant administration rights as the existing Vault manager and
pg_signal_backend. Existing group grants on customer tables and monitoring views
are not changed. The original dev-mode Vault remains separate for older AppRole
lab tools; the new login does not depend on its root or rotated database password.

Only after initialization and a successful terminal build does startup stop the
old dashboard to free 127.0.0.1:8080. Open http://localhost:8080/ using the existing
SSH tunnel. The browser-to-VM traffic uses that encrypted tunnel. The terminal-to-
Vault connection uses CA-verified HTTPS and its PostgreSQL connection uses
verify-full TLS. No public HTTP exposure or public login origin is supported.

## Roles
- analyst -> analyst_ro: SELECT orders and customers(id,full_name,city).
- app -> app_rw: SELECT/INSERT/UPDATE customers and orders, and sequence access.
- admin -> dba_admin: existing ALL table/sequence privileges and CREATE in public.
  This is a database role, not a Vault operator or PostgreSQL superuser.
- monitor web login is retired; historical records remain available to admin.
  It has no customer/order data access.
No account can request another account's dynamic credential via its Vault token.

## Terminal commands
After sign-in the screen contains only the black SQL terminal and its prompt.
Enter submits one SQL statement. Shift+Enter adds a line. Output is rendered as
text. Use \help, \whoami, \tls, \lease, \connect, \clear and \logout.
SQL uses the same live connection: BEGIN / COMMIT / ROLLBACK, SET ROLE (within
actual memberships), session settings and temporary tables work normally.
Successful statements commit by default outside an explicit transaction. You
can change or delete real lab data if your actual grants permit it.

There is no Ubuntu shell, subprocess execution endpoint, COPY streaming, SSH
terminal or file-transfer feature. Table-shaped query results appear as ordinary
monospaced command output, not dashboard widgets. The application does not
display passwords, Vault tokens, unseal keys or operator secrets after login.

## Lifetimes, logout and administration
User tokens have a 15-minute maximum, no application renewal, and a 5-minute idle
limit. Database credentials last 5 minutes. The server closes the connection when
the lease expires; a password validity deadline alone would not reliably end an
already-open PostgreSQL session. Type \connect to explicitly obtain a new same-role
credential if the Vault login still lives. A new Vault login is required after its
own expiry. Logout closes the connection and requests token/lease revocation.
If Vault is temporarily unavailable, the local session closes and a bounded
queue retries revocation until the finite token deadline.

Dynamic role revocation first sets NOLOGIN and terminates its sessions. Roles are
retained disabled instead of blindly dropping roles that may own administrator-
created objects. This preserves those objects and avoids a failed DROP rolling
back revocation. For shared administrator objects, explicitly SET ROLE dba_admin before DDL so
the stable group owns them. Disabled role metadata accumulates; review ownership and clean
it manually as an operator when appropriate. Vault audit records plus pgAudit
show authentication and database activity under their actual usernames.

Restarting the web service loses in-memory browser sessions. Finite Vault/DB TTLs
remain cleanup backstops. Restarting Vault seals it; run the startup helper and
supply two distinct saved unseal keys. Do not store unseal keys in an auto-unseal
script on this VM. Root tokens are not needed for normal restarts after setup.
To reset all three chosen passwords, run bash scripts/run-terminal.sh --reset-passwords
and supply the offline operator token. Existing tokens are finite but password
changes alone do not revoke already-issued tokens.

Vault runs non-root with read-only root filesystem, dedicated persistent Raft,
TLS and audit volumes. The one-time volume initializer runs as root without a
network. The CA signing key is discarded after signing; the server key stays in
the dedicated TLS volume. Renew certificates before their one-year expiry using
an operator-controlled CA rotation. Do not delete the persistent volumes to update.
Vault uses disable_mlock=true for Raft; startup refuses active host swap. Manage
host swap/encryption as an operator. This is a single-node lab, not an HA deployment
or a complete production identity platform with MFA/SSO and individual staff accounts.

## Limits and failure handling
Existing dashboard username/password are not used for this login. Native Vault
userpass lockout and a web per-account attempt limit protect password guessing.
Sessions use a random signed HttpOnly SameSite=Strict cookie and CSRF checks;
POSTs reject cross-origin requests. Because the supported browser URL is loopback
HTTP inside SSH, the cookie is not marked Secure; never expose this origin publicly.
All web responses are no-store and use a restrictive self-only CSP.

The server permits 16 live sessions, two concurrent SQL executions globally,
100 cached SQL receipts per login, one statement per submission and 8000 input
bytes. Display is limited to 50 rows/30 columns with bounded cells/output; this is
not a PostgreSQL resource quota. Timeouts: statement 5s, lock 2s, idle transaction
30s, plus best-effort client cancellation at 6s. Role-authorized session settings
can change PostgreSQL timeouts; the client cancellation still applies. As with
any SQL access, DBA/operator grants need to be treated as trusted capabilities.
Unknown command outcomes are not labelled permission denials or automatically
replayed. A repeated confirmed operation ID returns its recorded result.

## Roll back the web interface
Stop terminal with docker compose -f docker-compose.yml -f terminal/compose.yml
--profile terminal stop terminal, then run bash scripts/run-dashboard.sh. Persistent
login Vault data stays intact. Do not run compose down -v.

## Sources and parser
https://developer.hashicorp.com/vault/docs/auth/userpass
https://developer.hashicorp.com/vault/api-docs/auth/userpass
https://developer.hashicorp.com/vault/docs/commands/operator/init
https://developer.hashicorp.com/vault/docs/configuration/storage/raft
pglast 8.9 (GPL-3.0-or-later), source/license:
https://github.com/lelit/pglast/tree/v8.9
https://github.com/lelit/pglast/blob/v8.9/LICENSE
