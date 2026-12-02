# Independent accounts in browser tabs

## Present the demo

Apply the update and run bash scripts/run-terminal.sh. This restarts the web
service; existing browser sessions must sign in again. Keep the SSH tunnel open.

Open http://localhost:8080/ separately in three tabs of the same browser/profile:

- Tab 1: analyst. Read the allowed customer columns; attempt the restricted
  national_id column to show PostgreSQL enforcing least privilege.
- Tab 2: app. Perform permitted writes, including BEGIN/ROLLBACK if desired.
- Tab 3: admin. Open Security logs and filter the first two accounts' activity.

The tab title identifies the signed-in account. Each tab owns a separate native
Vault token and dynamic database credential, persistent SQL connection, lifetime
and receipt cache. A new login in one tab replaces/revokes only that tab's old
session. \logout affects only the issuing tab. Root/operator authority is not
introduced, monitor is still retired, and the MFA preview remains inactive.

New tabs and opener-created tabs always start at login. Refresh/navigation creates
a fresh document and also asks for login again, so it cannot silently inherit a
role. An abandoned document's old server session is cleaned up under the existing
idle/absolute limits (five-minute idle, fifteen-minute token maximum); use
\logout before refreshing/closing when you want immediate revocation. Open
transactions follow their existing timeout/connection-cleanup rules. The session
capacity is still sixteen across the service, not sixteen per browser.

## Binding and authorization

The former single authenticated sid in the shared cookie caused all tabs to
restore the same account. The signed HttpOnly SameSite=Strict cookie now contains
a stable random browser context and CSRF value, not the authenticated role/sid.
It is deliberately not rotated on individual-tab login/logout, which would break
other active tabs. Actual session IDs remain random and server-side.

Each document creates a fresh cryptographic tab context in memory and supplies it
in X-Terminal-Tab. Nothing is placed in URL, localStorage or sessionStorage, so a
duplicated/opener-created tab cannot copy a persisted login. The tab context alone
is not authentication: the server matches both the verified browser cookie and
that context, then checks the session's actual Vault token and exact policy.
Another browser cannot reuse a tab context without its bound signed cookie.
All existing Host, Origin, CSRF, expiry, rate, SQL-role and admin-only log checks
remain. Old API clients must send the new context header and use their own browser
cookie/CSRF pair. A body-supplied role does not select or authorize a session.

This supports independent demo sessions in one trusted browser; tabs of the same
origin are not separate security containers against hostile same-origin scripts
or a person controlling that browser. Distinct people should use distinct browser
profiles/devices. Vault/database passwords and Vault tokens stay on the server.

## Installation

Use the ZIP installer against the existing checkout, then start the service as
usual. Passwords, persisted SQL data/logs, signing key and recovered volume names
are retained. The existing monitor-retired marker suppresses repeat operator
prompts. This fix itself needs no new privileged Vault configuration.
