# A stolen analyst credential: security presentation

The main demo is /demo/. It requires the existing dashboard viewer login and SSH
tunnel. Optional complete identity pages remain under /demo/centres. The account
secrets remain masked, with explicit Reveal/Copy on those pages.

## Run the main incident within the granted lease
1. Start a fresh incident: closes existing demo identities, authenticates the analyst
   AppRole, issues a 30-second database lease and requests its bounded 180-second
   presentation renewal. The actual granted lifetime is displayed. A permitted
   SELECT establishes a positive control and confirms verify-full PostgreSQL TLS.
2. Simulate credential theft: the attacker receives the database credential only,
   not the Vault token or SecretID, so cannot request a renewal in this scenario.
   Copy this exact issued username/password in runner
   memory. No new Vault token, database user or password is minted for the attacker.
3. Read sales as the attacker: a new connection using the captured credential reads
   orders. This intentionally succeeds to demonstrate residual exposure.
4. Attempt protected-data access: SELECT id, national_id FROM customers LIMIT 2.
   The expected proof is PostgreSQL SQLSTATE 42501, not an application permission
   message or a connection error.
5. Attempt tampering: UPDATE orders SET amount_mad=amount_mad+1 WHERE
   id=(SELECT min(id) FROM orders) RETURNING id,amount_mad. The analyst should be
   denied. All fixed SQL demonstrations use Preview, including unexpected successes.
6. Compare the manager role: authenticate app separately, obtain its own temporary
   credential, and execute the same UPDATE. It should be authorized and rolled back.
   Original lab rows stay unchanged. This establishes the manager before containment.
7. Investigate: refresh actual pgAudit and PostgreSQL error records filtered to
   each temporary username. Successful statements and permission errors have
   different log representations. The attacker uses application_name
   web-demo-stolen:<session-prefix>; that label is context, not trusted identity proof.
8. Revoke compromised access: immediately verify the captured account still works,
   then revoke the analyst token and its leases. Retry the exact captured account on
   a new TLS connection. Only an actual authentication refusal proves blocking.
9. Verify manager access: the exact manager session established before containment
   must still connect. A newly issued manager identity cannot substitute for it.

If the analyst expires first, restart the main incident. Expiry is never described
as a successful deliberate revocation. Network errors are inconclusive, and
unexpected results remain visible instead of receiving a fabricated pass status.

## Separate expiry demonstration
After containment, start a separate analyst identity with a 30-second lease and
no presentation renewal. Verify it connects and retain its exact credential.
Wait until the countdown reaches zero, then check the expired credential. A new
connection must actually be refused; a countdown alone proves nothing. If a
boundary race still permits a login, wait briefly and check again. There is no
manual revocation in this check. The main incident evidence remains on the page.
Vault lease expiration and PostgreSQL password validity enforce the finite window.
The runner's 5-minute cleanup fallback does not run during this 30-second test.

## Scope and honest security claims
- AppRole authenticates an application identity; Meryem and Bilal are presentation
  personas, not employee SSO users. The dashboard viewer can select either persona.
- The attacker is a controlled snapshot inside the same runner/network. This assumes
  the attacker can reach PostgreSQL and has a real credential. It does not show an
  actual theft, a network-perimeter bypass or a TLS interception attack.
- Database connections verify the server certificate with verify-full and inspect
  pg_stat_ssl. Vault retains this lab's dev-mode HTTP configuration.
- Analyst grants: SELECT orders, SELECT customers(id,full_name,city). Manager grants:
  SELECT/INSERT/UPDATE customers/orders and sequence access. Neither has DELETE
  or table ownership. There is no row-level security or per-human attribution.
- A stolen credential can still read permitted data. Audit records are evidence,
  not automatic proof of malicious intent. The default monitor thresholds may
  produce no alert; the demo never invents an alert from the staged actions.
- The fixed scenario rolls back transactional changes. The optional SQL editor
  still offers Commit and can modify data within the existing grants.
- Session evidence is kept in runner memory; a restart loses it. Tokens and leases
  remain finite. Restarting the incident explicitly closes old demo identities.
- Actual pgAudit and database error records can arrive asynchronously or be outside
  the bounded log window. A pending panel is not treated as successful auditing.

## Installation and operation
Use the supplied installer against the existing Git checkout, then run
scripts/run-demo.sh and scripts/run-dashboard.sh. The installer backs up changed
files; it does not deploy, modify database grants, remove volumes or commit files.
The runner remains internal with its limited app/analyst broker and no Docker
socket. The page retains dashboard Basic authentication, CSRF and same-origin
protection. Default responses redact the current token and passwords, including
captured passwords. Explicit owned-session Reveal/Copy remains available.

See 16-command-centres.md for SQL limits, transaction behavior and the pglast
third-party source/license notice. Real pgAudit output must be checked on the VM;
the local Windows PostgreSQL integration distribution lacks that extension.
