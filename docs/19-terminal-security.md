# Earlier terminal security improvements

The active login is now username/password only. MFA controls are explicitly a
non-functional design preview. The previous mandatory TOTP enrollment workflow
is superseded by [the current login guide](20-password-login.md).

Combined status, account-scoped audit, targeted operator containment and the
separate resettable presentation dataset remain available. No browser preview
setting changes Vault authentication rules.
