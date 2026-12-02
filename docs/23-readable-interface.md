# Readable terminal and light security logs

The prompt stays green both while editing and in executed command history. SQL commands are white, results light gray, notices pale blue, SQL errors red, uncertain outcomes amber, and timings muted. Spacing separates commands and output. Text remains selectable, wraps on narrow screens and uses a monospace font. Clear removes complete history entries without losing formatting on subsequent commands. User text is inserted as textContent, never HTML.

The admin Security logs view uses white page/cards, dark text, light controls and red/green warning tags with text labels. Switching back restores the dark terminal. Mobile layouts, filters, details, independent account tabs, authentication, leases and database permissions retain their existing behavior.

Apply the installer then rebuild only the terminal service with its existing two compose files. This updates application files, not Vault configuration, so it requires no operator root token. Existing web sessions end on service restart; reopen the browser tabs and log in.
