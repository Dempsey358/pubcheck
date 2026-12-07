# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub's **Report a vulnerability** button (Security tab → Advisories) instead of opening a public issue.

Examples of what counts:

- a crafted file that makes pubcheck crash, hang or use unbounded memory or disk (archive bombs, path traversal)
- pubcheck writing matched secret values somewhere they should not be (e.g. unmasked in default output)

A missed detection (false negative) is usually a normal bug; please open an issue with a **fake** sample.

## Supported versions

Only the latest release receives fixes.
