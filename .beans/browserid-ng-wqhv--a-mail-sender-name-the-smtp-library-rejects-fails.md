---
# browserid-ng-wqhv
title: A mail sender name the SMTP library rejects fails every send with a 500
status: completed
type: bug
priority: low
created_at: 2026-12-08T16:33:22Z
updated_at: 2026-12-08T16:48:59Z
---

Seen on staging 2026-12-08: SMTP_FROM_NAME='BrowserID (staging)' made every code request answer 'Internal server error' (log: Invalid from address: Invalid input). The broker should build and check the From mailbox at startup and refuse to start, as it does for missing SMTP settings.

## Summary of Changes

Cause: the broker wrote 'Name <address>' as text and parsed it back, so any name with characters that are special in a mail header (parentheses, comma) failed to parse at the first send. Now the sender is built once at startup as a mailbox with a display name (the mail library encodes it), and a bad SMTP_FROM_EMAIL stops the start. Tests in email/smtp.rs.
