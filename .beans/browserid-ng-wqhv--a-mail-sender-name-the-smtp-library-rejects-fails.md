---
# browserid-ng-wqhv
title: A mail sender name the SMTP library rejects fails every send with a 500
status: todo
type: bug
priority: low
created_at: 2026-12-08T16:33:22Z
updated_at: 2026-12-08T16:33:22Z
---

Seen on staging 2026-12-08: SMTP_FROM_NAME='BrowserID (staging)' made every code request answer 'Internal server error' (log: Invalid from address: Invalid input). The broker should build and check the From mailbox at startup and refuse to start, as it does for missing SMTP settings.
