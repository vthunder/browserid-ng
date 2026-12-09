---
# browserid-ng-6kcj
title: 'Promote: plan in one job, deploy apps side by side, local plan from the registry'
status: completed
type: task
created_at: 2026-12-09T10:36:39Z
updated_at: 2026-12-09T10:36:39Z
---

Dan, 2026-12-09: promoting everything took over 20 minutes although no image is rebuilt. Apps deployed one at a time (max-parallel 1), unselected apps each cost a ~15 s job in the same queue, and promote-plan was a full workflow run.

## Summary of Changes

- scripts/promote-plan.sh reads the registry directly (seconds, no workflow run) and holds the one table of apps; --matrix writes the job matrix.
- promote.yml: a plan job runs that script; deploy jobs exist only for apps that differ and run in parallel. Dokku's step headings stream with timestamps so the next promote shows where the ~75 s host deploy goes.
- Same change in mingo.
- Not yet exercised: a real deploy through the new jobs (nothing was pending). Trimming the host-side deploy time waits on those timings.
