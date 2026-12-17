# Held-back components

`RecentSoftwarePanel.tsx.hold` — depends on `/api/software/recent`, which orders
by `software.first_seen`. That column does not exist in production MySQL, so the
endpoint was removed before the 2026-09-01 deploy rather than shipped broken.

Restore both together once `first_seen` is added (see the note in
`server/routers/software.py`). The `.hold` extension keeps it out of the
TypeScript build without deleting the work.
