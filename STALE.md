# Deferred cleanup

Temporary code, and what has to be true before it can go.

## Containers whose collector sends the server's CPU and memory

- **What:** `usage._since` leaves out a container's CPU and memory until its snapshot has `own`. `web/usage_views.py` (`old`) says the host needs an update.
- **Why it still exists:** collectors from before database schema 16 read `/proc`, which shows the whole server in a container without lxcfs.
- **Remove when:** no supported collector is older than the version that added `own` to the system snapshot.
- **Added:** 2026-12-31, with the Usage page.
