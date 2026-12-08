# Key transparency witness

`witness.mjs` runs every hour (see `.github/workflows/witness.yml`). It fetches the signed head
of Nuven's key transparency log, checks it with the pinned log key, and checks with a
consistency proof that the log only grew since the head recorded here. `latest.json` is the last
witnessed head and `heads.jsonl` the history. If the server ever rewrote the log, the workflow
fails and the history here shows it.

The apps compare their own view of the log with `latest.json`, so the server can't show
different logs to different people without that being caught. See `spec/SPEC.md`.

## Served web code

`web-witness.mjs` runs in the same job. It hashes every script and stylesheet that
engine.nuven.im serves and records the set in `web/latest.json` (with a history of digests in
`web/history.jsonl`). A change to the web app anyone receives appears here; a change aimed only
at one person would not. The Windows app loads the same web app, so the same applies; the iOS app
ships its code through the App Store and is the safer choice for people
at high risk.
