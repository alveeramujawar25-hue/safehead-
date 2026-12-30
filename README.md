# SafeHead

SafeHead is a small, self-contained safety assistant with a Python standard-library
backend and a local SQLite database. No package installation is required.

## Run

From this folder, run:

```sh
python3 server.py
```

Open <http://127.0.0.1:4173/> and create an account. Stop the server with
`Ctrl+C`. The database is created as `safehead.db` in this folder and persists
between runs.

## Deploy to Render

The included `render.yaml` configures a free Python web service and health
check. Push this folder to a GitHub repository, then create a new Blueprint in
Render and select that repository. The free service uses an ephemeral
filesystem: accounts, sessions, incidents, contacts, and SOS records in SQLite
may be erased when the service restarts or is redeployed. Do not rely on this
deployment for important or emergency records.

## Files

- `index.html` — login, dashboard, safety guidance, incident and contact UI
- `server.py` — local web server and authenticated JSON API
- `render.yaml` — Render free-tier deployment configuration
- `safehead.db` — local app data, created on first run

This is a local demo, not a production emergency-dispatch system. SOS events are
recorded in the local database; the app does not contact emergency services.
