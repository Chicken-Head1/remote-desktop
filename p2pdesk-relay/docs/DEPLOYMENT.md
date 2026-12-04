# Render deployment notes

1. Create a new GitHub repository for this directory. Keep it separate from the existing website repository.
2. Push these files to the new repository.
3. In Render, create a new **Web Service** and connect the new repository.
4. Use the build command `pip install -r requirements.txt`.
5. Use the start command `gunicorn --bind 0.0.0.0:$PORT --workers 1 --threads 100 --timeout 0 app:app`.
6. Set health check path to `/healthz`.
7. Generate and set a strong `P2PDESK_ADMIN_TOKEN` environment variable.
8. Deploy and test `/healthz` and `/v1/info`.

The included `render.yaml` can also be used as a starting Blueprint if desired. It intentionally does not provision a persistent disk. The default SQLite database path is ephemeral on Render. For persistent device credentials, attach a supported persistent disk mounted at `/var/data` and set `P2PDESK_DATABASE_PATH=/var/data/p2pdesk.sqlite3`, or migrate the device table to a managed database before real use.

The service must remain at one instance and one Gunicorn worker with this in-memory session implementation. A future scalable version should move live presence, pairing codes, requests, and session routing to a shared datastore/pub-sub system.
