# InjuryApp

Live deployment-ready Node app (Express + session + local JSON datastore).

## Run locally

```bash
npm install
npm start
```

Then open: `http://localhost:8095`

Default login:
- email: `admin@local`
- password: `admin123`

## Deploy (Render)

1. Go to: https://dashboard.render.com/new/repo
2. Connect GitHub repo: `normsharples/Injuryapp`
3. Render will detect `render.yaml` automatically
4. Click **Create Web Service**

Your app will get a live URL like:
- `https://injuryapp.onrender.com`

## Important note about data

This app stores data in `data.json` on the server filesystem. On most free cloud hosts, storage may reset on redeploy/restart.

For production, move storage to a database (Postgres/Supabase/etc.) or attach persistent disk where supported.
