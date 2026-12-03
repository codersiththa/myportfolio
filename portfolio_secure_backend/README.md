# Sithum Sankalpa — Secure Portfolio Backend

## Included
- `portfolio.html` — your existing portfolio design, updated with a working contact form and project loading from the API.
- `server.js` — Express backend and API.
- `admin.html` — private admin dashboard at `/admin`.
- SQLite database files are created automatically in `data/`.

## Requirements
- Node.js 20 or newer
- npm

## Run locally (Windows PowerShell)
1. Extract this folder.
2. Open the folder in VS Code.
3. Run `npm install`.
4. Copy `.env.example` to `.env`.
5. Create a strong random session secret:
   `node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"`
6. Paste the generated value into `SESSION_SECRET` in `.env`.
7. Set `ADMIN_USERNAME` and a unique `ADMIN_PASSWORD` (at least 12 characters).
8. Run `npm start`.
9. Open `http://localhost:3000` for the portfolio.
10. Open `http://localhost:3000/admin` for the admin dashboard.

The first server start creates the admin account from `.env`. If an admin already exists in the database, changing `.env` will NOT change that account's password. Keep the `.env` file private.

## Admin features
- Add, edit and delete projects.
- Read, mark as read, and delete contact messages.
- Public visitors can only read published project fields and submit contact messages.

## Security included
- Passwords stored as bcrypt hashes.
- Parameterised SQLite queries.
- Server-side Zod validation and request size limits.
- Helmet security headers and a restrictive Content Security Policy.
- Session cookies use HttpOnly and SameSite=Strict; Secure cookies are enabled in production.
- Session IDs regenerated after successful login.
- CSRF token checks for state-changing requests.
- Rate limiting for login and contact submission.
- Honeypot field for basic bot filtering.
- Admin endpoints require an authenticated session.

## Production deployment checklist
- Deploy behind HTTPS. Set `NODE_ENV=production`, `APP_ORIGIN=https://your-domain.example`, `SESSION_SECRET`, `ADMIN_USERNAME`, and `ADMIN_PASSWORD`.
- Use a persistent disk/volume for the `data/` directory. Back up `data/portfolio.sqlite`.
- Do not upload `.env`, `data/`, or `node_modules/` to a public repository.
- Use a strong unique admin password and rotate credentials through a planned secure admin maintenance procedure.
- Configure your host's trusted proxy setting correctly. This starter trusts one proxy in production; adjust `app.set('trust proxy', 1)` if your host uses a different proxy chain.
- Use a process manager or hosting platform that restarts the Node process.
- Configure automated backups and monitor server logs.
- For high-traffic or multi-instance deployment, move sessions and database to managed shared services (e.g. PostgreSQL and a shared session store).

## Important
A backend cannot run from a static HTML file opened directly with `file://`. Start the Node server and visit the localhost URL. The backend is a deployable starter and should be tested in your chosen hosting environment before handling real user data.
