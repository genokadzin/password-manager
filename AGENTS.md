# Setting this up for someone (instructions for an AI agent)

The person asked you to set up their own copy of this password manager. Do as much as you can yourself and ask them
only for what needs a human: accounts, logins, a few keys, two clicks in Chrome. Explain each human step in one or two
short lines. The README has the same steps written for people.

## Rules

- Never print, log, commit or paste a key or password anywhere public. Keys go only into `.env.local` (gitignored),
  Vercel's environment variables and the commands that need them. Never commit `.env.local`, `extension/key.pem` or
  `extension/config.json`.
- The person's master password and Secret Key are theirs alone: never ask for them, never type them for them. They make
  the vault themselves in the browser.
- Don't change the cryptography (`lib/passwords/crypto.ts`) or the database schema unless they ask.
- Commands need Node.js 22.6+ (`node -v`). If it is missing, tell them how to install it (https://nodejs.org).

## The plan

### 1. The code

```sh
git clone https://github.com/genokadzin/password-manager.git
cd password-manager
npm install
npm test   # should pass before you go on
```

If they want their own GitHub copy (to deploy from GitHub later), they can fork it first; deploying with the Vercel CLI
(step 3) does not need GitHub at all.

### 2. Supabase (the database + the sign-in)

Ask them to make a free account at https://supabase.com and a new project (any name, any region, any database
password). Then ask for two things:

- the **project ref** (the part of the project URL: `https://supabase.com/dashboard/project/<ref>`)
- a **personal access token**: https://supabase.com/dashboard/account/tokens > Generate new token

With those you do the rest through the Management API (`Authorization: Bearer <token>`):

1. Run the schema: `POST https://api.supabase.com/v1/projects/<ref>/database/query` with JSON `{"query": <the whole
   text of supabase/schema.sql>}`. Expect 201.
2. Get the keys: `GET https://api.supabase.com/v1/projects/<ref>/api-keys`: use the entry named `anon` and the one named
   `service_role`. The project URL is `https://<ref>.supabase.co`.
3. Turn off public sign-up: `PATCH https://api.supabase.com/v1/projects/<ref>/config/auth` with `{"disable_signup": true}`.
4. Make their sign-in user. Ask for the email they want and let them pick a password (this is the app sign-in, NOT the
   master password). `POST https://<ref>.supabase.co/auth/v1/admin/users` with headers `apikey: <service_role>`,
   `Authorization: Bearer <service_role>` and `{"email": ..., "password": ..., "email_confirm": true}`. If they'd rather
   not tell you a password, skip this and have them add the user in Supabase > Authentication > Users > Add user (tick
   "Auto confirm").

If they don't want to make a token: have them paste `supabase/schema.sql` into Supabase > SQL Editor > Run, turn off
"Allow new users to sign up" (Authentication > Sign In / Providers > Email), add their user as above, and send you the
URL, the `anon` key and the `service_role` key (Project Settings > API).

### 3. Settings + deploy to Vercel

Write `.env.local` (see `.env.example`):

```
NEXT_PUBLIC_SUPABASE_URL=https://<ref>.supabase.co
NEXT_PUBLIC_SUPABASE_ANON_KEY=<anon>
SUPABASE_SERVICE_ROLE_KEY=<service_role>
ALLOWED_EMAILS=<their email>
TWOFA_ENCRYPTION_KEY=<output of: openssl rand -base64 32>
NEXT_PUBLIC_EXTENSION_ID=
```

Tell them to keep a copy of `TWOFA_ENCRYPTION_KEY` somewhere safe (losing it loses every saved 2FA key).

Deploy with the Vercel CLI (they need a free account at https://vercel.com; `npx vercel login` opens their browser once):

```sh
npx vercel@latest login
npx vercel@latest link --yes
# add every variable from .env.local to production, one by one:
printf '%s' "<value>" | npx vercel@latest env add NEXT_PUBLIC_SUPABASE_URL production
# ...the same for the other 4 (skip NEXT_PUBLIC_EXTENSION_ID for now)
npx vercel@latest deploy --prod --yes
```

Note the production address it prints (for example `https://password-manager-abc.vercel.app`). Open it once and check
the sign-in page shows.

### 4. The Chrome extension

```sh
npm run extension:setup -- --site https://<their production address>
```

It prints the extension id. Put it in `.env.local` as `NEXT_PUBLIC_EXTENSION_ID`, add it to Vercel
(`printf '%s' "<id>" | npx vercel@latest env add NEXT_PUBLIC_EXTENSION_ID production`) and redeploy
(`npx vercel@latest deploy --prod --yes`). Then:

```sh
npm run extension:build
```

Tell them to back up `extension/key.pem` (it fixes the extension's id; without it a rebuilt extension gets a new id).

Then the human part, word for word:

1. Open `chrome://extensions` (Yandex: `browser://extensions`), turn on **Developer mode** (top right).
2. Press **Load unpacked** and pick the folder `extension/app` inside this project (give them the full path).
3. Pin it: the puzzle icon next to the address bar > the pin next to "Passwords".

### 5. First use (they do this, in their browser)

1. Open the app, sign in with the user from step 2.
2. **Make your vault**: a long master password they will remember, then **Download Emergency Kit** and keep it safe.
   Nobody can reset the master password or the Secret Key.
3. **Import** their LastPass export if they have one (LastPass: Advanced options > Export > LastPass CSV File), then
   delete the CSV file.
4. Top right **Connect** > **Connect this browser**, then click the extension icon and unlock it with the master password.

Done. Tell them: a new browser or phone asks for the Secret Key once (it's in the Emergency Kit); updates to the
extension = `npm run extension:build` and the reload arrow in `chrome://extensions`.

## If something fails

- **"This account is not allowed here"**: their email is not in `ALLOWED_EMAILS` on Vercel (redeploy after changing it).
- **"Sign-in is not configured"**: the `NEXT_PUBLIC_SUPABASE_*` variables are missing on Vercel; add them and redeploy
  (`NEXT_PUBLIC_*` values are built into the page, so a redeploy is needed).
- **The Connect pop-up says the extension is not installed**: `NEXT_PUBLIC_EXTENSION_ID` on Vercel must match the id
  `extension:setup` printed, the site given to `extension:setup` must be the exact production address, and the extension
  must be loaded from `extension/app`.
- **2FA says it isn't set up**: `TWOFA_ENCRYPTION_KEY` is missing on Vercel.
- **The database calls fail**: the schema was not run, or the `service_role` key is wrong.
