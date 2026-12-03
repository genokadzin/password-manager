# Your own password manager (+ 2FA codes)

A self-hosted replacement for LastPass / 1Password that you run on your own Supabase and Vercel, for free. Built with
Claude Code.

- **Passwords vault**: logins and secure notes, search, folders, favourites, a password generator, earlier passwords and
  every earlier version kept, export to CSV.
- **Import from LastPass** in one go (the LastPass CSV export, notes included). The file is read in your browser and
  never uploaded as it is.
- **End-to-end encrypted, the 1Password way**: your master password plus a random Secret Key seal everything in your
  browser. The server only stores boxes it can't open. A stolen database is useless.
- **Chrome extension** (also Yandex, Brave, Edge, Arc): fills logins, shows a list when a site has several accounts,
  offers to save new logins and update changed passwords, copy / fill / delete from its window.
- **The multi-account fix**: with many Google accounts, LastPass, 1Password and Bitwarden often fill the wrong password
  on Google's separate password screen. This one fills the account the page shows, or the one you picked on the email
  screen, and asks when it can't know. It never guesses.
- **2FA codes**: save the 2FA key of any account (or paste the QR link) and get its live 6-digit code, with backup codes.
- One-time codes of saved logins show next to the password and fill on the code screen.

## The easy way: let Claude Code set it up

Open [Claude Code](https://claude.com/claude-code) (or Cursor / Codex) in an empty folder and paste:

```
Set up my own password manager from https://github.com/genokadzin/password-manager.
Clone it and follow its CLAUDE.md.
```

It does the install, the database, the deploy and the extension build itself, and only asks you for what needs a person:
a free Supabase and Vercel account, a Supabase access token, one browser login to Vercel, and two clicks in Chrome to
load the extension. Your master password you pick yourself, in your browser, at the end; the AI never sees it.

Prefer doing it by hand? The steps are below.

## How the security works

```
master password --PBKDF2-SHA256, 650,000 rounds--> 32 bytes ┐
Secret Key (120 random bits)              --HKDF--> 32 bytes ┘ XOR = your unlock key
unlock key --AES-256-GCM--> your vault key (random, made once)
vault key  --AES-256-GCM--> every item (its id sealed in, so items can't be swapped)
```

- The server (Vercel + Supabase) holds only the salt, the sealed vault key and the sealed items.
- To open your vault someone needs your master password AND your Secret Key. The Secret Key lives on your devices and in
  your Emergency Kit (download it when you make the vault and keep it offline).
- **Nobody can reset them.** Lose both the master password and the Secret Key, and the vault is gone. That is the price
  of a server that can't read your passwords.
- 2FA keys are encrypted on the server with `TWOFA_ENCRYPTION_KEY` and only ever leave it as codes.
- The extension keeps its sealed copy in its own storage, holds the vault key only in memory while unlocked, fills only
  visible fields after a real click or on the exact site the login was saved for, and never fills a login form that sits
  inside another site's page on its own.
- The web app is as trustworthy as whoever can deploy it: anyone who can push code to your Vercel project could ship a
  page that reads your master password as you type it. The extension is local code you load yourself.

## Set it up (about 20 minutes)

You need: a free [Supabase](https://supabase.com) account, a free [Vercel](https://vercel.com) account, Node.js 22.6+
and Google Chrome (or Yandex / Brave / Edge / Arc).

### 1. Supabase

1. Create a new project.
2. **SQL Editor** > New query > paste all of [`supabase/schema.sql`](supabase/schema.sql) > **Run**.
3. **Authentication > Sign In / Providers > Email**: turn **off** "Allow new users to sign up" (nobody else can then
   make an account).
4. **Authentication > Users > Add user**: your email + a password, tick "Auto confirm". This is your sign-in to the app
   (not your master password).
5. **Project Settings > API**: copy the Project URL, the `anon` key and the `service_role` key.

### 2. Get the code and your settings

```sh
git clone https://github.com/genokadzin/password-manager.git
cd password-manager
npm install
cp .env.example .env.local
openssl rand -base64 32   # this is your TWOFA_ENCRYPTION_KEY
```

Fill in `.env.local`:

| Variable | What |
|---|---|
| `NEXT_PUBLIC_SUPABASE_URL` | the Project URL |
| `NEXT_PUBLIC_SUPABASE_ANON_KEY` | the `anon` key |
| `SUPABASE_SERVICE_ROLE_KEY` | the `service_role` key (server only, never share it) |
| `ALLOWED_EMAILS` | your email (the user you added in step 1.4) |
| `TWOFA_ENCRYPTION_KEY` | the `openssl` output. Never change or lose it |
| `NEXT_PUBLIC_EXTENSION_ID` | leave empty for now (step 4) |

### 3. Deploy to Vercel

1. Push the code to your own GitHub (or use Vercel's "Import Git Repository" on a fork).
2. In Vercel: **Add New > Project** > pick the repo > add the same environment variables > **Deploy**.
3. Note your address, for example `https://my-passwords.vercel.app`.

### 4. The Chrome extension

```sh
npm run extension:setup -- --site https://my-passwords.vercel.app
```

This makes your extension's private key (`extension/key.pem`, keep it and never commit it) and prints your
**extension id**. Put it in `NEXT_PUBLIC_EXTENSION_ID` in `.env.local` and in Vercel, then **redeploy** on Vercel.

```sh
npm run extension:build
```

Then in Chrome open `chrome://extensions` (Yandex: `browser://extensions`), turn on **Developer mode** (top right),
press **Load unpacked** and pick the folder **`extension/app`**. Pin it from the puzzle icon.

### 5. Start using it

1. Open your app, sign in with the user from step 1.4.
2. **Make your vault**: pick a long master password, then **download the Emergency Kit** with your Secret Key.
3. **Import** your LastPass export (LastPass: Advanced options > Export > LastPass CSV File). Delete the CSV afterwards.
4. **Connect** (top right) > **Connect this browser**, then click the extension and unlock it with your master password.
5. In the extension's Settings, Chrome's own password saving is already off, so the two managers don't fight.

A new browser or phone asks for the Secret Key once (it's in the Emergency Kit).

## Updating the extension

Unpacked extensions don't update from a store. After you change the code or pull an update:

```sh
npm run extension:build
```

and press the reload arrow on the extension in `chrome://extensions`. Or let it update itself: build straight into the
folder your browser loaded it from and the running extension reloads within a minute (it checks every file first, so a
half-copied folder never loads):

```sh
EXTENSION_LOCAL_DIR="/path/to/the/folder/you/loaded" npm run extension:build
```

## Local development

```sh
npm run dev          # http://localhost:3000
npm test             # crypto, LastPass import, generator, site matching, the account decision, 2FA (RFC values)
npm run typecheck
```

For the extension against a local app: `npm run extension:setup -- --site http://localhost:3000`.

## What is where

| Path | What |
|---|---|
| `lib/passwords/crypto.ts` | the encryption (WebCrypto only, no crypto packages) |
| `lib/passwords/items.ts` | an item, the LastPass import, the generator, the strength hint |
| `lib/passwords/match.ts` | which logins belong to a page and which account to fill on each login step |
| `app/api/passwords/` | the vault API (sealed items only) and the extension's route (a device token) |
| `app/api/2fa/`, `lib/twofa*.ts` | 2FA codes (TOTP, RFC 6238) |
| `components/passwords/`, `components/twofa/` | the pages |
| `extension/` | the Chrome extension (`src/` TypeScript, `static/` pages, `manifest.template.json`) |
| `supabase/schema.sql` | the database |

## Not included

- An iPhone / Android app. On a phone, open your app in the browser and use "Add to Home Screen". Autofill inside phone
  apps needs a native app.
- Sharing passwords with other people. One vault per login; add more emails to `ALLOWED_EMAILS` and each person gets
  their own vault.

## License

MIT. Use it, change it, share it. No warranty: you are responsible for your own setup and your own passwords.
