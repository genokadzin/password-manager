// Constants the web app, the server, the middleware and the Chrome extension share.

/** Your extension's id: `npm run extension:setup` makes a signing key for YOUR copy, prints its id and you put it in
 *  NEXT_PUBLIC_EXTENSION_ID. The web app talks to the extension through externally_connectable with it. */
export const PASSWORDS_EXTENSION_ID = (process.env.NEXT_PUBLIC_EXTENSION_ID || "").trim();

/** The extension version the web app offers (extension/manifest.json "version"; checked by the tests). */
export const PASSWORDS_EXTENSION_VERSION = "1.3.0";

/** Where the Secret Key of each login is kept on this device (the browser's localStorage, never sent anywhere). */
export const secretKeyStorage = (email: string) => `pw-secret-key:${email.toLowerCase()}`;

/** The web app locks itself after this long without a key press, click or touch. */
export const PAGE_LOCK_MS = 15 * 60_000;

/** A copied password is wiped from the clipboard after this long (if it is still there). */
export const CLIPBOARD_CLEAR_MS = 30_000;
