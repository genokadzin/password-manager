// One-time setup of YOUR copy of the Chrome extension:
//   npm run extension:setup -- --site https://your-app.vercel.app
// Makes a private signing key (extension/key.pem, never commit it), writes extension/config.json (your site + the key's
// public half) and prints the extension id to put in NEXT_PUBLIC_EXTENSION_ID. The id comes from the key, so it stays the
// same in every browser and after every update; the web app talks to the extension by that id.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const arg = (name) => {
  const i = process.argv.indexOf(`--${name}`);
  return i > -1 ? process.argv[i + 1] : undefined;
};
const raw = arg("site");
if (!raw) {
  console.error("Usage: npm run extension:setup -- --site https://your-app.vercel.app");
  process.exit(1);
}
let site;
try {
  site = new URL(raw).origin;
} catch {
  console.error(`Not a web address: ${raw}`);
  process.exit(1);
}
if (!/^https:\/\//.test(site) && !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(site)) {
  console.error("The site must be https (or http://localhost for testing).");
  process.exit(1);
}

const keyFile = path.join(ROOT, "extension", "key.pem");
if (!fs.existsSync(keyFile)) {
  const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  fs.writeFileSync(keyFile, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  console.log("Made extension/key.pem (keep it private and backed up: it fixes your extension's id).");
}
const der = crypto.createPublicKey(fs.readFileSync(keyFile)).export({ type: "spki", format: "der" });
const id = [...crypto.createHash("sha256").update(der).digest("hex").slice(0, 32)].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join("");
const config = { site, key: der.toString("base64"), id };
fs.writeFileSync(path.join(ROOT, "extension", "config.json"), JSON.stringify(config, null, 2) + "\n");
console.log(`\nSite:          ${site}\nExtension id:  ${id}\n\nNow set this in .env.local AND in Vercel's environment variables, then redeploy:\n  NEXT_PUBLIC_EXTENSION_ID=${id}\n\nThen: npm run extension:build`);
