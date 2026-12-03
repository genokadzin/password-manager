// The vault: the cryptography, the LastPass import, the generator, site matching and the
// "which account" decision (the Google multi-account fix). npm run test:passwords
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import crypto from "node:crypto";
import * as C from "../lib/passwords/crypto.ts";
import * as I from "../lib/passwords/items.ts";
import * as M from "../lib/passwords/match.ts";
import { PASSWORDS_EXTENSION_VERSION } from "../lib/passwords/shared.ts";
import { allowedEmails } from "../lib/auth/server.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

// ---------- crypto ----------

test("Secret Key: format, check character catches typos and swaps", () => {
  // every single-character typo of one key, at every position, with every other character
  const k0 = C.newSecretKey().replace(/-/g, "").slice(3);
  for (let pos = 0; pos < k0.length; pos++)
    for (const c of C.SK_ALPHABET) if (c !== k0[pos]) assert.ok("error" in C.parseSecretKey(k0.slice(0, pos) + c + k0.slice(pos + 1)), `typo at ${pos} -> ${c}`);
  for (let i = 0; i < 300; i++) {
    const k = C.newSecretKey();
    assert.match(k, /^PW1-[A-HJ-NP-Z2-9]{5}-[A-HJ-NP-Z2-9]{5}-[A-HJ-NP-Z2-9]{5}-[A-HJ-NP-Z2-9]{5}-[A-HJ-NP-Z2-9]{5}$/);
    assert.deepEqual(C.parseSecretKey(k), { key: k });
    assert.deepEqual(C.parseSecretKey(k.toLowerCase().replace(/-/g, " ")), { key: k }, "spaces + lowercase are fine");
    assert.deepEqual(C.parseSecretKey(k.slice(4)), { key: k }, "without PW1");
    const chars = k.replace(/-/g, "").slice(3).split("");
    const j = 3 + (i % 20);
    const typo = [...chars];
    typo[j] = C.SK_ALPHABET[(C.SK_ALPHABET.indexOf(typo[j]) + 1 + (i % 30)) % 32];
    assert.ok("error" in C.parseSecretKey(typo.join("")), "one wrong character is caught");
    // Luhn mod 32 misses only the swap of the first and last letter of the alphabet ("A" and "9")
    const pair = new Set([chars[j], chars[j + 1]]);
    if (chars[j] !== chars[j + 1] && !(pair.has("A") && pair.has("9"))) {
      const swap = [...chars];
      [swap[j], swap[j + 1]] = [swap[j + 1], swap[j]];
      assert.ok("error" in C.parseSecretKey(swap.join("")), "a swap of neighbours is caught");
    }
  }
  assert.ok("error" in C.parseSecretKey(""));
  assert.ok("error" in C.parseSecretKey("PW1-ABCDE"));
  assert.match(C.parseSecretKey("PW1-0BCDE-FGHJK-LMNPQ-RSTUV-WXYZ2").error, /0, 1/);
});

test("vault: wrap / unwrap with password + Secret Key; either one wrong = WrongPassword; items bound to their id", async () => {
  const kdf = C.newKdf();
  assert.ok(C.validKdf(kdf));
  assert.equal(kdf.iterations, 650_000);
  const sk = C.newSecretKey();
  const raw = C.newVaultKeyBytes();
  const t0 = Date.now();
  const unlock = await C.unlockKey("correct horse battery", sk, kdf);
  const ms = Date.now() - t0;
  assert.ok(ms > 15, `the key derivation is slow on purpose (${ms} ms)`);
  const wrapped = await C.wrapVaultKey(unlock, raw);
  assert.match(wrapped, /^v1\./);
  assert.deepEqual(await C.unwrapVaultKey(await C.unlockKey("correct horse battery", sk, kdf), wrapped), raw);
  await assert.rejects(C.unwrapVaultKey(await C.unlockKey("correct horse batterY", sk, kdf), wrapped), C.WrongPassword);
  await assert.rejects(C.unwrapVaultKey(await C.unlockKey("correct horse battery", C.newSecretKey(), kdf), wrapped), C.WrongPassword);
  await assert.rejects(C.unwrapVaultKey(await C.unlockKey("correct horse battery", sk, C.newKdf()), wrapped), C.WrongPassword, "another salt");
  // NFKC: the same password typed with a composed / decomposed accent opens the vault
  const u1 = await C.unlockKey("café", sk, kdf);
  const w = await C.wrapVaultKey(u1, raw);
  assert.deepEqual(await C.unwrapVaultKey(await C.unlockKey("café", sk, kdf), w), raw);

  const vk = await C.importVaultKey(raw);
  const id = C.newId();
  assert.match(id, C.UUID_RE);
  const sealed = await C.sealItem(vk, id, { password: "hunter2" });
  assert.ok(!sealed.includes("hunter2"));
  assert.deepEqual(await C.openItem(vk, id, sealed), { password: "hunter2" });
  await assert.rejects(C.openItem(vk, C.newId(), sealed), "moved onto another id = can't be opened");
  const tampered = sealed.slice(0, -4) + (sealed.slice(-4) === "AAAA" ? "BBBB" : "AAAA");
  await assert.rejects(C.openItem(vk, id, tampered), "tampering is caught");
  await assert.rejects(C.openItem(await C.importVaultKey(C.newVaultKeyBytes()), id, sealed), "another vault key");
});

test("kdf from a tampered server is refused (no weak settings)", async () => {
  assert.equal(C.validKdf({ alg: "pbkdf2-sha256", iterations: 1000, salt: C.b64(C.randomBytes(16)) }), false);
  assert.equal(C.validKdf({ alg: "pbkdf2-sha1", iterations: 650000, salt: C.b64(C.randomBytes(16)) }), false);
  assert.equal(C.validKdf({ alg: "pbkdf2-sha256", iterations: 650000, salt: C.b64(C.randomBytes(4)) }), false);
  await assert.rejects(C.unlockKey("x", C.newSecretKey(), { alg: "pbkdf2-sha256", iterations: 1, salt: "AAAA" }));
});

// ---------- items + LastPass ----------

test("cleanItem keeps limits and drops unknown fields; a changed password goes into the history", () => {
  const it = I.cleanItem({ name: "x".repeat(500), urls: ["a.com", "", 5], evil: 1, match: "bogus", fav: "yes" });
  assert.equal(it.name.length, I.LIMITS.name);
  assert.deepEqual(it.urls, ["a.com"]);
  assert.equal(it.match, "domain");
  assert.equal(it.fav, false);
  assert.equal("evil" in it, false);
  const a = I.cleanItem({ password: "one" });
  const b = I.withEdit(a, { password: "two" }, 1000);
  assert.equal(b.password, "two");
  assert.deepEqual(b.history, [{ password: "one", until: 1000 }]);
  const c = I.withEdit(b, { name: "renamed" }, 2000);
  assert.equal(c.history.length, 1, "no new history entry without a password change");
});

const LP = [
  "url,username,password,totp,extra,name,grouping,fav",
  'https://accounts.google.com/,john@gmail.com,"p,w""1",JBSWY3DPEHPK3PXP,,Google - main,Personal,1',
  "https://accounts.google.com/,work@example.com,pw2,,,Google - work,Work\\Google,0",
  'http://sn,,,,"NoteType:Server\nHostname:1.2.3.4\nPassword:x",Server root,Servers,0',
  "https://site.com,me,a&amp;b,,Tom &amp; Jerry,Site &lt;1&gt;,,0",
  ",,,,,,,",
  "android://com.app,me,pw,,,,Apps,0",
].join("\r\n");

test("LastPass CSV: quoted commas and quotes, notes (http://sn) with line breaks, folders, favourites, TOTP, entities", () => {
  const r = I.parseLastPass(LP, { now: 5 });
  assert.equal(r.error, undefined);
  assert.equal(r.logins, 4);
  assert.equal(r.notes, 1);
  assert.equal(r.withTotp, 1);
  assert.deepEqual(r.skipped, [{ line: 6, why: "The row is empty." }]);
  const [g1, g2, note, site, app] = r.rows.map((x) => x.item);
  assert.equal(g1.password, 'p,w"1');
  assert.equal(g1.fav, true);
  assert.equal(g1.totp, "JBSWY3DPEHPK3PXP");
  assert.equal(g1.folder, "Personal");
  assert.equal(g2.folder, "Work / Google", "LastPass sub folders");
  assert.equal(note.type, "note");
  assert.deepEqual(note.urls, []);
  assert.match(note.notes, /Hostname:1\.2\.3\.4\nPassword:x/);
  assert.equal(site.name, "Site <1>");
  assert.equal(site.notes, "Tom & Jerry");
  assert.equal(site.password, "a&amp;b", "passwords are kept as they are unless asked");
  assert.equal(r.entityPasswords, 1);
  assert.equal(I.parseLastPass(LP, { decodePasswords: true }).rows[3].item.password, "a&b");
  assert.deepEqual(app.urls, ["android://com.app"]);
  assert.deepEqual(r.folders, ["Apps", "Personal", "Servers", "Work / Google"]);
  // the round trip back to CSV reads the same
  const again = I.parseLastPass(I.toCsv(r.rows.map((x) => x.item)), { now: 5 });
  assert.deepEqual(again.rows.map((x) => [x.item.password, x.item.notes, x.item.username]), r.rows.map((x) => [x.item.password, x.item.notes, x.item.username]));
});

test("LastPass CSV: older export without totp, BOM, LF only; a non-LastPass file is refused", () => {
  const r = I.parseLastPass("﻿url,username,password,extra,name,grouping,fav\nhttps://a.com,u,p,,A,,0\n");
  assert.equal(r.logins, 1);
  assert.equal(r.rows[0].item.password, "p");
  assert.match(I.parseLastPass("name,email\nx,y").error, /not a LastPass export/);
  assert.match(I.parseLastPass("").error, /empty/);
});

test("generator: length, kinds, no look-alikes; strength hint", () => {
  for (let i = 0; i < 200; i++) {
    const p = I.generatePassword({ length: 8 + (i % 40) });
    assert.equal(p.length, 8 + (i % 40));
    assert.match(p, /[a-z]/);
    assert.match(p, /[A-Z]/);
    assert.match(p, /[2-9]/);
    assert.match(p, /[!@#$%^&*\-_=+?]/);
    assert.doesNotMatch(p, /[lIO01]/);
    assert.match(p[0], /[a-zA-Z]/);
  }
  assert.doesNotMatch(I.generatePassword({ symbols: false, length: 64 }), /[^a-zA-Z2-9]/);
  assert.equal(I.strength("password123").label, "Weak");
  assert.equal(I.strength(I.generatePassword({ length: 20 })).label, "Strong");
});

// ---------- matching ----------

const login = (o) => I.cleanItem({ type: "login", ...o });

test("sites: subdomains match, public suffixes (vercel.app, github.io) do not join strangers, equivalents, modes", () => {
  const page = (u) => M.siteOf(u);
  assert.equal(page("https://accounts.google.com/x").domain, "google.com");
  assert.equal(M.matchScore(login({ urls: ["https://accounts.google.com"] }), page("https://accounts.google.com/v3/signin")), 3);
  assert.equal(M.matchScore(login({ urls: ["mail.google.com"] }), page("https://accounts.google.com/")), 2);
  assert.equal(M.matchScore(login({ urls: ["https://youtube.com"] }), page("https://accounts.google.com/")), 1);
  assert.equal(M.matchScore(login({ urls: ["https://a.vercel.app"] }), page("https://b.vercel.app/")), 0, "two Vercel projects are two sites");
  assert.equal(M.matchScore(login({ urls: ["https://me.github.io"] }), page("https://evil.github.io/")), 0);
  assert.equal(M.matchScore(login({ urls: ["https://shop.co.uk"] }), page("https://other.co.uk/")), 0);
  assert.equal(M.matchScore(login({ urls: ["https://google.com.evil.com"] }), page("https://google.com/")), 0);
  assert.equal(M.matchScore(login({ urls: ["https://a.example.com"], match: "host" }), page("https://b.example.com/")), 0);
  assert.equal(M.matchScore(login({ urls: ["https://example.com/admin"], match: "exact" }), page("https://example.com/admin/login")), 4);
  assert.equal(M.matchScore(login({ urls: ["https://example.com/admin"], match: "exact" }), page("https://example.com/shop")), 0);
  assert.equal(M.matchScore(login({ urls: ["https://example.com"], match: "never" }), page("https://example.com/")), 0);
  assert.equal(M.matchScore(I.cleanItem({ type: "note", urls: ["https://example.com"] }), page("https://example.com/")), 0);
  assert.equal(M.matchScore(login({ urls: ["http://192.168.1.1"] }), page("http://192.168.1.1/login")), 3);
  assert.equal(M.insecureFor(login({ urls: ["https://example.com"] }), page("http://example.com/")), true);
  assert.equal(M.secureSite(page("http://example.com")), false);
  assert.equal(M.secureSite(page("http://localhost:3000")), true);
  assert.equal(M.siteOf("javascript:alert(1)"), null);
  assert.equal(M.siteOf("file:///etc/passwd"), null);
});

test("account names: Gmail dots, +tags, googlemail, bare usernames", () => {
  assert.ok(M.sameUser("John.Doe@gmail.com", "johndoe@gmail.com"));
  assert.ok(M.sameUser("johndoe+shop@googlemail.com", "johndoe@gmail.com"));
  assert.ok(M.sameUser("johndoe", "johndoe@gmail.com"));
  assert.ok(M.sameUser("john.doe", "johndoe@gmail.com"));
  assert.ok(!M.sameUser("john.doe", "johndoe@example.com"), "dots only count at Gmail");
  assert.ok(!M.sameUser("john@a.com", "john@b.com"));
  assert.ok(M.sameUser("John@Example.com", "john@example.com"));
});

// The Google problem: 30 accounts on accounts.google.com, email screen, then a separate password screen.
const google = Array.from({ length: 30 }, (_, i) => ({ id: `g${i}`, username: `acc${i}@gmail.com`, score: 3, lastUsed: i === 7 ? 9e12 : i }));

test("Google, step 1 (email screen): 30 accounts = ask, never fill one", () => {
  const d = M.decide(google, { step: "username", hints: [], typed: "", now: 1 });
  assert.ok("ask" in d);
  assert.equal(d.ask.length, 30);
  assert.equal(d.ask[0], "g7", "the last used one is on top of the list, but it is only a suggestion");
});

test("Google, step 2 (password screen): the email the page shows wins over the last used account", () => {
  const d = M.decide(google, { step: "password", hints: ["acc12@gmail.com"], typed: "", now: 1 });
  assert.deepEqual(d, { fill: "g12", why: "page" });
});

test("Google, step 2: no email on the page, the pick from step 1 in this tab is used", () => {
  const d = M.decide(google, { step: "password", hints: [], typed: "", session: { itemId: "g3", username: "acc3@gmail.com", at: 0 }, now: 60_000 });
  assert.deepEqual(d, { fill: "g3", why: "previous step" });
});

test("Google, step 2: the page shows ANOTHER account than step 1 (went back, chose another) = the page wins", () => {
  const d = M.decide(google, { step: "password", hints: ["acc20@gmail.com"], typed: "", session: { itemId: "g3", username: "acc3@gmail.com", at: 0 }, now: 1000 });
  assert.deepEqual(d, { fill: "g20", why: "page" });
});

test("Google, step 2: the page shows an account we have no password for = ask, never fill a different one", () => {
  const d = M.decide(google, { step: "password", hints: ["stranger@gmail.com"], typed: "", session: { itemId: "g3", username: "acc3@gmail.com", at: 0 }, now: 1000 });
  assert.ok("ask" in d);
  assert.equal(d.seen, "stranger@gmail.com");
});

test("Google, step 2: no email, no step 1 (an old tab), 30 accounts = ask", () => {
  assert.ok("ask" in M.decide(google, { step: "password", hints: [], typed: "", now: 1 }));
  assert.ok("ask" in M.decide(google, { step: "password", hints: [], typed: "", session: { username: "acc3@gmail.com", at: 0 }, now: M.SESSION_MS + 1 }), "a pick older than 15 min doesn't count");
});

test("two saved passwords for the same account (duplicates from LastPass) = ask between those two only", () => {
  const list = [...google, { id: "dup", username: "acc12@gmail.com", score: 3, lastUsed: 0 }];
  const d = M.decide(list, { step: "password", hints: ["acc12@gmail.com"], typed: "", now: 1 });
  assert.deepEqual(d.ask?.sort(), ["dup", "g12"]);
  const s = M.decide(list, { step: "password", hints: ["acc12@gmail.com"], typed: "", session: { itemId: "dup", username: "acc12@gmail.com", at: 0 }, now: 1 });
  assert.deepEqual(s, { fill: "dup", why: "page" }, "the one picked on step 1 settles it");
});

test("a form with both fields: typed username decides; one login = fill; several = ask", () => {
  assert.deepEqual(M.decide(google, { step: "both", hints: [], typed: "ACC5@gmail.com", now: 1 }), { fill: "g5", why: "typed" });
  assert.ok("ask" in M.decide(google, { step: "both", hints: [], typed: "", now: 1 }));
  assert.deepEqual(M.decide([google[0]], { step: "both", hints: [], typed: "", now: 1 }), { fill: "g0", why: "only one" });
  assert.ok("none" in M.decide([], { step: "both", hints: [], typed: "", now: 1 }));
  assert.ok("ask" in M.decide(google, { step: "password", hints: [], typed: "nobody@x.com", now: 1 }));
});

test("same site beats an equivalent site; a page naming several accounts uses step 1 to choose", () => {
  const list = [{ id: "yt", username: "a@gmail.com", score: 1, lastUsed: 9 }, { id: "g", username: "a@gmail.com", score: 3, lastUsed: 0 }];
  assert.deepEqual(M.decide(list, { step: "password", hints: ["a@gmail.com"], typed: "", now: 1 }), { fill: "g", why: "page" });
  const many = M.decide(google, { step: "password", hints: ["acc1@gmail.com", "acc2@gmail.com"], typed: "", session: { itemId: "g2", username: "acc2@gmail.com", at: 0 }, now: 1 });
  assert.deepEqual(many, { fill: "g2", why: "previous step" });
  assert.ok("ask" in M.decide(google, { step: "password", hints: ["acc1@gmail.com", "acc2@gmail.com"], typed: "", now: 1 }));
});

test("one-time code step: the account of the step before, else ask", () => {
  assert.deepEqual(M.decide(google, { step: "totp", hints: [], typed: "", session: { itemId: "g4", username: "acc4@gmail.com", at: 0 }, now: 1 }), { fill: "g4", why: "previous step" });
  assert.ok("ask" in M.decide(google, { step: "totp", hints: [], typed: "", now: 1 }));
});

// ---------- wiring ----------

test("access: only ALLOWED_EMAILS; the extension's route reaches only the vault", () => {
  assert.deepEqual(allowedEmails(" A@x.com, b@y.com "), ["a@x.com", "b@y.com"]);
  assert.deepEqual(allowedEmails(""), [], "empty = nobody");
  const page = fs.readFileSync(path.join(ROOT, "app/api/passwords/route.ts"), "utf8");
  assert.match(page, /authorize\(req\)/, "the page route checks the sign-in itself");
  const dev = fs.readFileSync(path.join(ROOT, "app/api/passwords/device/route.ts"), "utf8");
  assert.match(dev, /deviceFor\(/, "the device route checks its token itself");
  assert.doesNotMatch(dev, /rekey|pair|revoke|history/, "a device can't change the master password, pair or unpair");
  const twofa = fs.readFileSync(path.join(ROOT, "app/api/2fa/route.ts"), "utf8");
  assert.match(twofa, /authorize\(req\)/);
});

test("the extension: no key in the repo, version matches the app, permissions stay small, the id comes from your key", () => {
  const man = JSON.parse(fs.readFileSync(path.join(ROOT, "extension/manifest.template.json"), "utf8"));
  assert.equal(man.key, undefined, "every copy makes its own key (npm run extension:setup)");
  assert.equal(man.version, PASSWORDS_EXTENSION_VERSION);
  assert.equal(man.manifest_version, 3);
  assert.deepEqual([...man.permissions].sort(), ["alarms", "idle", "privacy", "storage", "tabs", "webNavigation"]);
  assert.equal(man.content_security_policy?.extension_pages?.includes("unsafe-eval"), false);
  // the id Chrome gives an unpacked extension = the first 32 hex of sha256(public key), a-p
  const { publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const der = publicKey.export({ type: "spki", format: "der" });
  const id = [...crypto.createHash("sha256").update(der).digest("hex").slice(0, 32)].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join("");
  assert.match(id, /^[a-p]{32}$/);
  const gitignore = fs.readFileSync(path.join(ROOT, ".gitignore"), "utf8");
  assert.match(gitignore, /extension\/key\.pem/, "the private key never goes to git");
});

test("a bare saved name stands only for a Gmail address; a saved full address wins over a bare name", () => {
  assert.ok(M.sameUser("john", "john@gmail.com"));
  assert.ok(!M.sameUser("john", "john@workspace.com"), "never john -> john@anything");
  const list = [{ id: "bare", username: "john", score: 3, lastUsed: 9 }, { id: "full", username: "john@gmail.com", score: 3, lastUsed: 0 }];
  assert.deepEqual(M.decide(list, { step: "password", hints: ["john@gmail.com"], typed: "", now: 1 }), { fill: "full", why: "page" });
  assert.ok("ask" in M.decide([{ id: "bare", username: "john", score: 3, lastUsed: 0 }, { id: "x", username: "x@y.com", score: 3, lastUsed: 0 }], { step: "password", hints: ["john@workspace.com"], typed: "", now: 1 }));
});

test("something typed on the email step = the whole list (it filters by the typing), never 'nothing saved'", () => {
  const d = M.decide(google, { step: "username", hints: [], typed: "acc", now: 1 });
  assert.ok("ask" in d && d.ask.length === 30);
});

test("sister sites share a login frame (Apple's frame inside icloud.com), strangers do not", () => {
  assert.ok(M.sameLogin(M.siteOf("https://idmsa.apple.com/"), M.siteOf("https://www.icloud.com/")));
  assert.ok(!M.sameLogin(M.siteOf("https://shop.test/"), M.siteOf("https://evil.test/")));
});
