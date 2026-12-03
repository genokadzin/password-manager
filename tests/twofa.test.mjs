// 2FA: the official test values of RFC 4226 (HOTP) and RFC 6238 (TOTP), pasted keys and QR links, and the server's
// encryption (round trip, tampering, wrong account).
import test from "node:test";
import assert from "node:assert/strict";
import { base32Decode, codesAt, hotp, parseKeyInput } from "../lib/twofa.ts";
import { encryptionKey, seal, unseal } from "../lib/twofa-server.ts";

const ascii = (s) => new TextEncoder().encode(s);

test("RFC 4226 HOTP values", async () => {
  const want = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"];
  for (let i = 0; i < want.length; i++) assert.equal(await hotp(ascii("12345678901234567890"), i, 6, "SHA1"), want[i]);
});

test("RFC 6238 TOTP values (SHA1, SHA256, SHA512, 8 digits)", async () => {
  const keys = { SHA1: "12345678901234567890", SHA256: "12345678901234567890123456789012", SHA512: "1234567890123456789012345678901234567890123456789012345678901234" };
  const cases = [
    [59, "94287082", "46119246", "90693936"],
    [1111111109, "07081804", "68084774", "25091201"],
    [20000000000, "65353130", "77737706", "47863826"],
  ];
  for (const [t, a, b, c] of cases) {
    assert.equal((await codesAt(ascii(keys.SHA1), { digits: 8, period: 30, algorithm: "SHA1" }, t * 1000)).code, a);
    assert.equal((await codesAt(ascii(keys.SHA256), { digits: 8, period: 30, algorithm: "SHA256" }, t * 1000)).code, b);
    assert.equal((await codesAt(ascii(keys.SHA512), { digits: 8, period: 30, algorithm: "SHA512" }, t * 1000)).code, c);
  }
});

test("pasted keys and QR links", () => {
  const k = parseKeyInput("jbsw y3dp ehpk 3pxp");
  assert.equal(k.key, "JBSWY3DPEHPK3PXP");
  const q = parseKeyInput("otpauth://totp/Instagram:me?secret=JBSWY3DPEHPK3PXP&issuer=Instagram&digits=6&period=30");
  assert.equal(q.issuer, "Instagram");
  assert.equal(q.account, "me");
  assert.ok("error" in parseKeyInput(""));
  assert.ok(base32Decode("JBSWY3DPEHPK3PXP").length > 0);
});

test("server encryption: round trip, tampering and another account are refused", () => {
  const key = encryptionKey(Buffer.alloc(32, 7).toString("base64"));
  const s = seal("JBSWY3DPEHPK3PXP", "abc", key);
  assert.equal(unseal(s, "abc", key), "JBSWY3DPEHPK3PXP");
  assert.throws(() => unseal(s, "other", key));
  assert.throws(() => unseal({ ...s, data: Buffer.from("x").toString("base64") }, "abc", key));
  assert.throws(() => encryptionKey(""));
});
