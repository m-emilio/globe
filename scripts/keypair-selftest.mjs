// Disposable keys only. Extraction and registration preparation must work offline.
import assert from "node:assert/strict";
import { build } from "esbuild";
import * as openpgp from "openpgp";
import { armor, decryptKey, enums, readKey, readPrivateKey } from "openpgp";

const result = await build({
  entryPoints: ["src/client/pgpAuth.ts"], platform: "browser", format: "esm",
  bundle: true, write: false, minify: true,
});
const { generateKeypair, publicFromPrivateKey, publicKeyForRegistration } =
  await import("data:text/javascript;base64," + Buffer.from(result.outputFiles[0].contents).toString("base64"));

const originalFetch = globalThis.fetch;
let requests = 0;
globalThis.fetch = async () => { requests++; throw new Error("Unexpected network call"); };
try {
  for (const profile of ["curve25519", "rsa2048", "ecc_p521"]) {
    const encrypted = profile === "rsa2048";
    const pair = await generateKeypair({ profile, passphrase: encrypted ? "disposable-test-only" : undefined });
    const secret = await readPrivateKey({ armoredKey: pair.privateKeyArmored });
    const { public: identity, encrypted: locked } =
      await publicFromPrivateKey("\ufeff" + pair.privateKeyArmored.replace(/\r?\n/g, "\r\n"));
    assert.equal(locked, encrypted);
    if (encrypted) {
      const unlocked = await decryptKey({ privateKey: secret, passphrase: "disposable-test-only" });
      assert.equal(unlocked.getFingerprint(), identity.fingerprint);
    }
    assert.equal(identity.fingerprint, pair.fingerprint);
    if (profile === "ecc_p521") assert.match(identity.fingerprint, /^[a-f0-9]{40}$/);
    assert.deepEqual(Object.keys(identity).sort(), ["fingerprint", "publicKeyArmored"]);
    const pub = await readKey({ armoredKey: identity.publicKeyArmored });
    assert.equal(pub.isPrivate(), false);
    assert.equal(pub.getFingerprint(), secret.getFingerprint());
    assert.deepEqual(pub.write(), secret.toPublic().write());
    assert.equal(await publicKeyForRegistration(pair.publicKeyArmored), identity.publicKeyArmored);
    await assert.rejects(readPrivateKey({ armoredKey: identity.publicKeyArmored }));
    const multi = armor(enums.armor.privateKey, Buffer.concat([secret.write(), secret.write()]));
    for (const bad of [
      "", pair.publicKeyArmored, pair.privateKeyArmored.slice(0, -40), multi,
      pair.privateKeyArmored + pair.publicKeyArmored, "extra\n" + pair.privateKeyArmored,
      pair.publicKeyArmored.replaceAll("PUBLIC KEY BLOCK", "PRIVATE KEY BLOCK"),
      pair.privateKeyArmored + " ".repeat(512001),
    ]) await assert.rejects(publicFromPrivateKey(bad));
    for (const bad of [
      pair.privateKeyArmored, pair.privateKeyArmored.replaceAll("PRIVATE KEY BLOCK", "PUBLIC KEY BLOCK"),
      pair.publicKeyArmored + pair.privateKeyArmored, pair.publicKeyArmored + pair.publicKeyArmored,
    ]) await assert.rejects(publicKeyForRegistration(bad));
  }
  const v6 = await openpgp.generateKey({
    type: "ecc",
    curve: "nistP521",
    userIDs: [{ name: "v6-p521" }],
    format: "armored",
    config: { v6Keys: true },
  });
  const v6Identity = await publicFromPrivateKey(v6.privateKey);
  assert.match(v6Identity.public.fingerprint, /^[a-f0-9]{64}$/);
  assert.equal(await publicKeyForRegistration(v6Identity.public.publicKeyArmored), v6Identity.public.publicKeyArmored);
  assert.equal(requests, 0);
  console.log("OpenPGP key pair, public extraction and registration checks passed.");
} finally {
  globalThis.fetch = originalFetch;
}
