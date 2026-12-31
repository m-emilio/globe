import assert from "node:assert/strict";
import { build } from "esbuild";

const bundled = await build({
  entryPoints: ["src/server/hashSig.ts"],
  bundle: true,
  platform: "node",
  format: "esm",
  write: false,
});
const mod = await import(
  "data:text/javascript;base64," + Buffer.from(bundled.outputFiles[0].text).toString("base64")
);

const abc = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("abc"));
const abcHex = [...new Uint8Array(abc)].map((b) => b.toString(16).padStart(2, "0")).join("");
assert.equal(abcHex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

const context = new TextEncoder().encode("globe-pqc-login:v1");
const message = new TextEncoder().encode("globe hash signature self-test");

for (const suite of ["lms-sha256-192-h5", "lms-sha256-h5", "xmss-sha2-10-256"]) {
  const started = Date.now();
  const pair = mod.hashSigKeygen(suite);
  const signed = mod.hashSigSign(suite, message, pair.secretKey, context, pair.tree);
  assert.equal(mod.hashSigVerify(suite, signed.signature, message, pair.publicKey, context), true, suite);
  const flipped = new Uint8Array(signed.signature);
  flipped[flipped.length - 1] ^= 1;
  assert.equal(mod.hashSigVerify(suite, flipped, message, pair.publicKey, context), false, suite);
  const total = suite.includes("h5") ? 32 : 1024;
  assert.equal(mod.hashSigRemaining(suite, signed.secretKey), total - 1, suite);
  console.log(suite, "ok", Date.now() - started, "ms");
}

console.log("Hash signature checks passed");
