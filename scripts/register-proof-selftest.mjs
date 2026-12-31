// Local Workers runtime only. Disposable keys. Never against production.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { randomBytes } from "node:crypto";
import { build } from "esbuild";
import { Miniflare } from "miniflare";
import * as pgp from "openpgp";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const config = JSON.parse(await readFile("wrangler.json", "utf8"));
const bundle = await build({
  entryPoints: [config.main],
  external: ["cloudflare:*"],
  format: "esm",
  bundle: true,
  write: false,
});
const local = new Miniflare({
  name: config.name,
  compatibilityDate: config.compatibility_date,
  modules: true,
  script: bundle.outputFiles[0].text,
  cf: false,
  kvNamespaces: ["BILLING_KV"],
  bindings: { LOG_HASH_PEPPER: randomBytes(32).toString("hex") },
  ratelimits: Object.fromEntries(
    config.ratelimits.map((binding) => [binding.name, { simple: binding.simple }]),
  ),
  durableObjects: Object.fromEntries(
    config.durable_objects.bindings.map((binding) => [
      binding.name,
      { className: binding.class_name, useSQLite: true },
    ]),
  ),
  outboundService: () => new Response(null, { status: 503 }),
});

const endpoint = "https://globe.test";
let ipSeq = 1;
const req = (path, body, ip = `203.0.113.${ipSeq}`) =>
  local.dispatchFetch(endpoint + path, {
    method: body ? "POST" : "GET",
    headers: {
      origin: endpoint,
      "cf-connecting-ip": ip,
      ...(body ? { "content-type": "application/json" } : {}),
    },
    cf: { latitude: "0", longitude: "0", asn: 14061, httpProtocol: "HTTP/2" },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });

function bytesToB64(bytes) {
  let text = "";
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text);
}

async function fingerprintOf(publicKey) {
  const digest = await crypto.subtle.digest("SHA-256", publicKey);
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

try {
  assert.equal((await req("/api/auth/register-challenge")).status, 405);
  assert.equal((await req("/api/auth/pqc/register-challenge")).status, 405);

  const pair = await pgp.generateKey({
    type: "ecc",
    curve: "curve25519Legacy",
    userIDs: [{ name: "Register proof" }],
  });
  const unsigned = await req("/api/auth/register", { publicKeyArmored: pair.publicKey });
  assert.equal(unsigned.status, 400);
  assert.equal((await unsigned.json()).error, "signature_required");
  assert.equal(unsigned.headers.get("set-cookie"), null);

  const challengeRes = await req("/api/auth/register-challenge", { publicKeyArmored: pair.publicKey });
  assert.equal(challengeRes.status, 200);
  const challenge = await challengeRes.json();
  assert.match(challenge.message, /^globe-register:v1:/);
  const signingKey = await pgp.readPrivateKey({ armoredKey: pair.privateKey });
  const signatureArmored = await pgp.sign({
    message: await pgp.createMessage({ text: challenge.message }),
    signingKeys: signingKey,
    detached: true,
  });

  const other = await pgp.generateKey({
    type: "ecc",
    curve: "curve25519Legacy",
    userIDs: [{ name: "Wrong signer" }],
  });
  const wrongKey = await pgp.readPrivateKey({ armoredKey: other.privateKey });
  const wrongSignature = await pgp.sign({
    message: await pgp.createMessage({ text: challenge.message }),
    signingKeys: wrongKey,
    detached: true,
  });
  const forged = await req("/api/auth/register", {
    publicKeyArmored: pair.publicKey,
    challengeId: challenge.challengeId,
    signatureArmored: wrongSignature,
  });
  assert.equal(forged.status, 401);
  assert.equal((await forged.json()).error, "auth_failed");

  const fresh = await req("/api/auth/register-challenge", { publicKeyArmored: pair.publicKey });
  assert.equal(fresh.status, 200);
  const freshChallenge = await fresh.json();
  const freshSignature = await pgp.sign({
    message: await pgp.createMessage({ text: freshChallenge.message }),
    signingKeys: signingKey,
    detached: true,
  });
  const registered = await req("/api/auth/register", {
    publicKeyArmored: pair.publicKey,
    challengeId: freshChallenge.challengeId,
    signatureArmored: freshSignature,
  });
  assert.equal(registered.status, 201);
  assert.ok(registered.headers.get("set-cookie")?.includes("globe_session="));

  const taken = await req("/api/auth/register", { publicKeyArmored: pair.publicKey });
  assert.equal(taken.status, 409);
  assert.equal((await taken.json()).error, "fingerprint_taken");
  const takenChallenge = await req("/api/auth/register-challenge", { publicKeyArmored: pair.publicKey });
  assert.equal(takenChallenge.status, 409);

  ipSeq = 2;
  const pqc = ml_dsa65.keygen();
  const publicKeyB64 = bytesToB64(pqc.publicKey);
  const unsignedPqc = await req("/api/auth/pqc/register", {
    suite: "ml-dsa65",
    publicKeyB64,
  });
  assert.equal(unsignedPqc.status, 400);
  assert.equal((await unsignedPqc.json()).error, "signature_required");

  const pqcChallengeRes = await req("/api/auth/pqc/register-challenge", {
    suite: "ml-dsa65",
    publicKeyB64,
  });
  assert.equal(pqcChallengeRes.status, 200);
  const pqcChallenge = await pqcChallengeRes.json();
  assert.equal(pqcChallenge.fingerprint, await fingerprintOf(pqc.publicKey));
  assert.match(pqcChallenge.message, /^globe-pqc-register:v1\n/);
  const pqcSignature = ml_dsa65.sign(
    new TextEncoder().encode(pqcChallenge.message),
    pqc.secretKey,
    { context: new TextEncoder().encode("globe-pqc-register:v1") },
  );
  const loginContextSignature = ml_dsa65.sign(
    new TextEncoder().encode(pqcChallenge.message),
    pqc.secretKey,
    { context: new TextEncoder().encode("globe-pqc-login:v1") },
  );
  const wrongContext = await req("/api/auth/pqc/register", {
    suite: "ml-dsa65",
    publicKeyB64,
    challengeId: pqcChallenge.challengeId,
    signatureB64: bytesToB64(loginContextSignature),
  });
  assert.equal(wrongContext.status, 401);

  const pqcFresh = await req("/api/auth/pqc/register-challenge", {
    suite: "ml-dsa65",
    publicKeyB64,
  });
  assert.equal(pqcFresh.status, 200);
  const pqcFreshChallenge = await pqcFresh.json();
  const pqcFreshSignature = ml_dsa65.sign(
    new TextEncoder().encode(pqcFreshChallenge.message),
    pqc.secretKey,
    { context: new TextEncoder().encode("globe-pqc-register:v1") },
  );
  const pqcRegistered = await req("/api/auth/pqc/register", {
    suite: "ml-dsa65",
    publicKeyB64,
    challengeId: pqcFreshChallenge.challengeId,
    signatureB64: bytesToB64(pqcFreshSignature),
  });
  assert.equal(pqcRegistered.status, 201);
  const pqcTaken = await req("/api/auth/pqc/register", {
    suite: "ml-dsa65",
    publicKeyB64,
  });
  assert.equal(pqcTaken.status, 409);
  assert.equal((await pqcTaken.json()).error, "fingerprint_taken");

  pqc.secretKey.fill(0);
  console.log("Registration proof-of-possession checks passed.");
} finally {
  await local.dispose();
}
