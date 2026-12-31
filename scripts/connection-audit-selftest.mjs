// Runs in the local Workers runtime with disposable keys and storage, never against production.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { randomBytes } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { build } from "esbuild";
import { Miniflare } from "miniflare";
import * as pgp from "openpgp";

const { publicKey, privateKey } = await pgp.generateKey({
  type: "ecc", curve: "curve25519Legacy", userIDs: [{ name: "Audit test" }],
});
const signingKey = await pgp.readPrivateKey({ armoredKey: privateKey });
const config = JSON.parse(await readFile("wrangler.json", "utf8"));
const bundle = await build({
  entryPoints: [config.main], external: ["cloudflare:*"], format: "esm", bundle: true, write: false,
});
const local = new Miniflare({
  name: config.name, compatibilityDate: config.compatibility_date, modules: true,
  script: bundle.outputFiles[0].text, cf: false, kvNamespaces: ["BILLING_KV"],
  bindings: { ADMIN_FINGERPRINTS: signingKey.getFingerprint(), LOG_HASH_PEPPER: randomBytes(32).toString("hex") },
  ratelimits: Object.fromEntries(config.ratelimits.map(binding => [binding.name, { simple: binding.simple }])),
  durableObjects: Object.fromEntries(config.durable_objects.bindings.map(b =>
    [b.name, { className: b.class_name, useSQLite: true }])),
  outboundService: () => new Response(null, { status: 503 }),
});
const audit = "/api/admin/audit/connections";
const endpoint = "https://globe.test";
const req = (path, headers = {}, body) => local.dispatchFetch(endpoint + path, {
  headers: { origin: endpoint, ...(body ? { "content-type": "application/json" } : {}), ...headers },
  cf: { latitude: "0", longitude: "0", asn: 14061, httpProtocol: "HTTP/2" },
  ...(body ? { method: "POST", body: JSON.stringify(body) } : {}),
});
const sockets = [];
const openSocket = async (headers) => {
  const response = await req("/parties/globe/default", { Upgrade: "websocket", ...headers });
  assert.equal(response.status, 101);
  const ws = response.webSocket;
  const received = [];
  ws.addEventListener("message", e => received.push(JSON.parse(e.data)));
  ws.accept();
  sockets.push(ws);
  return { ws, received };
};
const waitFor = async (check) => {
  for (let i = 0; i < 60; i++) {
    const result = await check();
    if (result) return result;
    await delay(50);
  }
  assert.fail("Timed out waiting for connection activity");
};
const registerSigned = async (publicKeyArmored, privateKeyArmored) => {
  const challengeRes = await req("/api/auth/register-challenge", {}, { publicKeyArmored });
  assert.equal(challengeRes.status, 200);
  const challenge = await challengeRes.json();
  const key = await pgp.readPrivateKey({ armoredKey: privateKeyArmored });
  const signatureArmored = await pgp.sign({
    message: await pgp.createMessage({ text: challenge.message }),
    signingKeys: key,
    detached: true,
  });
  return req("/api/auth/register", {}, {
    publicKeyArmored,
    challengeId: challenge.challengeId,
    signatureArmored,
  });
};
try {
  assert.equal((await req(audit)).status, 401);
  assert.equal((await req(audit, {}, {})).status, 405);
  const unsigned = await req("/api/auth/register", {}, { publicKeyArmored: publicKey });
  assert.equal(unsigned.status, 400);
  assert.equal((await unsigned.json()).error, "signature_required");
  const register = await registerSigned(publicKey, privateKey);
  assert.equal(register.status, 201);
  const cookie = register.headers.get("set-cookie").split(";")[0];
  assert.equal((await req(audit, { cookie })).status, 403);
  const challenge = await (await req("/api/admin/elevate-challenge", { cookie }, {})).json();
  const signatureArmored = await pgp.sign({
    message: await pgp.createMessage({ text: challenge.message }), signingKeys: signingKey, detached: true,
  });
  const unlock = await req("/api/admin/elevate", { cookie }, { challengeId: challenge.challengeId, signatureArmored });
  assert.equal(unlock.status, 200);
  const { elevationToken } = await unlock.json();
  const other = await pgp.generateKey({
    type: "ecc", curve: "curve25519Legacy", userIDs: [{ name: "Ordinary user" }],
  });
  const ordinary = await registerSigned(other.publicKey, other.privateKey);
  assert.equal(ordinary.status, 201);
  const ordinaryCookie = ordinary.headers.get("set-cookie").split(";")[0];
  assert.equal((await req(audit, { cookie: ordinaryCookie, "x-admin-elevation": elevationToken })).status, 403);
  const snapshot = async () => {
    const response = await req(audit, { cookie, "x-admin-elevation": elevationToken });
    assert.equal(response.status, 200);
    assert.match(response.headers.get("cache-control"), /no-store/);
    const data = await response.json();
    assert.equal(data.incomplete, false);
    assert.ok(Array.isArray(data.live));
    const text = JSON.stringify(data);
    for (const secret of [elevationToken, signingKey.getFingerprint(), cookie.split("=")[1], "private-canary"]) {
      assert.ok(!text.includes(secret), "Unexpected private field in audit response");
    }
    return data;
  };

  // Distinct HTTP-only clients, including an invalid credential and private text.
  for (const agent of ["ESP32 HTTPClient", "Scrapy/2.1", "curl/8.3.0", "Unknown"]) {
    await req("/private-canary?key=private-canary", { "user-agent": agent + " private-canary", cookie: "globe_session=invalid" });
  }
  const guest = await openSocket({ "user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) Version/18.0 Mobile Safari" });
  const member = await openSocket({ cookie, "user-agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/138.0" });
  await waitFor(() => guest.received.some(m => m.type === "add-marker"));
  const data = await snapshot();
  assert.equal(data.live.length, 2);
  assert.ok(data.live.some(r => r.auth === "Signed in" && r.accountRef && r.client === "Computer"));
  assert.ok(data.live.some(r => r.auth === "Guest" && r.client === "Phone" && r.hardware === "iPhone" && !r.shared));
  for (const client of ["IoT / embedded", "Crawler / scraper", "HTTP client", "Unknown"]) {
    assert.ok(data.recent.some(r => r.client === client && r.event === "HTTP" && r.auth === "Guest" && r.hosting), client);
  }
  assert.ok(data.recent.some(r => r.event === "HTTP" && r.auth === "Signed in"));
  const share = {
    type: "audit-share", auth: "Signed in", accountRef: "private-canary",
    area: { lat: 12.34567, lng: -30.0123, accuracy: "≤ 100 m" },
    device: { secure: true, crypto: true, rtc: false, wasm: true, memory: 4, threads: 1000, extra: "private-canary" },
  };
  guest.ws.send(JSON.stringify({ ...share, area: { ...share.area, lat: 120 } }));
  guest.ws.send(JSON.stringify(share));
  await waitFor(() => guest.received.some(m => m.type === "audit-receipt" && m.shared));
  const shared = await snapshot();
  const record = shared.live.find(r => r.shared);
  assert.equal(record.auth, "Guest");
  assert.equal(record.accountRef, "");
  assert.equal(record.shared.area.lat, 12.3);
  assert.equal(record.shared.device.memory, 4);
  assert.equal(record.shared.device.threads, null);
  assert.ok(!JSON.stringify(member.received).includes("audit-receipt"));
  assert.ok(!JSON.stringify(member.received).includes("threads"));
  guest.ws.send(JSON.stringify({ type: "audit-clear" }));
  await waitFor(() => guest.received.some(m => m.type === "audit-receipt" && !m.shared));
  assert.ok((await snapshot()).live.every(r => !r.shared));
  guest.ws.send(JSON.stringify(share));
  await waitFor(() => guest.received.filter(m => m.type === "audit-receipt" && m.shared).length === 2);
  guest.ws.close();
  const final = await waitFor(async () => {
    const result = await snapshot();
    return result.recent.some(r => r.event === "Left" && r.id === record.id) && result;
  });
  assert.equal(final.live.length, 1);
  assert.doesNotMatch(JSON.stringify(final.recent), /"shared"|"threads"|"area"|"device"|"lat"|"lng"/);
  // Exercise the SQLite ring limit on actual Worker requests, including no-JS clients.
  for (let i = 0; i < 24; i++) {
    await Promise.all(Array.from({ length: 10 }, () => req("/robots.txt", { "user-agent": "curl/8.3" })));
  }
  const bounded = await snapshot();
  const http = bounded.recent.filter(r => r.event === "HTTP");
  assert.ok(http.length >= 100 && http.length <= 200, "HTTP stream size out of bounds");
  assert.ok(bounded.recent.some(r => r.event === "Left"), "HTTP activity displaced socket history");
  console.log("Connection audit checks passed");
} finally {
  for (const socket of sockets) if (socket.readyState === 1) socket.close();
  await local.dispose();
}
