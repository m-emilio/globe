/**
 * LMS (RFC 8554, SP 800-208) and XMSS (RFC 8391) signature checks.
 * These are the CNSA 2.0 hash-based signature algorithms. HSS and XMSS^MT
 * are not implemented: NSA does not allow those multi-tree forms.
 * Private-key state stays on the device. This file only signs and verifies.
 */

export const HASH_SIG_SUITES = {
  "lms-sha256-192-h5": {
    id: "lms-sha256-192-h5",
    label: "LMS SHA-256/192 H5",
    kind: "lms" as const,
    n: 24,
    h: 5,
    w: 8,
    p: 26,
    ls: 0,
    otsType: 8,
    lmsType: 0x0a,
    publicKey: 48,
    secretKey: 44,
    signature: 4 + 4 + 24 + 26 * 24 + 4 + 5 * 24,
  },
  "lms-sha256-h5": {
    id: "lms-sha256-h5",
    label: "LMS SHA-256 H5",
    kind: "lms" as const,
    n: 32,
    h: 5,
    w: 8,
    p: 34,
    ls: 0,
    otsType: 4,
    lmsType: 5,
    publicKey: 56,
    secretKey: 52,
    signature: 4 + 4 + 32 + 34 * 32 + 4 + 5 * 32,
  },
  "lms-sha256-192-h10": {
    id: "lms-sha256-192-h10",
    label: "LMS SHA-256/192 H10",
    kind: "lms" as const,
    n: 24,
    h: 10,
    w: 8,
    p: 26,
    ls: 0,
    otsType: 8,
    lmsType: 0x0b,
    publicKey: 48,
    secretKey: 44,
    signature: 4 + 4 + 24 + 26 * 24 + 4 + 10 * 24,
  },
  "lms-sha256-h10": {
    id: "lms-sha256-h10",
    label: "LMS SHA-256 H10",
    kind: "lms" as const,
    n: 32,
    h: 10,
    w: 8,
    p: 34,
    ls: 0,
    otsType: 4,
    lmsType: 6,
    publicKey: 56,
    secretKey: 52,
    signature: 4 + 4 + 32 + 34 * 32 + 4 + 10 * 32,
  },
  "xmss-sha2-10-256": {
    id: "xmss-sha2-10-256",
    label: "XMSS SHA2-10-256",
    kind: "xmss" as const,
    n: 32,
    h: 10,
    w: 16,
    len: 67,
    publicKey: 68,
    secretKey: 132,
    signature: 4 + 32 + 67 * 32 + 10 * 32,
  },
} as const;

export type HashSigSuiteId = keyof typeof HASH_SIG_SUITES;

export function isHashSigSuite(value: string): value is HashSigSuiteId {
  return Object.prototype.hasOwnProperty.call(HASH_SIG_SUITES, value);
}

function u32(value: number): Uint8Array {
  return Uint8Array.of((value >>> 24) & 255, (value >>> 16) & 255, (value >>> 8) & 255, value & 255);
}

function u16(value: number): Uint8Array {
  return Uint8Array.of((value >>> 8) & 255, value & 255);
}

function concat(parts: Uint8Array[]): Uint8Array {
  let size = 0;
  for (const part of parts) size += part.length;
  const out = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function readU32(bytes: Uint8Array, offset: number): number {
  return ((bytes[offset]! << 24) | (bytes[offset + 1]! << 16) | (bytes[offset + 2]! << 8) | bytes[offset + 3]!) >>> 0;
}

/** Synchronous SHA-256. LMS and XMSS key generation hashes millions of times. */
function sha256(message: Uint8Array): Uint8Array {
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);
  const bitLen = message.length * 8;
  const padLen = (message.length + 9 + 63) & ~63;
  const padded = new Uint8Array(padLen);
  padded.set(message);
  padded[message.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padLen - 4, bitLen >>> 0);
  view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000));
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  for (let offset = 0; offset < padLen; offset += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4);
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15]!;
      const y = w[i - 2]!;
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i]! + w[i]!) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0); outView.setUint32(4, h1); outView.setUint32(8, h2); outView.setUint32(12, h3);
  outView.setUint32(16, h4); outView.setUint32(20, h5); outView.setUint32(24, h6); outView.setUint32(28, h7);
  return out;
}

function truncHash(n: number, parts: Uint8Array[]): Uint8Array {
  const digest = sha256(concat(parts));
  return n === 32 ? digest : digest.slice(0, n);
}

function coef(bytes: Uint8Array, index: number, w: number): number {
  const bit = index * w;
  const byte = bytes[bit >> 3]!;
  const shift = 8 - w - (bit & 7);
  return (byte >> shift) & ((1 << w) - 1);
}

function lmsChecksum(q: Uint8Array, n: number, w: number, ls: number): Uint8Array {
  let sum = 0;
  const digits = (n * 8) / w;
  for (let i = 0; i < digits; i++) sum += (1 << w) - 1 - coef(q, i, w);
  sum <<= ls;
  return u16(sum);
}

function lmotsPrivate(I: Uint8Array, seed: Uint8Array, q: number, n: number, p: number): Uint8Array[] {
  const x: Uint8Array[] = [];
  for (let i = 0; i < p; i++) {
    x.push(truncHash(n, [I, u32(q), u16(i), Uint8Array.of(0xff), seed]));
  }
  return x;
}

function lmotsPublicK(I: Uint8Array, seed: Uint8Array, q: number, n: number, w: number, p: number): Uint8Array {
  const x = lmotsPrivate(I, seed, q, n, p);
  const y: Uint8Array[] = [];
  const steps = (1 << w) - 1;
  for (let i = 0; i < p; i++) {
    let tmp = x[i]!;
    for (let j = 0; j < steps; j++) tmp = truncHash(n, [I, u32(q), u16(i), Uint8Array.of(j), tmp]);
    y.push(tmp);
  }
  return truncHash(n, [I, u32(q), u16(0x8080), ...y]);
}

function lmsTree(suite: (typeof HASH_SIG_SUITES)[HashSigSuiteId] & { kind: "lms" }, I: Uint8Array, seed: Uint8Array): Uint8Array[] {
  const leaves = 1 << suite.h;
  const tree = new Array<Uint8Array>(leaves * 2);
  for (let q = 0; q < leaves; q++) {
    const k = lmotsPublicK(I, seed, q, suite.n, suite.w, suite.p);
    tree[leaves + q] = truncHash(suite.n, [I, u32(leaves + q), u16(0x8282), k]);
  }
  for (let r = leaves - 1; r >= 1; r--) {
    tree[r] = truncHash(suite.n, [I, u32(r), u16(0x8383), tree[r * 2]!, tree[r * 2 + 1]!]);
  }
  return tree;
}

function lmsKeygen(suiteId: HashSigSuiteId): { publicKey: Uint8Array; secretKey: Uint8Array; tree: Uint8Array[] } {
  const suite = HASH_SIG_SUITES[suiteId];
  if (suite.kind !== "lms") throw new Error("not_lms");
  const I = crypto.getRandomValues(new Uint8Array(16));
  const seed = crypto.getRandomValues(new Uint8Array(suite.n));
  const tree = lmsTree(suite, I, seed);
  const publicKey = concat([u32(suite.lmsType), u32(suite.otsType), I, tree[1]!]);
  const secretKey = concat([I, seed, u32(0)]);
  return { publicKey, secretKey, tree };
}

function lmsSign(
  suiteId: HashSigSuiteId,
  message: Uint8Array,
  secretKey: Uint8Array,
  tree?: Uint8Array[],
): { signature: Uint8Array; secretKey: Uint8Array } {
  const suite = HASH_SIG_SUITES[suiteId];
  if (suite.kind !== "lms") throw new Error("not_lms");
  if (secretKey.length !== suite.secretKey) throw new Error("invalid_secret");
  const I = secretKey.slice(0, 16);
  const seed = secretKey.slice(16, 16 + suite.n);
  const q = readU32(secretKey, 16 + suite.n);
  if (q >= (1 << suite.h)) throw new Error("lms_exhausted");
  const C = crypto.getRandomValues(new Uint8Array(suite.n));
  const Q = truncHash(suite.n, [I, u32(q), u16(0x8181), C, message]);
  const encoded = concat([Q, lmsChecksum(Q, suite.n, suite.w, suite.ls)]);
  const x = lmotsPrivate(I, seed, q, suite.n, suite.p);
  const y: Uint8Array[] = [];
  for (let i = 0; i < suite.p; i++) {
    const a = coef(encoded, i, suite.w);
    let tmp = x[i]!;
    for (let j = 0; j < a; j++) tmp = truncHash(suite.n, [I, u32(q), u16(i), Uint8Array.of(j), tmp]);
    y.push(tmp);
  }
  const nodes = tree ?? lmsTree(suite, I, seed);
  const path: Uint8Array[] = [];
  let node = (1 << suite.h) + q;
  for (let i = 0; i < suite.h; i++) {
    path.push(nodes[node ^ 1]!);
    node >>= 1;
  }
  const signature = concat([u32(q), u32(suite.otsType), C, ...y, u32(suite.lmsType), ...path]);
  const next = concat([I, seed, u32(q + 1)]);
  return { signature, secretKey: next };
}

function lmsVerify(suiteId: HashSigSuiteId, signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  const suite = HASH_SIG_SUITES[suiteId];
  if (suite.kind !== "lms") return false;
  if (signature.length !== suite.signature || publicKey.length !== suite.publicKey) return false;
  if (readU32(publicKey, 0) !== suite.lmsType || readU32(publicKey, 4) !== suite.otsType) return false;
  const I = publicKey.slice(8, 24);
  const root = publicKey.slice(24);
  const q = readU32(signature, 0);
  if (q >= (1 << suite.h) || readU32(signature, 4) !== suite.otsType) return false;
  let offset = 8;
  const C = signature.slice(offset, offset + suite.n);
  offset += suite.n;
  const y: Uint8Array[] = [];
  for (let i = 0; i < suite.p; i++) {
    y.push(signature.slice(offset, offset + suite.n));
    offset += suite.n;
  }
  if (readU32(signature, offset) !== suite.lmsType) return false;
  offset += 4;
  const Q = truncHash(suite.n, [I, u32(q), u16(0x8181), C, message]);
  const encoded = concat([Q, lmsChecksum(Q, suite.n, suite.w, suite.ls)]);
  const z: Uint8Array[] = [];
  const steps = (1 << suite.w) - 1;
  for (let i = 0; i < suite.p; i++) {
    const a = coef(encoded, i, suite.w);
    let tmp = y[i]!;
    for (let j = a; j < steps; j++) tmp = truncHash(suite.n, [I, u32(q), u16(i), Uint8Array.of(j), tmp]);
    z.push(tmp);
  }
  const k = truncHash(suite.n, [I, u32(q), u16(0x8080), ...z]);
  let node = truncHash(suite.n, [I, u32((1 << suite.h) + q), u16(0x8282), k]);
  let index = (1 << suite.h) + q;
  for (let i = 0; i < suite.h; i++) {
    const sibling = signature.slice(offset, offset + suite.n);
    offset += suite.n;
    node = (index & 1) === 0
      ? truncHash(suite.n, [I, u32(index >> 1), u16(0x8383), node, sibling])
      : truncHash(suite.n, [I, u32(index >> 1), u16(0x8383), sibling, node]);
    index >>= 1;
  }
  if (node.length !== root.length) return false;
  let diff = 0;
  for (let i = 0; i < node.length; i++) diff |= node[i]! ^ root[i]!;
  return diff === 0;
}

function toByte32(value: number): Uint8Array {
  const out = new Uint8Array(32);
  out.set(u32(value), 28);
  return out;
}

function xmssHash(prefix: number, parts: Uint8Array[]): Uint8Array {
  return sha256(concat([toByte32(prefix), ...parts]));
}

function xmssAdrs(): Uint8Array {
  return new Uint8Array(32);
}

function setAdrs(adrs: Uint8Array, word: number, value: number): void {
  adrs.set(u32(value), word * 4);
}

function xmssPrf(key: Uint8Array, input: Uint8Array): Uint8Array {
  return sha256(concat([toByte32(3), key, input]));
}

function xmssChain(x: Uint8Array, start: number, steps: number, seed: Uint8Array, adrs: Uint8Array): Uint8Array {
  let tmp = x;
  for (let i = start; i < start + steps; i++) {
    setAdrs(adrs, 5, i);
    setAdrs(adrs, 6, 0);
    const key = xmssHash(0, [seed, adrs]);
    setAdrs(adrs, 6, 1);
    const bitmask = xmssHash(0, [seed, adrs]);
    const mixed = new Uint8Array(32);
    for (let b = 0; b < 32; b++) mixed[b] = tmp[b]! ^ bitmask[b]!;
    tmp = xmssHash(0, [key, mixed]);
  }
  return tmp;
}

function baseW(message: Uint8Array, outLen: number): number[] {
  const out: number[] = [];
  let inIndex = 0;
  let total = 0;
  let bits = 0;
  for (let i = 0; i < outLen; i++) {
    if (bits === 0) {
      total = message[inIndex++]!;
      bits = 8;
    }
    bits -= 4;
    out.push((total >> bits) & 15);
  }
  return out;
}

function wotsSecret(skSeed: Uint8Array, adrs: Uint8Array, index: number): Uint8Array {
  const copy = adrs.slice();
  setAdrs(copy, 3, 0);
  setAdrs(copy, 4, index);
  setAdrs(copy, 5, 0);
  setAdrs(copy, 6, 0);
  setAdrs(copy, 7, 0);
  // Secret key element: PRF(SK_SEED, ADRS) with chain and hash addresses zero.
  return xmssPrf(skSeed, copy);
}

function wotsPk(skSeed: Uint8Array, seed: Uint8Array, adrs: Uint8Array): Uint8Array[] {
  const pk: Uint8Array[] = [];
  for (let i = 0; i < 67; i++) {
    const sk = wotsSecret(skSeed, adrs, i);
    const chainAdrs = adrs.slice();
    setAdrs(chainAdrs, 5, i);
    pk.push(xmssChain(sk, 0, 15, seed, chainAdrs));
  }
  return pk;
}

function ltree(pk: Uint8Array[], seed: Uint8Array, adrs: Uint8Array): Uint8Array {
  const nodes: Uint8Array[] = pk.map((node) => node.slice());
  let len = nodes.length;
  const treeAdrs = adrs.slice();
  setAdrs(treeAdrs, 3, 1);
  setAdrs(treeAdrs, 4, readU32(adrs, 16));
  let height = 0;
  while (len > 1) {
    setAdrs(treeAdrs, 5, height);
    for (let i = 0; i < Math.floor(len / 2); i++) {
      setAdrs(treeAdrs, 6, i);
      setAdrs(treeAdrs, 7, 0);
      const key = xmssHash(1, [seed, treeAdrs]);
      setAdrs(treeAdrs, 7, 1);
      const bm0 = xmssHash(1, [seed, treeAdrs]);
      setAdrs(treeAdrs, 7, 2);
      const bm1 = xmssHash(1, [seed, treeAdrs]);
      const left = new Uint8Array(32);
      const right = new Uint8Array(32);
      for (let b = 0; b < 32; b++) {
        left[b] = nodes[2 * i]![b]! ^ bm0[b]!;
        right[b] = nodes[2 * i + 1]![b]! ^ bm1[b]!;
      }
      nodes[i] = xmssHash(1, [key, left, right]);
    }
    if (len & 1) nodes[Math.floor(len / 2)] = nodes[len - 1]!;
    len = Math.ceil(len / 2);
    height += 1;
  }
  return nodes[0]!;
}

function xmssLeaf(skSeed: Uint8Array, seed: Uint8Array, index: number): Uint8Array {
  const adrs = xmssAdrs();
  setAdrs(adrs, 3, 0);
  setAdrs(adrs, 4, index);
  const pk = wotsPk(skSeed, seed, adrs);
  const treeAdrs = xmssAdrs();
  setAdrs(treeAdrs, 4, index);
  return ltree(pk, seed, treeAdrs);
}

function randHash(left: Uint8Array, right: Uint8Array, seed: Uint8Array, adrs: Uint8Array): Uint8Array {
  const copy = adrs.slice();
  setAdrs(copy, 7, 0);
  const key = xmssHash(1, [seed, copy]);
  setAdrs(copy, 7, 1);
  const bm0 = xmssHash(1, [seed, copy]);
  setAdrs(copy, 7, 2);
  const bm1 = xmssHash(1, [seed, copy]);
  const a = new Uint8Array(32);
  const b = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    a[i] = left[i]! ^ bm0[i]!;
    b[i] = right[i]! ^ bm1[i]!;
  }
  return xmssHash(1, [key, a, b]);
}

function xmssTree(skSeed: Uint8Array, seed: Uint8Array): Uint8Array[] {
  const leaves = 1 << 10;
  const tree = new Array<Uint8Array>(leaves * 2);
  for (let i = 0; i < leaves; i++) tree[leaves + i] = xmssLeaf(skSeed, seed, i);
  for (let level = 0; level < 10; level++) {
    const start = leaves >> level;
    for (let i = 0; i < start; i += 2) {
      const adrs = xmssAdrs();
      setAdrs(adrs, 3, 2);
      setAdrs(adrs, 5, level);
      setAdrs(adrs, 6, i >> 1);
      const parent = start + (i >> 1) === 0 ? 1 : (leaves >> (level + 1)) + (i >> 1);
      tree[parent] = randHash(tree[start + i]!, tree[start + i + 1]!, seed, adrs);
    }
  }
  return tree;
}

function xmssKeygen(): { publicKey: Uint8Array; secretKey: Uint8Array; tree: Uint8Array[] } {
  const skSeed = crypto.getRandomValues(new Uint8Array(32));
  const skPrf = crypto.getRandomValues(new Uint8Array(32));
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const tree = xmssTree(skSeed, seed);
  const root = tree[1]!;
  return {
    publicKey: concat([u32(1), root, seed]),
    secretKey: concat([u32(0), skSeed, skPrf, seed, root]),
    tree,
  };
}

function wotsSign(message: Uint8Array, skSeed: Uint8Array, seed: Uint8Array, adrs: Uint8Array): Uint8Array[] {
  const msg = baseW(message, 64);
  let csum = 0;
  for (const digit of msg) csum += 15 - digit;
  csum <<= 4;
  const csumBytes = Uint8Array.of((csum >> 8) & 255, csum & 255);
  const digits = msg.concat(baseW(csumBytes, 3));
  const sig: Uint8Array[] = [];
  for (let i = 0; i < 67; i++) {
    const sk = wotsSecret(skSeed, adrs, i);
    const chainAdrs = adrs.slice();
    setAdrs(chainAdrs, 5, i);
    sig.push(xmssChain(sk, 0, digits[i]!, seed, chainAdrs));
  }
  return sig;
}

function xmssSign(
  message: Uint8Array,
  secretKey: Uint8Array,
  tree?: Uint8Array[],
): { signature: Uint8Array; secretKey: Uint8Array } {
  if (secretKey.length !== 132) throw new Error("invalid_secret");
  const idx = readU32(secretKey, 0);
  if (idx >= 1024) throw new Error("xmss_exhausted");
  const skSeed = secretKey.slice(4, 36);
  const skPrf = secretKey.slice(36, 68);
  const seed = secretKey.slice(68, 100);
  const root = secretKey.slice(100, 132);
  const r = xmssPrf(skPrf, concat([new Uint8Array(28), u32(idx)]));
  const digest = sha256(concat([toByte32(2), r, root, toByte32(idx), message]));
  const adrs = xmssAdrs();
  setAdrs(adrs, 4, idx);
  const ots = wotsSign(digest, skSeed, seed, adrs);
  const nodes = tree ?? xmssTree(skSeed, seed);
  const auth: Uint8Array[] = [];
  let node = 1024 + idx;
  for (let i = 0; i < 10; i++) {
    auth.push(nodes[node ^ 1]!);
    node >>= 1;
  }
  return {
    signature: concat([u32(idx), r, ...ots, ...auth]),
    secretKey: concat([u32(idx + 1), skSeed, skPrf, seed, root]),
  };
}

function wotsPkFromSig(message: Uint8Array, sig: Uint8Array[], seed: Uint8Array, adrs: Uint8Array): Uint8Array[] {
  const msg = baseW(message, 64);
  let csum = 0;
  for (const digit of msg) csum += 15 - digit;
  csum <<= 4;
  const digits = msg.concat(baseW(Uint8Array.of((csum >> 8) & 255, csum & 255), 3));
  const pk: Uint8Array[] = [];
  for (let i = 0; i < 67; i++) {
    const chainAdrs = adrs.slice();
    setAdrs(chainAdrs, 5, i);
    pk.push(xmssChain(sig[i]!, digits[i]!, 15 - digits[i]!, seed, chainAdrs));
  }
  return pk;
}

function xmssVerify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  if (signature.length !== HASH_SIG_SUITES["xmss-sha2-10-256"].signature || publicKey.length !== 68) return false;
  if (readU32(publicKey, 0) !== 1) return false;
  const root = publicKey.slice(4, 36);
  const seed = publicKey.slice(36, 68);
  const idx = readU32(signature, 0);
  if (idx >= 1024) return false;
  const r = signature.slice(4, 36);
  const digest = sha256(concat([toByte32(2), r, root, toByte32(idx), message]));
  const ots: Uint8Array[] = [];
  let offset = 36;
  for (let i = 0; i < 67; i++) {
    ots.push(signature.slice(offset, offset + 32));
    offset += 32;
  }
  const adrs = xmssAdrs();
  setAdrs(adrs, 4, idx);
  const pk = wotsPkFromSig(digest, ots, seed, adrs);
  const treeAdrs = xmssAdrs();
  setAdrs(treeAdrs, 4, idx);
  let node = ltree(pk, seed, treeAdrs);
  let index = idx;
  for (let level = 0; level < 10; level++) {
    const sibling = signature.slice(offset, offset + 32);
    offset += 32;
    const hashAdrs = xmssAdrs();
    setAdrs(hashAdrs, 3, 2);
    setAdrs(hashAdrs, 5, level);
    setAdrs(hashAdrs, 6, index >> 1);
    node = (index & 1) === 0 ? randHash(node, sibling, seed, hashAdrs) : randHash(sibling, node, seed, hashAdrs);
    index >>= 1;
  }
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= node[i]! ^ root[i]!;
  return diff === 0;
}

function signedPayload(message: Uint8Array, context: Uint8Array): Uint8Array {
  return concat([context, Uint8Array.of(0), message]);
}

export function hashSigKeygen(suite: HashSigSuiteId): { publicKey: Uint8Array; secretKey: Uint8Array; tree: Uint8Array[] } {
  return HASH_SIG_SUITES[suite].kind === "lms" ? lmsKeygen(suite) : xmssKeygen();
}

export function hashSigSign(
  suite: HashSigSuiteId,
  message: Uint8Array,
  secretKey: Uint8Array,
  context: Uint8Array,
  tree?: Uint8Array[],
): { signature: Uint8Array; secretKey: Uint8Array } {
  const payload = signedPayload(message, context);
  return HASH_SIG_SUITES[suite].kind === "lms"
    ? lmsSign(suite, payload, secretKey, tree)
    : xmssSign(payload, secretKey, tree);
}

export function packHashTree(tree: Uint8Array[]): Uint8Array {
  return concat(tree.slice(1));
}

export function unpackHashTree(bytes: Uint8Array, nodeSize: number): Uint8Array[] {
  if (bytes.length % nodeSize !== 0) throw new Error("invalid_tree");
  const tree: Uint8Array[] = [new Uint8Array(nodeSize)];
  for (let offset = 0; offset < bytes.length; offset += nodeSize) {
    tree.push(bytes.slice(offset, offset + nodeSize));
  }
  return tree;
}

export function hashSigVerify(
  suite: HashSigSuiteId,
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array,
  context: Uint8Array,
): boolean {
  const payload = signedPayload(message, context);
  return HASH_SIG_SUITES[suite].kind === "lms"
    ? lmsVerify(suite, signature, payload, publicKey)
    : xmssVerify(signature, payload, publicKey);
}

export function hashSigRemaining(suite: HashSigSuiteId, secretKey: Uint8Array): number {
  const used = suite.startsWith("xmss") ? readU32(secretKey, 0) : readU32(secretKey, secretKey.length - 4);
  const total = 1 << HASH_SIG_SUITES[suite].h;
  return Math.max(0, total - used);
}
