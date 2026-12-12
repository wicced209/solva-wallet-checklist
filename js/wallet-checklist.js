// Copyright 2026 Jesse Armando Martinez Junior
// Licensed under the Apache License, Version 2.0. See LICENSE and NOTICE.
//
// Client-side wallet security checklist library (ES module, no dependencies,
// no network, no storage). Non-custodial by design: it never holds assets
// and refuses private-key / seed-phrase shaped input before doing anything.
// This is a checklist and flagging aid, not a security audit; a result with
// no flags is never a claim that a transaction is safe.

export const VERSION = "0.1.0";

export class SecretMaterialRefused extends Error {
  constructor(message) {
    super(message);
    this.name = "SecretMaterialRefused";
  }
}

// ---------------------------------------------------------------------------
// Secret-material refusal (runs before anything else, on every input)
// ---------------------------------------------------------------------------

const FORBIDDEN_KEYS = new Set([
  "private_key", "privatekey", "secret_key", "secretkey", "secret",
  "seed", "seed_phrase", "seedphrase", "mnemonic", "recovery_phrase",
  "password", "passphrase", "keypair", "xprv", "tprv", "wif", "nsec",
]);

const SECRET_PATTERNS = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\b[xyzt]prv[1-9A-HJ-NP-Za-km-z]{100,}\b/,
  /\bnsec1[023456789acdefghjklmnpqrstuvwxyz]{50,}\b/,
  // Bare 32-byte hex (private-key shape; also matches a tx hash -- this
  // library needs neither, so both are refused on purpose).
  /\b(?:0x)?[0-9a-fA-F]{64}\b/,
  /\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b/,
  /\b(seed phrase|mnemonic|private key|secret key)\s*[:=]/i,
];

function looksLikeMnemonic(text) {
  let run = 0;
  for (const token of text.trim().split(/\s+/)) {
    if (/^[a-z]{3,8}$/.test(token)) {
      run += 1;
      if (run >= 12) return true;
    } else {
      run = 0;
    }
  }
  return false;
}

export function assertNoSecretMaterial(value, depth = 0) {
  if (depth > 12) throw new Error("input nested too deeply");
  if (value instanceof Uint8Array) {
    throw new SecretMaterialRefused(
      "byte material is not accepted; this library never takes keys");
  }
  if (typeof value === "string") {
    for (const pattern of SECRET_PATTERNS) {
      if (pattern.test(value)) {
        throw new SecretMaterialRefused(
          "input looks like private-key material and was refused; " +
          "never enter a private key or seed phrase into any tool");
      }
    }
    if (looksLikeMnemonic(value)) {
      throw new SecretMaterialRefused(
        "input looks like a seed phrase and was refused; " +
        "never enter a seed phrase into any tool");
    }
    return;
  }
  if (Array.isArray(value)) {
    if (value.length >= 32 && value.every(
      (v) => Number.isInteger(v) && v >= 0 && v <= 255)) {
      throw new SecretMaterialRefused(
        "input looks like a raw keypair byte array and was refused");
    }
    for (const item of value) assertNoSecretMaterial(item, depth + 1);
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      const normalized = key.toLowerCase().replace(/-/g, "_")
        .replace(/[^a-z_]/g, "");
      if (FORBIDDEN_KEYS.has(normalized)) {
        throw new SecretMaterialRefused(
          "field name indicates secret material and was refused");
      }
      assertNoSecretMaterial(key, depth + 1);
      assertNoSecretMaterial(item, depth + 1);
    }
  }
}

// ---------------------------------------------------------------------------
// Keccak-256 (original Keccak padding, as used by EIP-55 -- not SHA3-256)
// ---------------------------------------------------------------------------

const MASK64 = (1n << 64n) - 1n;
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an,
  0x8000000080008000n, 0x000000000000808bn, 0x0000000080000001n,
  0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an,
  0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n,
  0x000000000000800an, 0x800000008000000an, 0x8000000080008081n,
  0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROT = [
  [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
];

function rotl64(v, n) {
  if (n === 0) return v & MASK64;
  const s = BigInt(n);
  return ((v << s) | (v >> (64n - s))) & MASK64;
}

function keccakF1600(state) {
  for (const rc of KECCAK_RC) {
    const c = [];
    for (let x = 0; x < 5; x += 1) {
      c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15]
        ^ state[x + 20];
    }
    const d = [];
    for (let x = 0; x < 5; x += 1) {
      d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
    }
    for (let x = 0; x < 5; x += 1) {
      for (let y = 0; y < 5; y += 1) state[x + 5 * y] ^= d[x];
    }
    const b = new Array(25).fill(0n);
    for (let x = 0; x < 5; x += 1) {
      for (let y = 0; y < 5; y += 1) {
        b[y + 5 * ((2 * x + 3 * y) % 5)] =
          rotl64(state[x + 5 * y], KECCAK_ROT[x][y]);
      }
    }
    for (let x = 0; x < 5; x += 1) {
      for (let y = 0; y < 5; y += 1) {
        state[x + 5 * y] = (b[x + 5 * y]
          ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y]))
          & MASK64;
      }
    }
    state[0] ^= rc;
  }
}

function keccak256Hex(ascii) {
  const rate = 136;
  const bytes = [...ascii].map((ch) => ch.charCodeAt(0));
  bytes.push(0x01);
  while (bytes.length % rate !== rate - 1) bytes.push(0x00);
  bytes.push(0x80);
  const state = new Array(25).fill(0n);
  for (let off = 0; off < bytes.length; off += rate) {
    for (let i = 0; i < rate / 8; i += 1) {
      let lane = 0n;
      for (let j = 7; j >= 0; j -= 1) {
        lane = (lane << 8n) | BigInt(bytes[off + i * 8 + j]);
      }
      state[i] ^= lane;
    }
    keccakF1600(state);
  }
  let hex = "";
  for (let i = 0; hex.length < 64; i += 1) {
    let lane = state[i];
    for (let j = 0; j < 8; j += 1) {
      hex += Number(lane & 0xffn).toString(16).padStart(2, "0");
      lane >>= 8n;
    }
  }
  return hex.slice(0, 64);
}

// ---------------------------------------------------------------------------
// SHA-256 (pure JS, for base58check; no platform crypto dependency)
// ---------------------------------------------------------------------------

const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

function sha256(bytes) {
  const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
  let h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const msg = [...bytes];
  const bitLen = bytes.length * 8;
  msg.push(0x80);
  while (msg.length % 64 !== 56) msg.push(0);
  for (let i = 7; i >= 0; i -= 1) {
    msg.push(Math.floor(bitLen / 2 ** (8 * i)) & 0xff);
  }
  const w = new Array(64).fill(0);
  for (let off = 0; off < msg.length; off += 64) {
    for (let t = 0; t < 16; t += 1) {
      w[t] = ((msg[off + 4 * t] << 24) | (msg[off + 4 * t + 1] << 16)
        | (msg[off + 4 * t + 2] << 8) | msg[off + 4 * t + 3]) >>> 0;
    }
    for (let t = 16; t < 64; t += 1) {
      const s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
      const s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let t = 0; t < 64; t += 1) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (hh + s1 + ch + SHA256_K[t] + w[t]) >>> 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;
      hh = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h = h.map((v, i) => (v + [a, b, c, d, e, f, g, hh][i]) >>> 0);
  }
  const out = [];
  for (const v of h) {
    out.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Eight-item checklist
// ---------------------------------------------------------------------------

export const CHECKLIST_ITEMS = Object.freeze([
  { id: "offline_backup_exists",
    label: "Seed backup exists offline (never only on a phone or cloud)",
    action: "Write the backup down offline or stamp it in metal; " +
      "never photograph it or store it in cloud notes." },
  { id: "backup_restore_tested",
    label: "Backup restore has been tested on an isolated device",
    action: "Test restoring from the backup on a spare or wiped device " +
      "before real funds depend on it." },
  { id: "device_lock_enabled",
    label: "Device lock and wallet lock are both enabled",
    action: "Turn on the device lock and a separate wallet PIN or " +
      "biometric lock." },
  { id: "wallet_software_current",
    label: "Wallet software is from the official source and up to date",
    action: "Update only through the official app store listing or " +
      "official site you typed yourself." },
  { id: "hot_cold_separation",
    label: "Spending (hot) and savings (cold) funds are separated",
    action: "Keep only spending amounts in the everyday wallet; keep " +
      "savings in a wallet that rarely signs anything." },
  { id: "address_verified_out_of_band",
    label: "Recipient addresses are verified through a second channel",
    action: "Confirm the full address through a channel other than the " +
      "one that sent it; compare more than the first characters." },
  { id: "token_approvals_reviewed",
    label: "Token approvals are reviewed and unused ones revoked",
    action: "Review standing approvals and revoke any you no longer " +
      "use, especially unlimited ones." },
  { id: "recovery_plan_documented",
    label: "A recovery plan exists that contains no secret material",
    action: "Write down where backups live and who should be contacted; " +
      "the plan itself must never contain the seed or keys." },
]);

const ITEM_IDS = new Set(CHECKLIST_ITEMS.map((item) => item.id));

function normalizeAnswer(value) {
  if (typeof value === "boolean") return value;
  if (typeof value === "string") {
    const lowered = value.trim().toLowerCase();
    if (["yes", "true", "done", "y"].includes(lowered)) return true;
    if (["no", "false", "not_done", "n"].includes(lowered)) return false;
    if (["unknown", "unsure", ""].includes(lowered)) return null;
  }
  throw new Error("answers must be true, false, or 'unknown'");
}

export function scoreChecklist(answers) {
  assertNoSecretMaterial(answers);
  if (answers === null || typeof answers !== "object" || Array.isArray(answers)) {
    throw new Error("answers must be an object of item id to answer");
  }
  const unknownIds = Object.keys(answers).filter((id) => !ITEM_IDS.has(id));
  if (unknownIds.length) {
    throw new Error(`unknown checklist item(s): ${unknownIds.sort().join(", ")}`);
  }
  const passed = []; const missing = []; const unknown = [];
  for (const item of CHECKLIST_ITEMS) {
    const answer = item.id in answers ? normalizeAnswer(answers[item.id]) : null;
    if (answer === true) passed.push(item.id);
    else if (answer === false) missing.push(item.id);
    else unknown.push(item.id);
  }
  const total = CHECKLIST_ITEMS.length;
  const grade = passed.length >= 7 ? "strong"
    : passed.length >= 5 ? "moderate"
      : passed.length >= 3 ? "weak" : "critical";
  return {
    scorePercent: Math.round(1000 * passed.length / total) / 10,
    passed,
    passedCount: passed.length,
    total,
    grade,
    missing,
    unknown,
    nextActions: CHECKLIST_ITEMS
      .filter((item) => missing.includes(item.id) || unknown.includes(item.id))
      .map((item) => item.action),
    note: "A checklist score is a prompt to act, not a guarantee " +
      "that a wallet is safe.",
  };
}

// ---------------------------------------------------------------------------
// Public address verification (format + checksum only)
// ---------------------------------------------------------------------------

const B58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function b58decode(text) {
  if (!text) return null;
  let num = 0n;
  for (const ch of text) {
    const idx = B58_ALPHABET.indexOf(ch);
    if (idx === -1) return null;
    num = num * 58n + BigInt(idx);
  }
  const body = [];
  while (num > 0n) {
    body.unshift(Number(num & 0xffn));
    num >>= 8n;
  }
  let pad = 0;
  while (pad < text.length && text[pad] === "1") pad += 1;
  return [...new Array(pad).fill(0), ...body];
}

function result(valid, network, format, checksum, reason) {
  return {
    valid, network, format, checksum, reason,
    note: "Format and checksum only. A valid address can still " +
      "belong to a scammer or be the wrong recipient.",
  };
}

function verifyEthereum(address) {
  const body = address.slice(2);
  if (body.length !== 40 || !/^[0-9a-fA-F]{40}$/.test(body)) {
    return result(false, "ethereum", "eip55", "failed",
      "expected 0x followed by 40 hex characters");
  }
  if (body === body.toLowerCase() || body === body.toUpperCase()) {
    return result(true, "ethereum", "eip55", "not_present",
      "all one case: no EIP-55 checksum to verify");
  }
  const digest = keccak256Hex(body.toLowerCase());
  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i];
    if (/[a-zA-Z]/.test(ch)) {
      const shouldBeUpper = parseInt(digest[i], 16) >= 8;
      if ((ch === ch.toUpperCase()) !== shouldBeUpper) {
        return result(false, "ethereum", "eip55", "failed",
          "EIP-55 checksum mismatch; do not use this address as typed");
      }
    }
  }
  return result(true, "ethereum", "eip55", "verified",
    "EIP-55 checksum matches");
}

function verifySolana(address) {
  const raw = b58decode(address);
  if (raw === null) {
    return result(false, "solana", "base58", "not_applicable",
      "characters outside the base58 alphabet");
  }
  if (raw.length !== 32) {
    return result(false, "solana", "base58", "not_applicable",
      "decoded length is not 32 bytes");
  }
  return result(true, "solana", "base58", "not_applicable",
    "32-byte base58 public key; Solana addresses carry " +
    "no checksum, so typos are not detectable here");
}

const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

function bech32Polymod(values) {
  const generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const value of values) {
    const top = chk >>> 25;
    chk = (((chk & 0x1ffffff) << 5) ^ value) >>> 0;
    for (let i = 0; i < 5; i += 1) {
      if ((top >>> i) & 1) chk = (chk ^ generators[i]) >>> 0;
    }
  }
  return chk;
}

function verifyBitcoin(address) {
  const lowered = address.toLowerCase();
  if (lowered.startsWith("bc1") || lowered.startsWith("tb1")
      || lowered.startsWith("bcrt1")) {
    if (address !== lowered && address !== address.toUpperCase()) {
      return result(false, "bitcoin", "bech32", "failed",
        "mixed case is not allowed in bech32");
    }
    const sep = lowered.lastIndexOf("1");
    const hrp = lowered.slice(0, sep);
    const dataPart = lowered.slice(sep + 1);
    if (!hrp || dataPart.length < 6
        || [...dataPart].some((ch) => !BECH32_CHARSET.includes(ch))) {
      return result(false, "bitcoin", "bech32", "failed",
        "malformed bech32 address");
    }
    const values = [
      ...[...hrp].map((ch) => ch.charCodeAt(0) >> 5), 0,
      ...[...hrp].map((ch) => ch.charCodeAt(0) & 31),
      ...[...dataPart].map((ch) => BECH32_CHARSET.indexOf(ch)),
    ];
    const polymod = bech32Polymod(values);
    const witnessVersion = BECH32_CHARSET.indexOf(dataPart[0]);
    if (polymod === 1 && witnessVersion === 0) {
      return result(true, "bitcoin", "bech32", "verified",
        "bech32 checksum matches (segwit v0)");
    }
    if (polymod === 0x2bc830a3 && witnessVersion === 1) {
      return result(true, "bitcoin", "bech32m", "verified",
        "bech32m checksum matches (taproot v1)");
    }
    return result(false, "bitcoin", "bech32", "failed",
      "bech32 checksum mismatch or witness version " +
      "does not match the checksum type");
  }
  const raw = b58decode(address);
  if (raw === null || raw.length !== 25) {
    return result(false, "bitcoin", "base58check", "failed",
      "not a 25-byte base58check address");
  }
  const payload = raw.slice(0, 21);
  const checksum = raw.slice(21);
  const expected = sha256(sha256(payload)).slice(0, 4);
  if (!checksum.every((v, i) => v === expected[i])) {
    return result(false, "bitcoin", "base58check", "failed",
      "base58check checksum mismatch");
  }
  const formats = {
    0x00: "p2pkh", 0x05: "p2sh", 0x6f: "p2pkh-testnet", 0xc4: "p2sh-testnet",
  };
  const format = formats[payload[0]] || "unknown-version";
  if (format === "unknown-version") {
    return result(false, "bitcoin", format, "verified",
      "checksum matches but version byte is not a " +
      "known Bitcoin address type");
  }
  return result(true, "bitcoin", format, "verified",
    "base58check checksum matches");
}

export function verifyAddress(address, network = null) {
  assertNoSecretMaterial(address);
  if (typeof address !== "string" || !address.trim()) {
    return result(false, network || "unknown", "unknown", "failed",
      "address is empty");
  }
  const trimmed = address.trim();
  if (network !== null && network !== undefined) {
    const net = String(network).trim().toLowerCase();
    if (net === "ethereum") return verifyEthereum(trimmed);
    if (net === "solana") return verifySolana(trimmed);
    if (net === "bitcoin") return verifyBitcoin(trimmed);
    throw new Error("network must be ethereum, solana, or bitcoin");
  }
  if (trimmed.startsWith("0x") || trimmed.startsWith("0X")) {
    return verifyEthereum(`0x${trimmed.slice(2)}`);
  }
  const lowered = trimmed.toLowerCase();
  if (lowered.startsWith("bc1") || lowered.startsWith("tb1")
      || lowered.startsWith("bcrt1")) {
    return verifyBitcoin(trimmed);
  }
  if ("13mn2".includes(trimmed[0]) && trimmed.length >= 26
      && trimmed.length <= 35) {
    const raw = b58decode(trimmed);
    if (raw !== null && raw.length === 25) return verifyBitcoin(trimmed);
  }
  // Ambiguous base58 shapes fall through to Solana; pass network
  // explicitly when the intended chain is known.
  return verifySolana(trimmed);
}

// ---------------------------------------------------------------------------
// Pre-sign flag logic (heuristics over declared fields; no raw calldata)
// ---------------------------------------------------------------------------

const UNLIMITED_THRESHOLD = 1n << 255n;

function asNumber(value) {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && /^[0-9]+(\.[0-9]+)?$/.test(value.trim())) {
    return Number(value);
  }
  return null;
}

function isUnlimitedAllowance(value) {
  if (typeof value === "string"
      && ["unlimited", "max", "infinite"].includes(value.trim().toLowerCase())) {
    return true;
  }
  if (typeof value === "bigint") return value >= UNLIMITED_THRESHOLD;
  if (typeof value === "string" && /^[0-9]+$/.test(value.trim())) {
    return BigInt(value.trim()) >= UNLIMITED_THRESHOLD;
  }
  return false;
}

export function presignFlags(tx) {
  assertNoSecretMaterial(tx);
  if (tx === null || typeof tx !== "object" || Array.isArray(tx)) {
    throw new Error("tx must be an object of declared fields");
  }
  const flags = [];
  const flag = (code, severity, message) => flags.push({ code, severity, message });

  const recipient = tx.to ?? tx.recipient ?? null;
  if (recipient === null) {
    flag("recipient_missing", "high",
      "No recipient declared; do not sign what you cannot name.");
  } else if (typeof recipient === "string") {
    if (/^0x0{40}$/.test(recipient.trim())) {
      flag("zero_address_recipient", "high",
        "Recipient is the zero address; funds sent there are " +
        "usually unrecoverable.");
    } else {
      const checked = verifyAddress(recipient, tx.network ?? null);
      if (!checked.valid) {
        flag("recipient_address_invalid", "high",
          `Recipient address failed format/checksum checks: ${checked.reason}`);
      } else if (checked.checksum === "not_present") {
        flag("recipient_checksum_absent", "low",
          "Recipient address carries no checksum, so a typo " +
          "would not be caught.");
      }
    }
  } else {
    flag("recipient_address_invalid", "high",
      "Recipient is not an address string.");
  }

  const allowance = tx.allowance ?? tx.approvalAmount ?? tx.approval_amount ?? null;
  if (tx.allowanceIsUnlimited === true || tx.allowance_is_unlimited === true
      || isUnlimitedAllowance(allowance)) {
    flag("unlimited_approval", "high",
      "This grants an unlimited token approval; approve only the " +
      "amount you intend to spend.");
  }
  const approvalForAll = tx.setApprovalForAll === true
    || tx.set_approval_for_all === true;
  if (approvalForAll) {
    flag("approval_for_all", "high",
      "This approves an operator for all items in a collection; " +
      "that operator could move every one of them.");
  }
  if ((allowance !== null || approvalForAll) && !tx.spender) {
    flag("approval_spender_undeclared", "medium",
      "An approval is present but the spender is not declared; " +
      "name who receives the permission before signing.");
  }

  const amount = asNumber(tx.amount);
  const balance = asNumber(tx.balance);
  const threshold = asNumber(tx.largeAmountThreshold ?? tx.large_amount_threshold);
  if (amount !== null && balance !== null && amount > balance) {
    flag("amount_exceeds_balance", "medium",
      "Declared amount exceeds the declared balance; check the " +
      "amount and the asset before signing.");
  }
  if (amount !== null && threshold !== null && amount >= threshold) {
    flag("large_amount", "medium",
      "Amount is at or above your large-amount threshold; verify " +
      "the recipient out of band and consider a small test send.");
  }
  if (tx.sendsEntireBalance === true || tx.sends_entire_balance === true) {
    flag("sends_entire_balance", "medium",
      "This sends the entire balance; a mistake leaves nothing " +
      "behind to recover from.");
  }

  const dataPresent = tx.dataPresent === true || tx.data_present === true;
  const methodDecoded = tx.methodDecoded === true || tx.method_decoded === true;
  if (dataPresent && !methodDecoded) {
    flag("blind_signing", "high",
      "Contract data is present but not decoded into a named " +
      "method; signing blind can authorize more than a transfer.");
  }
  if (typeof tx.method === "string"
      && ["approve", "setapprovalforall", "increaseallowance"]
        .includes(tx.method.trim().toLowerCase())
      && allowance === null && !approvalForAll) {
    flag("approval_amount_undeclared", "medium",
      "Method is an approval but no amount is declared; " +
      "check whether it is unlimited.");
  }

  if (tx.contractVerified === false || tx.contract_verified === false) {
    flag("unverified_contract", "medium",
      "The contract is declared unverified; its behavior cannot " +
      "be checked against published source.");
  }
  if (tx.recipientIsNew === true || tx.recipient_is_new === true) {
    flag("new_recipient", "low",
      "First send to this recipient; consider a small test amount " +
      "and out-of-band confirmation.");
  }
  const chainId = tx.chainId ?? tx.chain_id ?? null;
  const expectedChainId = tx.expectedChainId ?? tx.expected_chain_id ?? null;
  if (chainId !== null && expectedChainId !== null && chainId !== expectedChainId) {
    flag("chain_id_mismatch", "high",
      "Transaction chain does not match the chain you expected; " +
      "stop and check which network you are on.");
  }

  const severities = new Set(flags.map((f) => f.severity));
  const verdict = severities.has("high") ? "block"
    : flags.length ? "review" : "no_flags_found";
  return {
    verdict,
    flags,
    note: "Heuristics over declared fields only. No flags found is " +
      "not a claim that signing is safe; this is not an audit.",
  };
}

// ---------------------------------------------------------------------------
// Encrypted backup plan (ML-KEM envelope pattern; plan only, no material)
// ---------------------------------------------------------------------------

export function backupPlan({
  copies = 3, locations = [], testIntervalDays = 90, envelope = "ml-kem-768",
} = {}) {
  assertNoSecretMaterial({ copies, locations, testIntervalDays, envelope });
  if (!Number.isInteger(copies) || copies < 1) {
    throw new Error("copies must be a positive integer");
  }
  if (!Number.isInteger(testIntervalDays) || testIntervalDays < 1) {
    throw new Error("testIntervalDays must be a positive integer");
  }
  if (!["ml-kem-768", "ml-kem-1024"].includes(envelope)) {
    throw new Error("envelope must be ml-kem-768 or ml-kem-1024");
  }
  const cleaned = locations.map((loc) => String(loc).trim()).filter(Boolean);
  const warnings = [];
  if (copies < 2) {
    warnings.push("A single copy is a single point of failure; " +
      "keep at least two, in different places.");
  }
  if (cleaned.length && new Set(cleaned).size < cleaned.length) {
    warnings.push("Two copies share a location category; separate " +
      "them so one event cannot take both.");
  }
  if (cleaned.length && cleaned.length < copies) {
    warnings.push("Fewer location categories than copies; declare " +
      "where each copy category lives.");
  }
  if (testIntervalDays > 180) {
    warnings.push("Restore tests rarer than twice a year tend to " +
      "be forgotten; shorten the interval.");
  }
  const steps = [
    "Generate the ML-KEM keypair inside your own wallet environment " +
      "with an audited implementation; this library does not implement " +
      "ML-KEM and never sees the keys.",
    "Encapsulate to the ML-KEM public key to get a shared secret, " +
      "derive an encryption key from it with HKDF, and encrypt the " +
      "backup payload locally with an AEAD cipher such as AES-GCM or " +
      "XChaCha20-Poly1305.",
    "Store only the ciphertext and the ML-KEM ciphertext (the " +
      "encapsulation) in each backup copy; the decapsulation key lives " +
      "separately from every ciphertext copy.",
    "Keep copies in different location categories so fire, flood, or " +
      "theft at one place cannot take them all.",
    "Never type the seed phrase into a website, this library, or any " +
      "tool that asks for it; legitimate recovery happens inside your " +
      "own wallet only.",
    `Test a full restore on an isolated device every ${testIntervalDays} ` +
      "days, and after any change of wallet software.",
    "Keep a written recovery plan with no secret material in it: " +
      "where copies live, what envelope was used, and who to contact.",
  ];
  return {
    envelope,
    pattern: "ML-KEM encapsulation -> HKDF -> AEAD encryption of " +
      "the backup payload, all inside the owner's own environment",
    copies,
    locationCategories: cleaned,
    testIntervalDays,
    steps,
    warnings,
    note: "A plan pattern only. It encrypts nothing, holds nothing, " +
      "and is not a substitute for an audited implementation " +
      "or a tested restore.",
  };
}
