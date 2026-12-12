// Copyright 2026 Jesse Armando Martinez Junior
// Licensed under the Apache License, Version 2.0. See LICENSE and NOTICE.
// Adversarial secret shapes are built programmatically so no secret-shaped
// literal ever sits in this repository.

import assert from "node:assert/strict";
import test from "node:test";

import {
  CHECKLIST_ITEMS,
  SecretMaterialRefused,
  backupPlan,
  presignFlags,
  scoreChecklist,
  verifyAddress,
} from "./wallet-checklist.js";

const ETH_CHECKSUMMED = "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe";
const ETH_LOWER = "0x27b1fdb04752bbc536007a920d24acb045561c26";
const allYes = Object.fromEntries(CHECKLIST_ITEMS.map((i) => [i.id, true]));

test("eight checklist items, all yes scores 100 strong", () => {
  assert.equal(CHECKLIST_ITEMS.length, 8);
  const result = scoreChecklist({ ...allYes });
  assert.equal(result.scorePercent, 100);
  assert.equal(result.grade, "strong");
  assert.deepEqual(result.nextActions, []);
});

test("missing and unknown count as not done", () => {
  const result = scoreChecklist({
    offline_backup_exists: "yes", device_lock_enabled: "unknown",
  });
  assert.equal(result.passedCount, 1);
  assert.equal(result.grade, "critical");
  assert.equal(result.nextActions.length, 7);
  assert.throws(() => scoreChecklist({ made_up_item: true }), /unknown/);
});

test("EIP-55 checksum verified, bad checksum rejected", () => {
  for (const addr of [ETH_CHECKSUMMED,
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"]) {
    const result = verifyAddress(addr);
    assert.equal(result.valid, true, addr);
    assert.equal(result.checksum, "verified");
  }
  assert.equal(
    verifyAddress("0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAE").valid, false);
  const lower = verifyAddress(ETH_LOWER);
  assert.equal(lower.valid, true);
  assert.equal(lower.checksum, "not_present");
  assert.equal(verifyAddress("0x1234").valid, false);
});

test("Solana base58 length and alphabet", () => {
  const result = verifyAddress("11111111111111111111111111111111");
  assert.equal(result.valid, true);
  assert.equal(result.network, "solana");
  assert.equal(verifyAddress("0OIl".repeat(11), "solana").valid, false);
  assert.equal(verifyAddress("1111", "solana").valid, false);
});

test("Bitcoin bech32, bech32m, base58check", () => {
  assert.equal(verifyAddress(
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").valid, true);
  assert.equal(verifyAddress(
    "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297",
  ).valid, true);
  assert.equal(verifyAddress(
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5").valid, false);
  const legacy = verifyAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
  assert.equal(legacy.valid, true);
  assert.equal(legacy.format, "p2pkh");
  assert.equal(verifyAddress(
    "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb").valid, false);
});

test("clean transfer: no_flags_found, never safe", () => {
  const result = presignFlags({ to: ETH_CHECKSUMMED, amount: "1.5", balance: "10" });
  assert.equal(result.verdict, "no_flags_found");
  assert.ok(!result.verdict.includes("safe"));
});

test("unlimited approval, approval-for-all, blind signing block", () => {
  const unlimited = presignFlags({
    to: ETH_CHECKSUMMED, method: "approve",
    allowance: ((1n << 256n) - 1n).toString(), spender: ETH_LOWER,
  });
  assert.equal(unlimited.verdict, "block");
  assert.ok(unlimited.flags.some((f) => f.code === "unlimited_approval"));
  assert.ok(presignFlags({
    to: ETH_CHECKSUMMED, setApprovalForAll: true, spender: ETH_LOWER,
  }).flags.some((f) => f.code === "approval_for_all"));
  assert.equal(presignFlags({
    to: ETH_CHECKSUMMED, dataPresent: true, methodDecoded: false,
  }).verdict, "block");
});

test("zero address, bad recipient, chain mismatch, amount flags", () => {
  const codes = (tx) => new Set(presignFlags(tx).flags.map((f) => f.code));
  assert.ok(codes({ to: `0x${"0".repeat(40)}` }).has("zero_address_recipient"));
  assert.ok(codes({ to: "0x1234" }).has("recipient_address_invalid"));
  assert.ok(codes({}).has("recipient_missing"));
  assert.ok(codes({ to: ETH_CHECKSUMMED, chainId: 1, expectedChainId: 137 })
    .has("chain_id_mismatch"));
  const review = presignFlags({
    to: ETH_CHECKSUMMED, amount: "50", balance: "10",
    largeAmountThreshold: "25", recipientIsNew: true,
  });
  assert.equal(review.verdict, "review");
});

test("backup plan shape, warnings, invalid input", () => {
  const plan = backupPlan({
    copies: 3, locations: ["home safe", "bank box", "family"],
  });
  assert.equal(plan.envelope, "ml-kem-768");
  assert.deepEqual(plan.warnings, []);
  assert.ok(plan.steps.some((s) => s.includes("HKDF")));
  assert.equal(backupPlan({ copies: 1, testIntervalDays: 365 }).warnings.length, 2);
  assert.throws(() => backupPlan({ copies: 0 }), /positive/);
  assert.throws(() => backupPlan({ envelope: "rot13" }), /ml-kem/);
});

test("adversarial: seed phrase shape refused everywhere, not echoed", () => {
  const phrase = Array(12).fill("abandon").join(" ");
  for (const fn of [
    () => verifyAddress(phrase),
    () => scoreChecklist({ offline_backup_exists: phrase }),
    () => presignFlags({ to: phrase }),
    () => backupPlan({ locations: [phrase] }),
  ]) {
    assert.throws(fn, SecretMaterialRefused);
  }
});

test("adversarial: key shapes and forbidden fields refused", () => {
  const keyShape = "ab".repeat(32);
  try {
    presignFlags({ to: ETH_CHECKSUMMED, note: `0x${keyShape}` });
    assert.fail("should have refused");
  } catch (err) {
    assert.ok(err instanceof SecretMaterialRefused);
    assert.ok(!err.message.includes(keyShape));
  }
  for (const field of ["private_key", "seed_phrase", "mnemonic",
    "secret_key", "password"]) {
    assert.throws(
      () => presignFlags({ to: ETH_CHECKSUMMED, [field]: "anything" }),
      SecretMaterialRefused);
  }
  assert.throws(() => verifyAddress(`-----BEGIN ${"PRIVATE KEY"}-----`),
    SecretMaterialRefused);
  assert.throws(() => verifyAddress(`xprv${"9".repeat(107)}`),
    SecretMaterialRefused);
  assert.throws(() => verifyAddress(`5${"H".repeat(50)}`, "bitcoin"),
    SecretMaterialRefused);
  assert.throws(() => verifyAddress(`nsec1${"q".repeat(58)}`),
    SecretMaterialRefused);
  assert.throws(() => presignFlags({
    to: ETH_CHECKSUMMED, blob: Array.from({ length: 64 }, (_, i) => i),
  }), SecretMaterialRefused);
  assert.throws(() => verifyAddress(new Uint8Array(32)),
    SecretMaterialRefused);
});
