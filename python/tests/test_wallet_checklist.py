# Copyright 2026 Jesse Armando Martinez Junior
# Licensed under the Apache License, Version 2.0. See LICENSE and NOTICE.
"""Tests. Adversarial secret shapes are built programmatically so no
secret-shaped literal ever sits in this repository."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from wallet_checklist import (  # noqa: E402
    CHECKLIST_ITEMS,
    SecretMaterialRefused,
    backup_plan,
    presign_flags,
    score_checklist,
    verify_address,
)

ALL_YES = {item["id"]: True for item in CHECKLIST_ITEMS}
ETH_CHECKSUMMED = "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"
ETH_LOWER = "0x27b1fdb04752bbc536007a920d24acb045561c26"


class ChecklistTests(unittest.TestCase):
    def test_eight_items(self):
        self.assertEqual(len(CHECKLIST_ITEMS), 8)

    def test_all_yes_scores_100_strong(self):
        result = score_checklist(dict(ALL_YES))
        self.assertEqual(result["score_percent"], 100.0)
        self.assertEqual(result["grade"], "strong")
        self.assertEqual(result["next_actions"], [])

    def test_missing_and_unknown_count_not_done(self):
        result = score_checklist({"offline_backup_exists": "yes",
                                  "device_lock_enabled": "unknown"})
        self.assertEqual(result["passed_count"], 1)
        self.assertEqual(result["grade"], "critical")
        self.assertIn("device_lock_enabled", result["unknown"])
        self.assertEqual(len(result["next_actions"]), 7)

    def test_no_answers_are_missing(self):
        answers = dict(ALL_YES)
        answers["hot_cold_separation"] = False
        result = score_checklist(answers)
        self.assertEqual(result["missing"], ["hot_cold_separation"])
        self.assertEqual(result["score_percent"], 87.5)

    def test_unknown_item_rejected(self):
        with self.assertRaises(ValueError):
            score_checklist({"made_up_item": True})


class AddressTests(unittest.TestCase):
    def test_eip55_checksummed(self):
        for addr in (ETH_CHECKSUMMED,
                     "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
                     "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"):
            result = verify_address(addr)
            self.assertTrue(result["valid"], addr)
            self.assertEqual(result["checksum"], "verified")

    def test_eip55_bad_checksum(self):
        bad = "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAE"
        result = verify_address(bad)
        self.assertFalse(result["valid"])
        self.assertEqual(result["checksum"], "failed")

    def test_ethereum_lowercase_no_checksum(self):
        result = verify_address(ETH_LOWER)
        self.assertTrue(result["valid"])
        self.assertEqual(result["checksum"], "not_present")

    def test_ethereum_malformed(self):
        self.assertFalse(verify_address("0x1234")["valid"])

    def test_solana_system_program(self):
        result = verify_address("11111111111111111111111111111111")
        self.assertTrue(result["valid"])
        self.assertEqual(result["network"], "solana")
        self.assertEqual(result["checksum"], "not_applicable")

    def test_solana_bad_characters_and_length(self):
        self.assertFalse(verify_address("0OIl" * 11, "solana")["valid"])
        self.assertFalse(verify_address("1111", "solana")["valid"])

    def test_bitcoin_bech32_and_bech32m(self):
        self.assertTrue(verify_address(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")["valid"])
        self.assertTrue(verify_address(
            "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297"
        )["valid"])

    def test_bitcoin_bech32_bad_checksum(self):
        self.assertFalse(verify_address(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5")["valid"])

    def test_bitcoin_base58check(self):
        result = verify_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
        self.assertTrue(result["valid"])
        self.assertEqual(result["format"], "p2pkh")
        self.assertFalse(verify_address(
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")["valid"])

    def test_empty_and_unknown_network(self):
        self.assertFalse(verify_address("")["valid"])
        with self.assertRaises(ValueError):
            verify_address(ETH_LOWER, "dogecoin")


class PresignTests(unittest.TestCase):
    def codes(self, tx):
        return {f["code"] for f in presign_flags(tx)["flags"]}

    def test_clean_transfer_no_flags_never_safe(self):
        result = presign_flags({"to": ETH_CHECKSUMMED, "amount": "1.5",
                                "balance": "10"})
        self.assertEqual(result["verdict"], "no_flags_found")
        self.assertNotIn("safe", result["verdict"])

    def test_unlimited_approval_blocks(self):
        tx = {"to": ETH_CHECKSUMMED, "method": "approve",
              "allowance": str((1 << 256) - 1), "spender": ETH_LOWER}
        result = presign_flags(tx)
        self.assertEqual(result["verdict"], "block")
        self.assertIn("unlimited_approval", self.codes(tx))

    def test_approval_for_all_blocks(self):
        tx = {"to": ETH_CHECKSUMMED, "set_approval_for_all": True,
              "spender": ETH_LOWER}
        self.assertIn("approval_for_all", self.codes(tx))

    def test_blind_signing_blocks(self):
        tx = {"to": ETH_CHECKSUMMED, "data_present": True,
              "method_decoded": False}
        self.assertEqual(presign_flags(tx)["verdict"], "block")
        self.assertIn("blind_signing", self.codes(tx))

    def test_zero_address_and_bad_recipient(self):
        self.assertIn("zero_address_recipient",
                      self.codes({"to": "0x" + "0" * 40}))
        self.assertIn("recipient_address_invalid",
                      self.codes({"to": "0x1234"}))
        self.assertIn("recipient_missing", self.codes({}))

    def test_chain_mismatch_blocks(self):
        tx = {"to": ETH_CHECKSUMMED, "chain_id": 1,
              "expected_chain_id": 137}
        self.assertIn("chain_id_mismatch", self.codes(tx))

    def test_amount_flags_review(self):
        tx = {"to": ETH_CHECKSUMMED, "amount": "50", "balance": "10",
              "large_amount_threshold": "25", "recipient_is_new": True}
        result = presign_flags(tx)
        self.assertEqual(result["verdict"], "review")
        self.assertTrue({"amount_exceeds_balance", "large_amount",
                         "new_recipient"} <= self.codes(tx))


class BackupPlanTests(unittest.TestCase):
    def test_plan_shape_and_no_material(self):
        plan = backup_plan(copies=3,
                           locations=["home safe", "bank box", "family"])
        self.assertEqual(plan["envelope"], "ml-kem-768")
        self.assertEqual(plan["warnings"], [])
        self.assertTrue(any("HKDF" in step for step in plan["steps"]))

    def test_warnings(self):
        plan = backup_plan(copies=1, test_interval_days=365)
        self.assertEqual(len(plan["warnings"]), 2)
        dup = backup_plan(copies=2, locations=["home safe", "home safe"])
        self.assertTrue(dup["warnings"])

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            backup_plan(copies=0)
        with self.assertRaises(ValueError):
            backup_plan(envelope="rot13")


class AdversarialRefusalTests(unittest.TestCase):
    """Every secret shape must be refused, and never echoed back."""

    def assert_refused(self, fn):
        with self.assertRaises(SecretMaterialRefused) as caught:
            fn()
        return str(caught.exception)

    def test_seed_phrase_shape_refused_everywhere(self):
        phrase = " ".join(["abandon"] * 12)
        self.assert_refused(lambda: verify_address(phrase))
        self.assert_refused(lambda: score_checklist(
            {"offline_backup_exists": phrase}))
        self.assert_refused(lambda: presign_flags({"to": phrase}))
        self.assert_refused(lambda: backup_plan(locations=[phrase]))

    def test_private_key_hex_refused_and_not_echoed(self):
        key_shape = "ab" * 32
        message = self.assert_refused(
            lambda: presign_flags({"to": ETH_CHECKSUMMED,
                                   "note": "0x" + key_shape}))
        self.assertNotIn(key_shape, message)

    def test_forbidden_field_names_refused(self):
        for field in ("private_key", "seed_phrase", "mnemonic",
                      "secret_key", "password"):
            self.assert_refused(
                lambda f=field: presign_flags({"to": ETH_CHECKSUMMED,
                                               f: "anything"}))

    def test_pem_and_extended_key_shapes_refused(self):
        pem = "-----BEGIN " + "PRIVATE KEY-----"
        self.assert_refused(lambda: verify_address(pem))
        xprv = "xprv" + "9" * 107
        self.assert_refused(lambda: verify_address(xprv))

    def test_wif_and_nsec_shapes_refused(self):
        wif = "5" + "H" * 50
        self.assert_refused(lambda: verify_address(wif, "bitcoin"))
        nsec = "nsec1" + "q" * 58
        self.assert_refused(lambda: verify_address(nsec))

    def test_raw_keypair_byte_array_refused(self):
        keypair = list(range(64))
        self.assert_refused(lambda: presign_flags(
            {"to": ETH_CHECKSUMMED, "blob": keypair}))

    def test_bytes_refused(self):
        self.assert_refused(lambda: verify_address(b"\x01" * 32))

    def test_nested_secret_refused(self):
        self.assert_refused(lambda: score_checklist(
            {"offline_backup_exists": True,
             "device_lock_enabled": ["ok", "cd" * 32]}))


if __name__ == "__main__":
    unittest.main()
