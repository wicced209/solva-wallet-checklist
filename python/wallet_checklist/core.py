# Copyright 2026 Jesse Armando Martinez Junior
# Licensed under the Apache License, Version 2.0. See LICENSE and NOTICE.
"""Client-side wallet security checklist library.

Non-custodial by design: this module never holds assets, never accepts
private keys or seed phrases, makes no network calls, and stores nothing.
Every public function first scans its input for secret-material shapes and
refuses them. The refusal message never echoes the material.

This is a checklist and flagging aid. It is not a security audit, and a
result with no flags is never a claim that a transaction is safe.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Mapping, Optional, Sequence

__version__ = "0.1.0"
__all__ = [
    "CHECKLIST_ITEMS",
    "SecretMaterialRefused",
    "assert_no_secret_material",
    "score_checklist",
    "verify_address",
    "presign_flags",
    "backup_plan",
]


class SecretMaterialRefused(ValueError):
    """Raised when input looks like private-key or seed material."""


# --------------------------------------------------------------------------
# Secret-material refusal (runs before anything else, on every input)
# --------------------------------------------------------------------------

_FORBIDDEN_KEYS = {
    "private_key", "privatekey", "secret_key", "secretkey", "secret",
    "seed", "seed_phrase", "seedphrase", "mnemonic", "recovery_phrase",
    "password", "passphrase", "keypair", "xprv", "tprv", "wif", "nsec",
}

_PATTERNS = [
    # PEM private key block
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    # Extended private keys (xprv / tprv / yprv / zprv ...)
    re.compile(r"\b[xyzt]prv[1-9A-HJ-NP-Za-km-z]{100,}\b"),
    # Nostr secret key
    re.compile(r"\bnsec1[023456789acdefghjklmnpqrstuvwxyz]{50,}\b"),
    # Bare 32-byte hex (private-key shape; also matches a tx hash -- this
    # library needs neither, so both are refused on purpose)
    re.compile(r"\b(?:0x)?[0-9a-fA-F]{64}\b"),
    # Bitcoin WIF private key shape
    re.compile(r"\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b"),
    # Explicitly labelled secret material
    re.compile(r"(?i)\b(seed phrase|mnemonic|private key|secret key)\s*[:=]"),
]


def _looks_like_mnemonic(text: str) -> bool:
    """12+ consecutive short lowercase words: a seed-phrase shape."""
    run = 0
    for token in re.split(r"\s+", text.strip()):
        if re.fullmatch(r"[a-z]{3,8}", token or ""):
            run += 1
            if run >= 12:
                return True
        else:
            run = 0
    return False


def assert_no_secret_material(value: Any, _depth: int = 0) -> None:
    """Refuse secret-material shapes anywhere inside ``value``.

    Raises SecretMaterialRefused. Never echoes the offending material.
    """
    if _depth > 12:
        raise ValueError("input nested too deeply")
    if isinstance(value, (bytes, bytearray)):
        raise SecretMaterialRefused(
            "byte material is not accepted; this library never takes keys")
    if isinstance(value, str):
        for pattern in _PATTERNS:
            if pattern.search(value):
                raise SecretMaterialRefused(
                    "input looks like private-key material and was refused; "
                    "never enter a private key or seed phrase into any tool")
        if _looks_like_mnemonic(value):
            raise SecretMaterialRefused(
                "input looks like a seed phrase and was refused; "
                "never enter a seed phrase into any tool")
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str):
                normalized = re.sub(r"[^a-z_]", "", key.lower().replace("-", "_"))
                if normalized in _FORBIDDEN_KEYS:
                    raise SecretMaterialRefused(
                        "field name indicates secret material and was refused")
                assert_no_secret_material(key, _depth + 1)
            assert_no_secret_material(item, _depth + 1)
        return
    if isinstance(value, (list, tuple)):
        # A long list of byte values is a raw keypair shape (e.g. Solana).
        if len(value) >= 32 and all(
                isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 255
                for v in value):
            raise SecretMaterialRefused(
                "input looks like a raw keypair byte array and was refused")
        for item in value:
            assert_no_secret_material(item, _depth + 1)


# --------------------------------------------------------------------------
# Keccak-256 (original Keccak padding, as used by EIP-55 -- not SHA3-256)
# --------------------------------------------------------------------------

_MASK64 = (1 << 64) - 1
_KECCAK_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
# Rotation offsets r[x][y]
_KECCAK_ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]


def _rotl64(v: int, n: int) -> int:
    if n == 0:
        return v & _MASK64
    return ((v << n) | (v >> (64 - n))) & _MASK64


def _keccak_f1600(state: list) -> None:
    for rc in _KECCAK_RC:
        # Theta
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15]
             ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        # Rho and Pi
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(
                    state[x + 5 * y], _KECCAK_ROT[x][y])
        # Chi
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = (
                    b[x + 5 * y]
                    ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
                ) & _MASK64
        # Iota
        state[0] ^= rc


def _keccak256(data: bytes) -> bytes:
    rate = 136  # bytes, for 256-bit output
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    state = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
        _keccak_f1600(state)
    out = bytearray()
    while len(out) < 32:
        for i in range(rate // 8):
            out += state[i].to_bytes(8, "little")
        if len(out) < 32:
            _keccak_f1600(state)
    return bytes(out[:32])


# --------------------------------------------------------------------------
# Eight-item checklist
# --------------------------------------------------------------------------

CHECKLIST_ITEMS = (
    {"id": "offline_backup_exists",
     "label": "Seed backup exists offline (never only on a phone or cloud)",
     "action": "Write the backup down offline or stamp it in metal; "
               "never photograph it or store it in cloud notes."},
    {"id": "backup_restore_tested",
     "label": "Backup restore has been tested on an isolated device",
     "action": "Test restoring from the backup on a spare or wiped device "
               "before real funds depend on it."},
    {"id": "device_lock_enabled",
     "label": "Device lock and wallet lock are both enabled",
     "action": "Turn on the device lock and a separate wallet PIN or "
               "biometric lock."},
    {"id": "wallet_software_current",
     "label": "Wallet software is from the official source and up to date",
     "action": "Update only through the official app store listing or "
               "official site you typed yourself."},
    {"id": "hot_cold_separation",
     "label": "Spending (hot) and savings (cold) funds are separated",
     "action": "Keep only spending amounts in the everyday wallet; keep "
               "savings in a wallet that rarely signs anything."},
    {"id": "address_verified_out_of_band",
     "label": "Recipient addresses are verified through a second channel",
     "action": "Confirm the full address through a channel other than the "
               "one that sent it; compare more than the first characters."},
    {"id": "token_approvals_reviewed",
     "label": "Token approvals are reviewed and unused ones revoked",
     "action": "Review standing approvals and revoke any you no longer "
               "use, especially unlimited ones."},
    {"id": "recovery_plan_documented",
     "label": "A recovery plan exists that contains no secret material",
     "action": "Write down where backups live and who should be contacted; "
               "the plan itself must never contain the seed or keys."},
)

_ITEM_IDS = {item["id"] for item in CHECKLIST_ITEMS}


def _normalize_answer(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("yes", "true", "done", "y"):
            return True
        if lowered in ("no", "false", "not_done", "n"):
            return False
        if lowered in ("unknown", "unsure", ""):
            return None
    raise ValueError("answers must be true, false, or 'unknown'")


def score_checklist(answers: Mapping[str, Any]) -> dict:
    """Score the eight-item checklist. Unknown or missing counts as not done.

    Returns a plain dict with score, grade, and the next actions in
    checklist order. A high score is not a safety guarantee.
    """
    assert_no_secret_material(answers)
    if not isinstance(answers, Mapping):
        raise ValueError("answers must be a mapping of item id to answer")
    unknown_ids = set(answers) - _ITEM_IDS
    if unknown_ids:
        raise ValueError(
            "unknown checklist item(s): " + ", ".join(sorted(unknown_ids)))
    passed, missing, unknown = [], [], []
    for item in CHECKLIST_ITEMS:
        answer = _normalize_answer(answers[item["id"]]) \
            if item["id"] in answers else None
        if answer is True:
            passed.append(item["id"])
        elif answer is False:
            missing.append(item["id"])
        else:
            unknown.append(item["id"])
    total = len(CHECKLIST_ITEMS)
    score = round(100.0 * len(passed) / total, 1)
    if len(passed) >= 7:
        grade = "strong"
    elif len(passed) >= 5:
        grade = "moderate"
    elif len(passed) >= 3:
        grade = "weak"
    else:
        grade = "critical"
    actions = [item["action"] for item in CHECKLIST_ITEMS
               if item["id"] in missing or item["id"] in unknown]
    return {
        "score_percent": score,
        "passed": passed,
        "passed_count": len(passed),
        "total": total,
        "grade": grade,
        "missing": missing,
        "unknown": unknown,
        "next_actions": actions,
        "note": "A checklist score is a prompt to act, not a guarantee "
                "that a wallet is safe.",
    }


# --------------------------------------------------------------------------
# Public address verification (format + checksum only)
# --------------------------------------------------------------------------

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {ch: i for i, ch in enumerate(_B58_ALPHABET)}


def _b58decode(text: str) -> Optional[bytes]:
    if not text or any(ch not in _B58_INDEX for ch in text):
        return None
    num = 0
    for ch in text:
        num = num * 58 + _B58_INDEX[ch]
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + body


def _result(valid, network, fmt, checksum, reason):
    return {"valid": valid, "network": network, "format": fmt,
            "checksum": checksum, "reason": reason,
            "note": "Format and checksum only. A valid address can still "
                    "belong to a scammer or be the wrong recipient."}


def _verify_ethereum(address: str) -> dict:
    body = address[2:]
    if len(body) != 40 or not re.fullmatch(r"[0-9a-fA-F]{40}", body):
        return _result(False, "ethereum", "eip55", "failed",
                       "expected 0x followed by 40 hex characters")
    if body == body.lower() or body == body.upper():
        return _result(True, "ethereum", "eip55", "not_present",
                       "all one case: no EIP-55 checksum to verify")
    digest = _keccak256(body.lower().encode("ascii")).hex()
    for i, ch in enumerate(body):
        if ch.isalpha():
            should_be_upper = int(digest[i], 16) >= 8
            if ch.isupper() != should_be_upper:
                return _result(False, "ethereum", "eip55", "failed",
                               "EIP-55 checksum mismatch; do not use "
                               "this address as typed")
    return _result(True, "ethereum", "eip55", "verified",
                   "EIP-55 checksum matches")


def _verify_solana(address: str) -> dict:
    raw = _b58decode(address)
    if raw is None:
        return _result(False, "solana", "base58", "not_applicable",
                       "characters outside the base58 alphabet")
    if len(raw) != 32:
        return _result(False, "solana", "base58", "not_applicable",
                       "decoded length is not 32 bytes")
    return _result(True, "solana", "base58", "not_applicable",
                   "32-byte base58 public key; Solana addresses carry "
                   "no checksum, so typos are not detectable here")


_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values: Sequence[int]) -> int:
    generators = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= generators[i]
    return chk


def _verify_bitcoin(address: str) -> dict:
    lowered = address.lower()
    if lowered.startswith(("bc1", "tb1", "bcrt1")):
        if address != lowered and address != address.upper():
            return _result(False, "bitcoin", "bech32", "failed",
                           "mixed case is not allowed in bech32")
        hrp, _, data_part = lowered.rpartition("1")
        if not hrp or len(data_part) < 6 or any(
                ch not in _BECH32_CHARSET for ch in data_part):
            return _result(False, "bitcoin", "bech32", "failed",
                           "malformed bech32 address")
        values = [ord(ch) >> 5 for ch in hrp] + [0] + \
                 [ord(ch) & 31 for ch in hrp] + \
                 [_BECH32_CHARSET.index(ch) for ch in data_part]
        polymod = _bech32_polymod(values)
        witness_version = _BECH32_CHARSET.index(data_part[0])
        if polymod == 1 and witness_version == 0:
            return _result(True, "bitcoin", "bech32", "verified",
                           "bech32 checksum matches (segwit v0)")
        if polymod == 0x2BC830A3 and witness_version == 1:
            return _result(True, "bitcoin", "bech32m", "verified",
                           "bech32m checksum matches (taproot v1)")
        return _result(False, "bitcoin", "bech32", "failed",
                       "bech32 checksum mismatch or witness version "
                       "does not match the checksum type")
    raw = _b58decode(address)
    if raw is None or len(raw) != 25:
        return _result(False, "bitcoin", "base58check", "failed",
                       "not a 25-byte base58check address")
    payload, checksum = raw[:21], raw[21:]
    expected = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if checksum != expected:
        return _result(False, "bitcoin", "base58check", "failed",
                       "base58check checksum mismatch")
    version = payload[0]
    fmt = {0x00: "p2pkh", 0x05: "p2sh", 0x6F: "p2pkh-testnet",
           0xC4: "p2sh-testnet"}.get(version, "unknown-version")
    if fmt == "unknown-version":
        return _result(False, "bitcoin", fmt, "verified",
                       "checksum matches but version byte is not a "
                       "known Bitcoin address type")
    return _result(True, "bitcoin", fmt, "verified",
                   "base58check checksum matches")


def verify_address(address: str, network: Optional[str] = None) -> dict:
    """Verify a public address's format and checksum.

    ``network`` may be "ethereum", "solana", or "bitcoin"; when omitted it
    is detected from the address shape. Secret-material shapes are refused.
    """
    assert_no_secret_material(address)
    if not isinstance(address, str) or not address.strip():
        return _result(False, network or "unknown", "unknown", "failed",
                       "address is empty")
    address = address.strip()
    if network is not None:
        network = network.strip().lower()
        if network == "ethereum":
            return _verify_ethereum(address)
        if network == "solana":
            return _verify_solana(address)
        if network == "bitcoin":
            return _verify_bitcoin(address)
        raise ValueError("network must be ethereum, solana, or bitcoin")
    if address.startswith(("0x", "0X")):
        return _verify_ethereum("0x" + address[2:])
    if address.lower().startswith(("bc1", "tb1", "bcrt1")):
        return _verify_bitcoin(address)
    if address[0] in "13mn2" and 26 <= len(address) <= 35:
        raw = _b58decode(address)
        if raw is not None and len(raw) == 25:
            return _verify_bitcoin(address)
    # Ambiguous base58 shapes fall through to Solana; pass ``network``
    # explicitly when the intended chain is known.
    return _verify_solana(address)


# --------------------------------------------------------------------------
# Pre-sign flag logic (heuristics over declared fields; no raw calldata)
# --------------------------------------------------------------------------

_UNLIMITED_THRESHOLD = 1 << 255


def _as_number(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str) and re.fullmatch(r"[0-9]+(\.[0-9]+)?", value.strip()):
        return float(value)
    return None


def _is_unlimited_allowance(value: Any) -> bool:
    if isinstance(value, str) and value.strip().lower() in (
            "unlimited", "max", "infinite"):
        return True
    if isinstance(value, int) and not isinstance(value, bool):
        return value >= _UNLIMITED_THRESHOLD
    if isinstance(value, str) and re.fullmatch(r"[0-9]+", value.strip()):
        return int(value) >= _UNLIMITED_THRESHOLD
    return False


def presign_flags(tx: Mapping[str, Any]) -> dict:
    """Flag risky patterns in a transaction description before signing.

    Accepted fields (all optional except that a recipient is expected):
    to/recipient, network, amount, balance, large_amount_threshold,
    allowance/approval_amount, allowance_is_unlimited, spender,
    set_approval_for_all, method, method_decoded, data_present,
    contract_verified, recipient_is_new, chain_id, expected_chain_id,
    sends_entire_balance. Raw calldata and secret material are refused;
    declare ``data_present``/``method_decoded`` instead of passing data.

    Verdict is "block", "review", or "no_flags_found" -- never "safe".
    """
    assert_no_secret_material(tx)
    if not isinstance(tx, Mapping):
        raise ValueError("tx must be a mapping of declared fields")
    flags = []

    def flag(code, severity, message):
        flags.append({"code": code, "severity": severity, "message": message})

    recipient = tx.get("to", tx.get("recipient"))
    if recipient is None:
        flag("recipient_missing", "high",
             "No recipient declared; do not sign what you cannot name.")
    elif isinstance(recipient, str):
        if re.fullmatch(r"0x0{40}", recipient.strip()):
            flag("zero_address_recipient", "high",
                 "Recipient is the zero address; funds sent there are "
                 "usually unrecoverable.")
        else:
            checked = verify_address(recipient, tx.get("network"))
            if not checked["valid"]:
                flag("recipient_address_invalid", "high",
                     "Recipient address failed format/checksum checks: "
                     + checked["reason"])
            elif checked["checksum"] == "not_present":
                flag("recipient_checksum_absent", "low",
                     "Recipient address carries no checksum, so a typo "
                     "would not be caught.")
    else:
        flag("recipient_address_invalid", "high",
             "Recipient is not an address string.")

    allowance = tx.get("allowance", tx.get("approval_amount"))
    if tx.get("allowance_is_unlimited") is True or \
            _is_unlimited_allowance(allowance):
        flag("unlimited_approval", "high",
             "This grants an unlimited token approval; approve only the "
             "amount you intend to spend.")
    if tx.get("set_approval_for_all") is True:
        flag("approval_for_all", "high",
             "This approves an operator for all items in a collection; "
             "that operator could move every one of them.")
    if (allowance is not None or tx.get("set_approval_for_all") is True) \
            and not tx.get("spender"):
        flag("approval_spender_undeclared", "medium",
             "An approval is present but the spender is not declared; "
             "name who receives the permission before signing.")

    amount = _as_number(tx.get("amount"))
    balance = _as_number(tx.get("balance"))
    threshold = _as_number(tx.get("large_amount_threshold"))
    if amount is not None and balance is not None and amount > balance:
        flag("amount_exceeds_balance", "medium",
             "Declared amount exceeds the declared balance; check the "
             "amount and the asset before signing.")
    if amount is not None and threshold is not None and amount >= threshold:
        flag("large_amount", "medium",
             "Amount is at or above your large-amount threshold; verify "
             "the recipient out of band and consider a small test send.")
    if tx.get("sends_entire_balance") is True:
        flag("sends_entire_balance", "medium",
             "This sends the entire balance; a mistake leaves nothing "
             "behind to recover from.")

    if tx.get("data_present") is True and tx.get("method_decoded") is not True:
        flag("blind_signing", "high",
             "Contract data is present but not decoded into a named "
             "method; signing blind can authorize more than a transfer.")
    method = tx.get("method")
    if isinstance(method, str) and method.strip().lower() in (
            "approve", "setapprovalforall", "increaseallowance"):
        if allowance is None and tx.get("set_approval_for_all") is not True:
            flag("approval_amount_undeclared", "medium",
                 "Method is an approval but no amount is declared; "
                 "check whether it is unlimited.")

    if tx.get("contract_verified") is False:
        flag("unverified_contract", "medium",
             "The contract is declared unverified; its behavior cannot "
             "be checked against published source.")
    if tx.get("recipient_is_new") is True:
        flag("new_recipient", "low",
             "First send to this recipient; consider a small test amount "
             "and out-of-band confirmation.")
    chain_id, expected = tx.get("chain_id"), tx.get("expected_chain_id")
    if chain_id is not None and expected is not None and chain_id != expected:
        flag("chain_id_mismatch", "high",
             "Transaction chain does not match the chain you expected; "
             "stop and check which network you are on.")

    severities = {f["severity"] for f in flags}
    verdict = "block" if "high" in severities else \
        "review" if flags else "no_flags_found"
    return {
        "verdict": verdict,
        "flags": flags,
        "note": "Heuristics over declared fields only. No flags found is "
                "not a claim that signing is safe; this is not an audit.",
    }


# --------------------------------------------------------------------------
# Encrypted backup plan (ML-KEM envelope pattern; plan only, no material)
# --------------------------------------------------------------------------

def backup_plan(copies: int = 3,
                locations: Optional[Sequence[str]] = None,
                test_interval_days: int = 90,
                envelope: str = "ml-kem-768") -> dict:
    """Return a backup plan using an ML-KEM envelope pattern.

    This function plans; it does not encrypt anything and must never be
    given a seed, key, or passphrase. ``locations`` are category labels
    such as "home safe" or "bank box", never addresses or secrets.
    """
    assert_no_secret_material(
        {"copies": copies, "locations": list(locations or []),
         "test_interval_days": test_interval_days, "envelope": envelope})
    if not isinstance(copies, int) or isinstance(copies, bool) or copies < 1:
        raise ValueError("copies must be a positive integer")
    if not isinstance(test_interval_days, int) \
            or isinstance(test_interval_days, bool) \
            or test_interval_days < 1:
        raise ValueError("test_interval_days must be a positive integer")
    if envelope not in ("ml-kem-768", "ml-kem-1024"):
        raise ValueError("envelope must be ml-kem-768 or ml-kem-1024")
    locations = [str(loc).strip() for loc in (locations or []) if str(loc).strip()]

    warnings = []
    if copies < 2:
        warnings.append("A single copy is a single point of failure; "
                        "keep at least two, in different places.")
    if locations and len(set(locations)) < len(locations):
        warnings.append("Two copies share a location category; separate "
                        "them so one event cannot take both.")
    if locations and len(locations) < copies:
        warnings.append("Fewer location categories than copies; declare "
                        "where each copy category lives.")
    if test_interval_days > 180:
        warnings.append("Restore tests rarer than twice a year tend to "
                        "be forgotten; shorten the interval.")

    steps = [
        "Generate the ML-KEM keypair inside your own wallet environment "
        "with an audited implementation; this library does not implement "
        "ML-KEM and never sees the keys.",
        "Encapsulate to the ML-KEM public key to get a shared secret, "
        "derive an encryption key from it with HKDF, and encrypt the "
        "backup payload locally with an AEAD cipher such as AES-GCM or "
        "XChaCha20-Poly1305.",
        "Store only the ciphertext and the ML-KEM ciphertext (the "
        "encapsulation) in each backup copy; the decapsulation key lives "
        "separately from every ciphertext copy.",
        "Keep copies in different location categories so fire, flood, or "
        "theft at one place cannot take them all.",
        "Never type the seed phrase into a website, this library, or any "
        "tool that asks for it; legitimate recovery happens inside your "
        "own wallet only.",
        f"Test a full restore on an isolated device every "
        f"{test_interval_days} days, and after any change of wallet "
        f"software.",
        "Keep a written recovery plan with no secret material in it: "
        "where copies live, what envelope was used, and who to contact.",
    ]
    return {
        "envelope": envelope,
        "pattern": "ML-KEM encapsulation -> HKDF -> AEAD encryption of "
                   "the backup payload, all inside the owner's own "
                   "environment",
        "copies": copies,
        "location_categories": locations,
        "test_interval_days": test_interval_days,
        "steps": steps,
        "warnings": warnings,
        "note": "A plan pattern only. It encrypts nothing, holds nothing, "
                "and is not a substitute for an audited implementation "
                "or a tested restore.",
    }
