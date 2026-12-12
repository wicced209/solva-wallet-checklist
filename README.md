# Wallet Security Checklist Library

A small, dependency-free, client-side library (Python and JavaScript) for
checking your own wallet habits before you sign: an eight-item security
checklist with a score, public-address format and checksum verification,
pre-sign risk flags over declared transaction fields, and an encrypted
backup plan pattern based on an ML-KEM envelope.

It is non-custodial by design. It never holds assets, never takes custody
of anything, makes no network calls, and stores nothing. Every public
function first scans its input and **refuses private-key and seed-phrase
shaped material** — hex keys, seed phrases, WIF and extended private keys,
PEM blocks, raw keypair byte arrays, and fields named for secrets. The
refusal never echoes the material back. If any tool, site, or person asks
for your seed phrase or private key, that request itself is the red flag:
legitimate recovery happens inside your own wallet only.

Results are plain data with plain-language messages, so they can be read
aloud by a screen reader or voice interface. The library was extracted
from the client-side pattern of a voice-first, non-custodial wallet
project; accessibility is a design input, not an afterthought.

## What it does

### 1. Eight-item checklist scoring

`score_checklist` (Python) / `scoreChecklist` (JS) takes yes / no /
unknown answers (missing counts as unknown, unknown counts as not done)
and returns a score, a grade (`strong`, `moderate`, `weak`, `critical`),
and the next actions in checklist order:

1. `offline_backup_exists` — seed backup exists offline
2. `backup_restore_tested` — restore tested on an isolated device
3. `device_lock_enabled` — device lock and wallet lock both on
4. `wallet_software_current` — official source, up to date
5. `hot_cold_separation` — spending and savings funds separated
6. `address_verified_out_of_band` — recipients confirmed via a second channel
7. `token_approvals_reviewed` — standing approvals reviewed and revoked
8. `recovery_plan_documented` — recovery plan with no secret material in it

### 2. Public address verification

`verify_address` / `verifyAddress` checks format and checksum only:

- **Ethereum** — `0x` plus 40 hex characters; EIP-55 checksum verified
  when the address is mixed-case (all one case reports
  `checksum: "not_present"`).
- **Solana** — base58 decoding to exactly 32 bytes. Solana addresses
  carry no checksum, so typos are not detectable; the result says so.
- **Bitcoin** — bech32 (segwit v0), bech32m (taproot v1), and
  base58check (P2PKH/P2SH, mainnet and testnet version bytes).

Pass the network explicitly when you know it. Auto-detection of ambiguous
base58 shapes is a convenience, not a guarantee of which chain an address
belongs to.

### 3. Pre-sign flags

`presign_flags` / `presignFlags` takes declared fields only — recipient,
amount, balance, allowance, spender, method name, whether contract data
is present and whether it was decoded, chain ids, and similar. Raw
calldata is deliberately not accepted; declare `data_present` /
`method_decoded` instead. Flags include unlimited approvals,
approval-for-all, blind signing, zero-address and invalid recipients,
chain-id mismatch, amount over balance or over your own large-amount
threshold, unverified contracts, and first sends to a new recipient.

The verdict is `block`, `review`, or `no_flags_found`. It is **never**
"safe".

### 4. Encrypted backup plan (ML-KEM envelope pattern)

`backup_plan` / `backupPlan` returns a plan, not an encryption: generate
the ML-KEM keypair inside your own wallet environment with an audited
implementation, encapsulate, derive a key with HKDF, encrypt the backup
payload locally with an AEAD cipher, keep the decapsulation key separate
from every ciphertext copy, spread copies across location categories, and
test a full restore on a schedule. The function warns about single
copies, shared locations, and rare restore tests. Locations are category
labels ("home safe", "bank box"), never addresses and never secrets.

## Honest limits

- **This is not a security audit.** It does not audit your wallet, your
  device, a contract, or a transaction. It checks declared fields against
  a short list of known-bad patterns.
- **No flags found is not a safety claim.** A transaction can pass every
  flag here and still be a scam, a drainer, or simply the wrong recipient.
- **A valid address proves almost nothing.** Format and checksum checks
  catch typos. They do not show who owns an address or whether sending
  there is wise. Solana addresses have no checksum at all.
- **The checklist is self-reported.** It scores what you tell it. It
  cannot see your device, your backups, or your approvals.
- **The backup plan encrypts nothing.** It does not implement ML-KEM.
  Use an audited implementation in your own environment, and test the
  restore — an untested backup is a hope, not a backup.
- **Secret-shape refusal is heuristic.** It refuses common shapes
  (including, deliberately, bare 64-character hex, which also matches a
  transaction hash — this library needs neither). It cannot catch every
  encoding of a secret. The real rule is simpler: never enter a seed
  phrase or private key into any tool, including this one.
- **Zero vulnerabilities is pursued, never claimed.** This code is small
  and dependency-free so it can be read in full, and it ships with tests
  including adversarial refusal tests. That is a practice, not a proof.
  Read it before you trust it, and report what you find (see
  SECURITY.md).

## Usage

Python (3.9+, standard library only):

```python
import sys
sys.path.insert(0, "python")  # or install the package

from wallet_checklist import (
    score_checklist, verify_address, presign_flags, backup_plan)

print(score_checklist({"offline_backup_exists": True,
                       "device_lock_enabled": "unknown"}))
print(verify_address("0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"))
print(presign_flags({"to": "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe",
                     "method": "approve", "allowance": "unlimited"}))
print(backup_plan(copies=3,
                  locations=["home safe", "bank box", "family"]))
```

JavaScript (ES module, no dependencies, browser or Node):

```js
import { scoreChecklist, verifyAddress, presignFlags, backupPlan }
  from "./js/wallet-checklist.js";

console.log(scoreChecklist({ offline_backup_exists: true }));
console.log(verifyAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"));
console.log(presignFlags({ to: "11111111111111111111111111111111",
                           recipientIsNew: true }));
console.log(backupPlan({ copies: 2, locations: ["home safe", "bank box"] }));
```

The two implementations mirror each other: same checklist ids, same flag
codes, same refusal shapes. Python field names are `snake_case`; the JS
API accepts `camelCase` (and the `snake_case` spellings for transaction
fields).

## Tests

```sh
python3 -m unittest discover -s python/tests -v
node --test js/wallet-checklist.test.mjs
```

Tests cover EIP-55, bech32/bech32m, and base58check vectors, checklist
scoring, every flag family, backup-plan warnings, and adversarial inputs
(seed-phrase, hex-key, WIF, extended-key, PEM, and raw-keypair shapes are
built programmatically in the tests so no secret-shaped literal sits in
this repository).

## Provenance and scope

Extracted 2026-12-11 from the client-side wallet-security checklist
pattern of the owner's non-custodial wallet work. No server code, no
credentials, and no key material are included; there is nothing here that
can hold or move funds. `PROVENANCE.json` records SHA3-512 hashes of the
files in this repository so any copy can be checked against the original
extraction.

## License

Apache License 2.0 — see `LICENSE`. The license covers this code.
Trademarks and project names are not licensed; see `NOTICE`.
