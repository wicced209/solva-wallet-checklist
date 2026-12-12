# Security Policy

## The first rule

Never send a seed phrase, private key, password, or any secret material
in a security report — or anywhere else. This library refuses secret
material by design, and no maintainer of it will ever ask you for yours.
A report never needs real keys: describe the shape of the input (for
example, "a 24-word phrase was accepted") using made-up values.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through the hosting
platform's private vulnerability reporting / security advisory feature
for this repository, rather than in a public issue, so a fix can land
before details are public. Include:

- what you observed and why you believe it is a vulnerability,
- the smallest reproduction you can make, with fake values only,
- the version or commit you tested, and your Python or Node version.

You should expect an acknowledgement and, where the report holds up, a
fix and a note in the release history. Please give a reasonable window
for a fix before public disclosure.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Scope

In scope: the Python package under `python/`, the JavaScript module
under `js/`, and the claims made in `README.md`. A bypass of the
secret-material refusal, a checksum verification that accepts a bad
checksum, or a flag that fails to fire on its documented pattern are all
in-scope findings.

Out of scope: the security of any wallet, device, contract, or
transaction you check with this library. It is a checklist and flagging
aid, not an audit, and a `no_flags_found` verdict is never a claim that
signing is safe. Zero vulnerabilities is pursued through small,
dependency-free, fully readable code and adversarial tests; it is never
claimed.
