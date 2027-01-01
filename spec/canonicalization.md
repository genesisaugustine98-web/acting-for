# Mandate v1 canonicalisation and trust anchors

This document is enough to reimplement the checks in another language. `js/mandate.js` is the reference implementation and `vectors/mandate-v1.json` is the executable test suite.

## Canonical JSON

Signatures and hashes cover `canonical(value)` encoded as UTF-8:

1. `null` is `null`.
2. Booleans are `true` / `false`.
3. Strings use standard JSON string escapes; non-ASCII characters stay as UTF-8 text (do not `\u`-escape them).
4. Numbers use ECMAScript `Number.prototype.toString` (for example `5`, `0.5`, `-2`). Avoid non-integer values in signed documents; banks and amounts should use integers in the smallest unit or decimal strings.
5. Arrays keep their order and are comma-separated with no spaces.
6. Object keys are sorted by UTF-16 code units (JavaScript `.sort()`), serialized with quotes, and separated by commas with no spaces.
7. Properties whose value is `undefined` are omitted. (JSON input has no `undefined`.)

No trailing newline, no whitespace between tokens. Two documents that canonicalise to the same text have the same signature and hash.

Examples are in `vectors/mandate-v1.json` under `canonical-*`.

## Keys, signatures and fingerprints

- Keys are ECDSA P-256 (WebCrypto `ECDSA` with `SHA-256`) as public JWK `{kty:"EC", crv:"P-256", x, y}`.
- WebCrypto ECDSA signatures are the raw 64-byte `r||s` form, base64url without padding. This is **not** ASN.1 DER (convert if your library emits DER) and uses **SHA-256**, not SHA-512.
- The signature of a document is `sign(canonical(unsigned))`, where `unsigned` is the document with its `signature` field removed. Mandates additionally exclude nothing else; permits exclude `signature` **and** `partnerKey`; acks exclude `signature` **and** `partnerKey`.
- Key fingerprint: lowercase hex SHA-256 of `canonical({crv, kty, x, y})`.
- Mandate hash: lowercase hex SHA-256 of `canonical(mandate)` **including** its `signature` field.
- Receipt hash: lowercase hex SHA-256 of `canonical(receipt)` with the `hash` field removed.

## Trust anchors (what makes a valid signature meaningful)

A signature proves only that whoever holds the private key signed the document. The verifier decides whether that key means anything:

| Anchor | Meaning | Result |
| --- | --- | --- |
| `pinned` | The caller supplied at least one expected principal fingerprint or expected mandate hash and it matched. | strongest |
| `embedded` | No expected key/hash was supplied; the key was read from the document itself. | self-asserted |
| `mismatch` | An expected key/hash was supplied and did not match. | invalid |

A self-consistent forgery with a fresh key verifies as `embedded`; that is not an endorsement. Pin the principal fingerprint and/or mandate hash for anything that matters, or pin the partner key for acks/permits. For delegated chains, pin the **root** principal and/or root mandate hash; each child is then checked against its parent's agent key and hash.

## Order of checks (verifier contract)

1. Input size cap (100,000 characters of JSON text) and JSON parsing.
2. Structure and field types.
3. Signature with the expected signer key (principal for a root mandate or ack partner; parent agent key for a delegated mandate).
4. Dates: `notBefore`/`issuedAt` and `expires`.
5. Revocation: caller-supplied ids, and when supplied a signed revocation list. With `requireFreshRevocations`, a missing, expired or stale list fails closed.
6. Scope: request `action` must be listed verbatim; request `site` must match a listed site origin (scheme + host + optional non-default port).
7. Optional checks: instructions hash match/mismatch/not supplied; expected key/hash pins.
8. Delegation (chains only): parent link hash, principal invariance, agent key signature, strict scope/limit attenuation, time narrowing, no repeated agent, bounded depth, revocation cascades to children.
9. Point of action (`js/authority.js`): concrete `scope.limits` counters, amounts, allowed methods, request expiry and single-use nonces.

## Scope limits vocabulary

`scope.limits` is an open object. The reference point-of-action helper understands:

- `maxWrites` with request `usage.writes`
- `maxCalls` with request `usage.calls`
- any `max<X>` limit with request `usage.<x>` (for example `maxPayments` + `usage.payments`)
- `maxAmount` with request `amount` (require the limit to exist; absence denies)
- `allowedMethods` with request `method`

Unknown limits are never interpreted as permission. Delegation requires the child's limits to be a subset of the parent's on every key present in either object: no new keys, numeric values `<=` parent, boolean values only narrowing `true` to `false`, string values equal, arrays subsets, objects recursively narrowed.

## Revocation lists

`{type:"acting-for/revocations", version:1, issuer:{label,key,keyFingerprint?}, issuedAt, expiresAt, entries:[{id, revokedAt, reason?}], signature}`. The signature is by the issuer key. Pin `issuer.keyFingerprint` where possible; `verifyRevocationList` reports `fresh` as `now` within `[issuedAt, expiresAt]`, and `requireFresh` turns not-fresh into invalid. A revoked ancestor invalidates every descendant.

## What this cannot do

- It cannot stop a holder of the principal's private key from signing anything. Keep keys in the browser and never export them.
- A local revocation list is only as current as the verifier's copy. Without a fresh signed list or an online status source, a verifier cannot know about a revocation it has not seen.
- `embedded` anchors are not proof of identity.
- Timestamps depend on the verifier's clock.
