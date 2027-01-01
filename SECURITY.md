# Mandate security claims and limits

Mandate is a small, offline-verifiable authorisation record. This file states exactly what is and is not proven, so reviewers can check the claim they care about. Each claim names the code and the test or vector that exercises it.

## Claims matrix

| Claim | Where it is enforced | Evidence |
| --- | --- | --- |
| A mandate cannot be edited after signing without a signature failure | ECDSA P-256 over canonical JSON, `verifyMandate` (`js/mandate.js`) | `tests/mandate.test.mjs`, vector `mandate-tampered` |
| The published real case is not a self-consistent forgery | Site pins the principal fingerprint and mandate hash (`CASE_PINS` in `js/app.js`) | vectors `case-swapped-key-unpinned`, `case-swapped-key-pinned`; site check "pinned" |
| A valid signature with an unpinned key is labelled self-asserted, not trusted | `verifyMandate` returns `anchor: "pinned" \| "embedded" \| "mismatch"` | `tests/security.test.mjs`, vector `case-swapped-key-unpinned` |
| Expired and not-yet-valid mandates fail | `notBefore` / `expires` checks | vectors `mandate-expired`, `mandate-not-yet-valid` |
| Actions and sites outside scope fail | `verifyMandate` request check | vectors `mandate-wrong-action`, `mandate-wrong-site` |
| Concrete limits (writes, calls, payments, amount, methods) can be enforced at the point of action | `authorizeRequest` (`js/authority.js`), used by `examples/tool-gateway.mjs` | vectors `authorize-*`, `tests/features.test.mjs` |
| A delegated agent cannot widen scope, change principal, extend time, reuse an agent or sign with the wrong key | `verifyMandateChain`, `attenuationReasons` | vectors `delegation-*` |
| Revoking a parent invalidates delegated children | `verifyMandateChain` revocation cascade | vector `delegation-ancestor-revoked` |
| A stale, missing or tampered revocation list fails closed when freshness is required | `verifyRevocationList` + `requireFreshRevocations` | vectors `revocations-*`, `revocations-stale-list-blocks-mandate` |
| A partner countersignature is bound to one exact mandate | `verifyAck` mandate id/hash checks | vectors `ack-*` |
| A partner permit is bound to one exact action: action, site, argument hash, nonce, expiry and mandate | `issuePermit` / `verifyPermit` | vectors `permit-*` |
| Replaying a permit nonce is detectable | `verifyPermit` `seenNonces` | vector `permit-replayed` |
| A receipt chain cannot be reordered, deleted or edited without detection | hash links in `verifyReceiptChain` | vectors `receipts-*` |
| Agent instructions are bound to the mandate when a hash is included | `instructionsHash` + `verifyMandate` drift result | vectors `instructions-*`, samples `instructions` / `instructions-drift` |
| The browser page restricts scripts, styles, connections, frames, objects, base and form targets, and sends only the origin as referrer to other origins | Meta CSP `default-src 'self'`, `script-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'self'`, restricted `connect-src` / `frame-src`; `referrer: strict-origin-when-cross-origin` in `index.html` / `partner/index.html`. A meta CSP cannot set `frame-ancestors`; a host that needs clickjacking protection must send that header. | `tests/security.test.mjs`, live response probe |
| The optional proxy only accepts allow-listed input fields, caps size, requires an allowed Origin and does not retain issued private keys | `proxy/worker.mjs` | `tests/security.test.mjs`, audit notes |
| A model response can never change a verdict | UI renders deterministic verifier output; model text is explanation only | `tests/agentified.test.mjs` |

## Deliberate limits

- **Key custody is browser-local.** Anyone who can run code in the principal's origin or read their browser storage while the key exists can sign as them. Mandate is not hardware-backed.
- **Revocation is not global.** The browser's local revocation list is advisory. Trustworthy revocation needs a fresh signed list from a pinned issuer, or an online status service. The historical real case has a one-time key that no longer exists, so its revocation cannot be signed by that principal; do not present a locally forged list as authoritative.
- **Time is local.** `notBefore` / `expires` trust the verifier's clock.
- **No identity proof.** A label and key fingerprint identify a key, not a legal person. Pinning is the trust decision.
- **No prompt-injection guarantee.** Mandate limits what a gateway lets an agent do; it does not make the model ignore malicious text. `instructionsHash` detects changed instructions only when the verifier supplies the instructions.
- **Demo samples use throwaway keys** (including private keys that may appear in repository history to make browser demos deterministic). Never treat sample keys as secrets or as real principals. The real case's private key is not in the repository.
- **The proxy is optional** and needed only for live model calls. All verification works offline.

## Out of scope (for this build)

Transparency logs, hardware attestation, post-quantum signatures, hosted gateways for third-party OAuth/A2A/MCP traffic, payments, CAPTCHA, blockchains and reputation scores are not implemented and are not claimed.

## Reporting

Open a private security advisory on the repository, or contact the maintainer through the Devpost submission. Please include the document and the steps; do not include real keys.
