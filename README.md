# Mandate

A signed mandate and a checkable receipt, for agents that work for people.

A website's assistant can work for you at another site. Today the other site gets a consent card and a name. Mandate gives both sides a signed answer: **who authorises the agent, what it may do, and what it did.**

Technical names keep the original `acting_for` / `acting-for` identifiers for compatibility: the network name, the `acting-for/mandate` format, the repo and page path, and the proxy URL do not change.

Live site: <https://genesisaugustine98-web.github.io/acting-for/>

## Who built this

Mandate was built by **Genesis Koodanga Augustine**, founder of **Genesis Universal Solutions**, from Zing LGA, Taraba State, Nigeria.

- GitHub: <https://github.com/genesisaugustine98-web>
- LinkedIn: <https://www.linkedin.com/in/genesis-augustine-5057b5439>
- Blog: <https://agkoodanga.wordpress.com>
- Other project: <https://13-50-108-254.sslip.io/>
- Email: <genessaugustin98@gmail.com>
- Phone and WhatsApp: +234 912 435 2286 (<https://wa.me/2349124352286>)

The build record is public in this repo's commit history and in the evidence pack below.

## Name and technical identifiers

The product and brand are **Mandate**. The repository path, GitHub Pages path, network id, document types (`acting-for/mandate`), tool names and proxy worker name keep the older `acting-for` / `acting_for` identifiers so existing links, signatures, partner calls and deployments keep working. The historical signed case record also keeps its original title as evidence. Those are compatibility identifiers, not the product name.

## Brand assets

- `brand/mandate-logo.svg` and `brand/mandate-logo-1024.png` — the square Mandate lockup used as the Devpost thumbnail.
- `brand/mandate-mark.svg` and `favicon.svg` — the rounded M-and-seal tile used in the site header and favicon.

## What you can do here

- **Check a mandate.** Paste one, or pick a sample (valid, expired, tampered, delegated, delegated-widened, instruction-bound, instruction-drift, or the real case). Code checks the ECDSA P-256 signature, the dates, the scope, the revocation list, trust anchors, delegation attenuation and instruction drift. Try to forge the real case with the page buttons. The model only explains; it never decides validity.
- **Enforce at the point of action.** `js/authority.js` and `examples/tool-gateway.mjs` check one concrete request against the mandate's scope and `scope.limits` (writes, calls, payments, amount, methods), request expiry and single-use nonces.
- **See the real case.** Koodanga Research gave its Telegraph submit agent a scoped authority: submit and withdraw rows for three intents at one site, 33 batches, no payments. The public evidence pack holds the record: **8,009 stored rows, 33 batch receipts**, and a live node snapshot (accepted count grows as the node's material check runs; the case file shows the snapshot time and counts). Verify all 33 receipt hashes in the browser.
- **Issue a mandate.** Make a signed permission slip for an agent in your browser. The private key is made in the browser and never leaves it.
- **Ask the assistant.** The site is an open agentic website: an `acting_for` network with a guide agent and a `receipt_clerk`, five page actions, and a partner desk on a second origin.
- **See the two-sided case.** The **Koodanga Counterparty Desk** (`partner/`) checks the same mandate with its own code and signs an acknowledgement (a countersign) with its own key. Its page is on GitHub Pages; its callable network file and shared read come from a second origin (jsDelivr).

## Model key choice

- **No key needed by default.** The page chats through a small Cloudflare Worker proxy (`proxy/`) that holds a free Groq key as a server secret. The proxy allows only `openai/gpt-oss-120b`, caps output at 768 tokens, caps input at 24 text-only messages / 30,000 characters plus 30,000 characters of tool schema, allows one origin, forces low reasoning effort, and limits calls (20 a minute per visitor, 150 a minute overall). These limits are best-effort: the origin header is not authentication, and rate counts live in Workers memory, not a durable store. If the free allowance runs out, add your own key.
- **Your own key still works.** In ⚙ AI model settings, paste your own key (Groq, Google AI Studio, OpenRouter, Otari and others). The runtime then calls that provider directly, and the proxy is not used for the chat.
- No key is written in any public file. The proxy URL is `https://acting-for-llm-proxy.koodangacore.workers.dev/v1`.

## The real case: honest limits

- The case mandate `AF-2027-01-01-001` was signed on 1 Jan 2027 and is valid to 31 Jan 2027. The receipts are the agent's real batch uploads from 31 Dec – 1 Jan, as recorded in the evidence pack. The accepted count in the case file is a live snapshot and grows as the node's material check runs.
- **The Telegraph node did not co-sign.** Its records are the agent's own submission records.
- The case totals are a live snapshot of the node's records at `snapshotAt` in `data/case.json` (accepted = eligible + admitted). The public evidence pack shows the last snapshot published to it, so its README counts can be older. The 33 upload responses and row files that the receipts hash match the public pack.
- The partner countersign demo is our own desk, not a Telegraph signature. Its key is a browser-local key, not a registered partner identity.
- A self-signed key is a key identity, not a legal identity. A valid mandate shows that a key holder authorised a scope; it does not prove who holds that key in the real world. For the real case, the site and the desk also pin the case principal's key fingerprint and the mandate hash, so a swapped case file fails.
- Revocation here is kept in this browser. A full deployment would publish a signed revocation list; `verifyRevocationList` checks such a list and fails closed when freshness is required. The real case's one-time principal key is gone, so its revocation cannot be re-signed by that principal.

## Format

- `acting-for/mandate` v1: id, issuedAt, notBefore, expires, principal (label + P-256 public key), agent (label, origin, network), scope (actions, sites, limits), nonce, signature.
- `acting-for/receipt` v1: seq, mandateId, mandateHash, action, site, batchId, intent, artifact, artifactHash, responseHash, counts, prev, hash. The 33 receipts in `data/case.json` form a hash chain rooted at the published root.
- `acting-for/ack` v1: mandateId, mandateHash, verdict, checks, at, partner (label, keyFingerprint), partnerKey, signature.
- `acting-for/permit` v1: mandateId, mandateHash, request {action, site, argsHash, nonce, expiresAt, digest}, issuedAt, partner, partnerKey, signature. Binds a partner countersignature to one exact action.
- `acting-for/revocations` v1: issuer (label, key, keyFingerprint), issuedAt, expiresAt, entries [{id, revokedAt, reason?}], signature.
- Optional mandate fields: `agent.key` (delegation signer), `parent` {id, hash}, `instructionsHash` (SHA-256 of the agent's instructions).

`js/mandate.js` is one dependency-free WebCrypto module: sign/verify mandates, verify delegated chains with strict attenuation, sign/verify acknowledgements, permits and signed revocation lists, check instruction drift, hash and verify receipt chains. `js/authority.js` adds deterministic point-of-action limits.

## Proof artifacts

- `SECURITY.md`: claims matrix (each claim mapped to code and vector/test) and deliberate limits.
- `spec/canonicalization.md`: enough detail to reimplement canonical JSON, ECDSA P-256 (raw 64-byte signatures, SHA-256), hashes, trust anchors, delegation and revocation.
- `vectors/mandate-v1.json`: 53 conformance vectors covering valid, tampered, expired, not-yet-valid, wrong scope, swapped-key forgery with and without pins, delegation widening/wrong signer/principal swap/repeat agent/depth/revocation cascade, acks, permits, revocation list freshness, instruction binding, authorization limits and canonicalisation.
- `schemas/`: JSON Schema files for mandates, acks, receipts, permits and revocation lists.
- `evidence/`: portable bundle of the real case, pins, samples and vectors, with `SHA-256SUMS`.
- `js/extra-samples.js`: generated additive samples (original three remain unchanged).
- `examples/tool-gateway.mjs`: point-of-action HTTP gateway example.

Verify offline (no network, no model):

```shell
node tools/verify.mjs
node tools/verify.mjs --bundle evidence/mandate-case-bundle.json
node examples/tool-gateway.mjs --bundle evidence/mandate-case-bundle.json --port 8787
```

Regenerate the additive samples, vectors and bundle: `node tools/make-extras.mjs` (it never touches the real case or the three original samples).

## Run locally

```shell
node /path/to/agentify-website/scripts/serve_site.mjs . --host 127.0.0.1 --port 8080
node --test "tests/*.test.mjs"
```

The tests use the real runtime and page code with a scripted model. They call no LLM provider and no network.

## Call or copy

- Network URL: `https://genesisaugustine98-web.github.io/acting-for/acting_for`
- Partner page: `https://genesisaugustine98-web.github.io/acting-for/partner/`
- Partner desk network: `https://cdn.jsdelivr.net/gh/genesisaugustine98-web/acting-for@main/partner/counterparty_desk`
- Shared partner read: `counterparty_check` with `{"case": true}` or `{"mandate": "<JSON>"}`; returns `{ ok, verdict, reasons, checks, mandateId, partner, ack }`.

Evidence pack: <https://github.com/genesisaugustine98-web/telegraph-s2p2-eval-material>

## License

MIT for this site's code. The browser runtime in `runtime/` and `partner/runtime/` keeps its own Apache-2.0 `LICENSE.txt`.
