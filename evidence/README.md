# Mandate evidence bundle

Offline copies for checking the real case and the format without trusting the website.

- `mandate-case-bundle.json`: case record, pins, samples and 53 conformance vectors.
- `SHA-256SUMS`: hashes of the bundle and published data files.
- `../vectors/mandate-v1.json`: the vectors on their own.
- `../schemas/`: JSON Schema files for mandates, acknowledgements, receipts, permits and revocation lists.

Verify from the repo root:

```shell
node tools/verify.mjs
node tools/verify.mjs --bundle evidence/mandate-case-bundle.json
```

The bundle is checked at the case snapshot time (`2027-01-01T11:04:49Z`), so the historical validity of the case does not depend on today's date.
