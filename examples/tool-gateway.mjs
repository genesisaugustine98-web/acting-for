#!/usr/bin/env node
// Mandate point-of-action gateway example.
//
// A tiny HTTP gateway that checks an agent's concrete tool call against a signed
// mandate before allowing it: scope, dates, revocation, scope.limits counters,
// request expiry, single-use nonces and (optionally) a partner action permit.
//
// This is an example, not a hosted service. State is in memory. Run it behind
// your own authentication; it does not identify callers beyond the mandate key.
//
// Demo (uses the published case record at its snapshot time, so it is repeatable):
//   node examples/tool-gateway.mjs --bundle evidence/mandate-case-bundle.json --port 8787
//   curl -s localhost:8787/action -H 'content-type: application/json' \
//     -d '{"action":"submit_eval_rows","site":"https://devnode.telegraphprotocol.com","usage":{"calls":1}}'
//
// Or with your own mandate: --mandate my-mandate.json [--revocations revocations.json --require-fresh]

import { readFile } from "node:fs/promises";
import http from "node:http";
import { pathToFileURL } from "node:url";
import { authorizeRequest } from "../js/authority.js";
import { verifyPermit } from "../js/mandate.js";

const MAX_BODY = 32 * 1024;

export function createGateway(options = {}) {
  const mandate = options.mandate;
  const ledger = { used: {} };
  const seenNonces = new Set(Array.isArray(options.seenNonces) ? options.seenNonces : []);
  const revoked = new Set(Array.isArray(options.revoked) ? options.revoked : []);
  const now = options.now || (() => new Date());
  const expectedPrincipalFingerprint = options.expectedPrincipalFingerprint;
  const expectedMandateHash = options.expectedMandateHash;

  async function handle(req) {
    const request = req && typeof req === "object" ? req : {};
    const baseOptions = {
      now: now(),
      revoked: [...revoked],
      ledger,
      seenNonces: [...seenNonces],
      expectedPrincipalFingerprint,
      expectedMandateHash,
    };
    if (options.revocationList !== undefined) baseOptions.revocationList = options.revocationList;
    if (options.requireFreshRevocations) baseOptions.requireFreshRevocations = true;

    const result = await authorizeRequest(mandate, request, baseOptions);
    const reasons = [...result.reasons];

    if (result.allowed && request.permit !== undefined) {
      const permitCheck = await verifyPermit(request.permit, {
        now: now(),
        request: {
          action: request.action,
          site: request.site,
          args: request.args === undefined ? null : request.args,
          nonce: request.nonce,
          expiresAt: request.expiresAt,
        },
        mandateHash: result.mandateHash,
        mandateId: result.mandateId,
        seenNonces: [...seenNonces],
        expectedPartnerFingerprint: options.expectedPartnerFingerprint,
      });
      if (!permitCheck.valid) {
        reasons.push(...permitCheck.reasons.map((r) => `Permit: ${r}`));
        result.allowed = false;
      }
    }

    if (!result.allowed) {
      // Do not mutate the ledger or consume nonces on a denied request.
      return {
        status: 403,
        body: {
          allowed: false,
          reasons,
          checks: result.checks,
          anchor: result.anchor,
          mandateId: result.mandateId,
          requestDigest: result.requestDigest,
        },
      };
    }

    if (request.usage && typeof request.usage === "object") {
      for (const [key, count] of Object.entries(request.usage)) {
        ledger.used[key] = Number(ledger.used[key] || 0) + Number(count);
      }
    }
    if (typeof request.nonce === "string" && request.nonce) seenNonces.add(request.nonce);
    return {
      status: 200,
      body: {
        allowed: true,
        reasons: [],
        checks: result.checks,
        anchor: result.anchor,
        mandateId: result.mandateId,
        mandateHash: result.mandateHash,
        requestDigest: result.requestDigest,
        used: { ...ledger.used },
      },
    };
  }

  function server() {
    return http.createServer(async (req, res) => {
      const send = (status, body) => {
        const text = JSON.stringify(body);
        res.writeHead(status, {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store",
          "x-content-type-options": "nosniff",
        });
        res.end(text);
      };
      if (req.method === "GET" && req.url === "/health") {
        send(200, { ok: true, mandateId: mandate?.id || null, used: { ...ledger.used }, seenNonces: seenNonces.size });
        return;
      }
      if (req.method !== "POST" || req.url !== "/action") {
        send(404, { error: "POST /action or GET /health" });
        return;
      }
      let size = 0;
      const chunks = [];
      for await (const chunk of req) {
        size += chunk.length;
        if (size > MAX_BODY) {
          send(413, { error: "Request body too large." });
          return;
        }
        chunks.push(chunk);
      }
      let parsed;
      try {
        parsed = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
      } catch {
        send(400, { error: "Body must be JSON." });
        return;
      }
      const out = await handle(parsed);
      send(out.status, out.body);
    });
  }

  return { handle, server, ledger, seenNonces };
}

async function main(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i].startsWith("--")) args[argv[i].slice(2)] = argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[++i] : true;
  }
  let mandate;
  let expectedMandateHash;
  let options = {};
  if (args.bundle) {
    const bundle = JSON.parse(await readFile(args.bundle, "utf8"));
    mandate = bundle.case.mandate;
    expectedMandateHash = bundle.casePins?.mandateHash;
    options = {
      now: () => new Date(bundle.verifyAt || bundle.generatedAt),
      expectedPrincipalFingerprint: bundle.casePins?.principalFingerprint,
      expectedMandateHash,
    };
  } else if (args.mandate) {
    const raw = JSON.parse(await readFile(args.mandate, "utf8"));
    mandate = raw.mandate || raw;
    if (args.revocations) options.revocationList = JSON.parse(await readFile(args.revocations, "utf8"));
    if (args["require-fresh"]) options.requireFreshRevocations = true;
    if (args.issuer) options.expectedRevocationIssuerFingerprint = args.issuer;
  } else {
    console.error("Give --bundle evidence/mandate-case-bundle.json or --mandate mandate.json");
    return 2;
  }
  const gateway = createGateway({ mandate, ...options });
  const port = Number(args.port || 8787);
  const host = args.host || "127.0.0.1";
  const s = gateway.server();
  await new Promise((resolve) => s.listen(port, host, resolve));
  console.log(`Mandate gateway listening on http://${host}:${port}`);
  console.log(`Mandate: ${mandate.id}`);
  return 0;
}

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(error?.message || error);
    process.exit(1);
  });
}
