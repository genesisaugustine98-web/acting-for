// Acting For model proxy for Cloudflare Workers.
//
// The site is static, so it cannot hold a provider key. This Worker holds the key as
// a Cloudflare secret (GROQ_API_KEY), adds it on the server, and forwards the call to
// Groq. A browser never sends a key here, and the Worker never forwards a browser's
// Authorization header.
//
// Routes:
//   POST /v1/chat/completions  - OpenAI chat format, streamed back unchanged
//   GET  /v1/models            - the one model this proxy allows
//   OPTIONS *                  - CORS preflight
//
// Limits: one model, a max_tokens cap, a body size cap, and a best-effort per-IP and
// global rate limit per minute. There is no durable store; the free key's own limits
// and Cloudflare's daily request cap are the hard ceiling.

const ALLOWED_ORIGINS = new Set([
  "https://genesisaugustine98-web.github.io",
  "http://127.0.0.1:8080",
  "http://localhost:8080",
]);
const SITE_ORIGIN = "https://genesisaugustine98-web.github.io";
const MODEL = "openai/gpt-oss-120b";
const UPSTREAM = "https://api.groq.com/openai/v1/chat/completions";
const MAX_BODY_BYTES = 256 * 1024;
const MAX_TOKENS = 1024;
const WINDOW_MS = 60 * 1000;
const PER_IP_PER_MIN = 20;
const GLOBAL_PER_MIN = 200;
const LIMIT_MESSAGE =
  "This site's free model allowance is used up for now. Add your own key in the AI model settings to keep going.";

const ipHits = new Map();
const globalHits = [];

function corsHeaders(request) {
  const origin = request.headers.get("Origin");
  const allowed = origin && ALLOWED_ORIGINS.has(origin) ? origin : SITE_ORIGIN;
  return {
    "Access-Control-Allow-Origin": allowed,
    "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "600",
    Vary: "Origin",
  };
}

function text(status, message, request, extra = {}) {
  return new Response(message, {
    status,
    headers: {
      ...corsHeaders(request),
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      ...extra,
    },
  });
}

function json(status, value, request) {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      ...corsHeaders(request),
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function allowRequest(ip) {
  const now = Date.now();
  while (globalHits.length && globalHits[0] <= now - WINDOW_MS) globalHits.shift();
  if (globalHits.length >= GLOBAL_PER_MIN) return false;

  let list = ipHits.get(ip);
  if (!list) {
    list = [];
    ipHits.set(ip, list);
  }
  while (list.length && list[0] <= now - WINDOW_MS) list.shift();
  if (list.length >= PER_IP_PER_MIN) return false;

  list.push(now);
  globalHits.push(now);
  if (ipHits.size > 5000) {
    for (const [key, times] of ipHits) {
      if (!times.length || times[times.length - 1] <= now - WINDOW_MS) ipHits.delete(key);
    }
  }
  return true;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin");

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }

    if (origin && !ALLOWED_ORIGINS.has(origin)) {
      return text(403, "This proxy serves the Acting For site only.", request);
    }

    if (url.pathname === "/" || url.pathname === "/health") {
      return json(200, { ok: true, service: "acting-for-llm-proxy", model: MODEL }, request);
    }

    if (request.method === "GET" && url.pathname.replace(/\/+$/, "") === "/v1/models") {
      return json(
        200,
        { object: "list", data: [{ id: MODEL, object: "model", owned_by: "groq" }] },
        request,
      );
    }

    if (request.method !== "POST" || url.pathname.replace(/\/+$/, "") !== "/v1/chat/completions") {
      return text(404, "Not found. Use POST /v1/chat/completions.", request);
    }

    if (!env.GROQ_API_KEY) {
      return text(503, "This site's model key is not set.", request);
    }

    if (!allowRequest(request.headers.get("CF-Connecting-IP") || "unknown")) {
      return text(429, LIMIT_MESSAGE, request, { "Retry-After": "60" });
    }

    const length = Number(request.headers.get("Content-Length") || 0);
    if (length > MAX_BODY_BYTES) {
      return text(413, "The request is too large.", request);
    }

    let body;
    try {
      const raw = await request.text();
      if (raw.length > MAX_BODY_BYTES) return text(413, "The request is too large.", request);
      body = JSON.parse(raw);
    } catch {
      return text(400, "The request body is not valid JSON.", request);
    }

    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return text(400, "The request body must be a JSON object.", request);
    }
    if (body.model !== MODEL) {
      return text(400, `This proxy allows only the model ${MODEL}.`, request);
    }
    if (!Array.isArray(body.messages) || body.messages.length === 0) {
      return text(400, "The request needs a messages list.", request);
    }

    const capped = { ...body, max_tokens: Math.min(Number(body.max_tokens) || MAX_TOKENS, MAX_TOKENS) };
    if ("max_completion_tokens" in capped) {
      capped.max_completion_tokens = Math.min(Number(capped.max_completion_tokens) || MAX_TOKENS, MAX_TOKENS);
    }
    // gpt-oss spends hidden reasoning tokens out of the same output budget. Without a
    // low default, a 1024-token answer can be cut off with empty content. Callers may
    // still ask for low, medium or high; anything else falls back to low.
    if (!["low", "medium", "high"].includes(capped.reasoning_effort)) {
      capped.reasoning_effort = "low";
    }
    // Never let the browser pick a model or pass its own key upstream.
    delete capped.api_key;

    const headers = {
      "Content-Type": "application/json",
      Accept: body.stream ? "text/event-stream" : "application/json",
      Authorization: `Bearer ${env.GROQ_API_KEY}`,
    };

    let upstream;
    try {
      upstream = await fetch(UPSTREAM, {
        method: "POST",
        headers,
        body: JSON.stringify(capped),
      });
    } catch {
      return text(502, "The model provider did not answer.", request);
    }

    const replyHeaders = {
      ...corsHeaders(request),
      "Content-Type": upstream.headers.get("Content-Type") || "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    };
    return new Response(upstream.body, { status: upstream.status, headers: replyHeaders });
  },
};
