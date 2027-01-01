// Mandate model proxy for Cloudflare Workers.
//
// The site is static, so it cannot hold a provider key. This Worker holds the key as
// a Cloudflare secret (GROQ_API_KEY), adds it on the server, and forwards the call to
// Groq. A browser never sends a key here, and the Worker never forwards a browser's
// Authorization header.
//
// Routes:
//   POST /v1/chat/completions  - OpenAI chat format, streamed back unchanged
//   GET  /v1/models            - the one model this proxy allows
//   GET  /health               - liveness and the allowed model
//   OPTIONS *                  - CORS preflight
//
// Limits: one model, a max_tokens cap, an input budget, a body size cap, an upstream
// timeout, and a best-effort per-IP and global rate limit per minute. There is no
// durable store; the free key's own limits and Cloudflare's daily request cap are the
// hard ceiling. The Origin check keeps other websites from calling this proxy from a
// browser, but it is not authentication: non-browser clients can omit or forge it.

const ALLOWED_ORIGINS = new Set([
  "https://genesisaugustine98-web.github.io",
  "http://127.0.0.1:8080",
  "http://localhost:8080",
]);
const SITE_ORIGIN = "https://genesisaugustine98-web.github.io";
const MODEL = "openai/gpt-oss-120b";
const UPSTREAM = "https://api.groq.com/openai/v1/chat/completions";
const MAX_BODY_BYTES = 128 * 1024;
const MAX_MESSAGES = 24;
const MAX_MESSAGE_CHARS = 30000;
const MAX_TOOLS = 24;
const MAX_TOOLS_CHARS = 30000;
const MAX_TOKENS = 768;
const UPSTREAM_TIMEOUT_MS = 30000;
const WINDOW_MS = 60 * 1000;
const PER_IP_PER_MIN = 20;
const GLOBAL_PER_MIN = 150;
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

function baseHeaders(request, extra = {}) {
  return {
    ...corsHeaders(request),
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    ...extra,
  };
}

function text(status, message, request, extra = {}) {
  return new Response(message, {
    status,
    headers: baseHeaders(request, { "Content-Type": "text/plain; charset=utf-8", ...extra }),
  });
}

function json(status, value, request) {
  return new Response(JSON.stringify(value), {
    status,
    headers: baseHeaders(request, { "Content-Type": "application/json; charset=utf-8" }),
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

/** Keep only the message fields the chat format needs, with text-only content. */
function sanitizeMessages(messages) {
  const out = [];
  for (const message of messages) {
    if (!message || typeof message !== "object" || Array.isArray(message)) return null;
    if (typeof message.role !== "string" || !message.role.trim()) return null;
    const clean = { role: message.role };
    const content = message.content;
    if (typeof content === "string") clean.content = content;
    else if (content === null || content === undefined) clean.content = null;
    else if (Array.isArray(content)) {
      const parts = [];
      for (const part of content) {
        if (typeof part === "string") parts.push({ type: "text", text: part });
        else if (part && typeof part === "object" && part.type === "text" && typeof part.text === "string") {
          parts.push({ type: "text", text: part.text });
        } else return null;
      }
      clean.content = parts;
    } else return null;
    if (typeof message.name === "string") clean.name = message.name;
    if (typeof message.tool_call_id === "string") clean.tool_call_id = message.tool_call_id;
    if (Array.isArray(message.tool_calls)) clean.tool_calls = message.tool_calls;
    out.push(clean);
  }
  return out;
}

/** Build the only body fields this proxy forwards upstream. */
function forwardBody(body, messages) {
  const capped = {
    model: MODEL,
    messages,
    stream: Boolean(body.stream),
    max_tokens: Math.min(Number(body.max_tokens) || MAX_TOKENS, MAX_TOKENS),
    reasoning_effort: "low",
  };
  if ("max_completion_tokens" in body) {
    capped.max_completion_tokens = Math.min(Number(body.max_completion_tokens) || MAX_TOKENS, MAX_TOKENS);
  }
  if (typeof body.temperature === "number" && Number.isFinite(body.temperature)) {
    capped.temperature = Math.min(Math.max(body.temperature, 0), 2);
  }
  if (typeof body.top_p === "number" && Number.isFinite(body.top_p)) {
    capped.top_p = Math.min(Math.max(body.top_p, 0), 1);
  }
  if (typeof body.stop === "string" || Array.isArray(body.stop)) capped.stop = body.stop;
  if (Array.isArray(body.tools)) {
    const tools = body.tools.slice(0, MAX_TOOLS);
    if (JSON.stringify(tools).length <= MAX_TOOLS_CHARS) capped.tools = tools;
  }
  if (typeof body.tool_choice === "string" || (body.tool_choice && typeof body.tool_choice === "object")) {
    capped.tool_choice = body.tool_choice;
  }
  if (typeof body.parallel_tool_calls === "boolean") capped.parallel_tool_calls = body.parallel_tool_calls;
  return capped;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin");
    const originAllowed = Boolean(origin && ALLOWED_ORIGINS.has(origin));

    if (request.method === "OPTIONS") {
      if (!originAllowed) return text(403, "This proxy serves the Mandate site only.", request);
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }

    if (url.pathname === "/" || url.pathname === "/health") {
      return json(200, { ok: true, service: "acting-for-llm-proxy", model: MODEL }, request);
    }

    if (!originAllowed) {
      return text(403, "This proxy serves the Mandate site only.", request);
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
    if (body.messages.length > MAX_MESSAGES) {
      return text(413, `A request may carry at most ${MAX_MESSAGES} messages.`, request);
    }
    const messages = sanitizeMessages(body.messages);
    if (!messages) {
      return text(413, "A message has an unsupported shape or content type.", request);
    }
    if (JSON.stringify(messages).length > MAX_MESSAGE_CHARS) {
      return text(413, "The conversation is too long for the free allowance. Start a new chat or add your own key.", request);
    }
    if (Array.isArray(body.tools) && body.tools.length > MAX_TOOLS) {
      return text(413, `A request may carry at most ${MAX_TOOLS} tools.`, request);
    }

    const capped = forwardBody(body, messages);

    const headers = {
      "Content-Type": "application/json",
      Accept: body.stream ? "text/event-stream" : "application/json",
      Authorization: `Bearer ${env.GROQ_API_KEY}`,
    };

    let upstream;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
    try {
      upstream = await fetch(UPSTREAM, {
        method: "POST",
        headers,
        body: JSON.stringify(capped),
        signal: controller.signal,
      });
    } catch {
      clearTimeout(timer);
      return text(502, "The model provider did not answer.", request);
    }
    clearTimeout(timer);

    const replyHeaders = baseHeaders(request, {
      "Content-Type": upstream.headers.get("Content-Type") || "application/json; charset=utf-8",
    });
    return new Response(upstream.body, { status: upstream.status, headers: replyHeaders });
  },
};
