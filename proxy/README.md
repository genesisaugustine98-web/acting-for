# Acting For model proxy (Cloudflare Worker)

The site is static, so it cannot hold a key. This Worker holds the site's provider key
(`GROQ_API_KEY`, a Cloudflare secret) and pays for visitors who do not add their own
key. Visitors who add their own key in the AI model settings go directly to Groq with
their key and never touch this proxy.

## Deploy

Needs a free Cloudflare account and an API token with the "Edit Cloudflare Workers"
permission, plus the account ID.

```shell
cd proxy
CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ACCOUNT_ID=... npx wrangler deploy
CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ACCOUNT_ID=... npx wrangler secret put GROQ_API_KEY
```

`wrangler deploy` prints the Worker URL, `https://acting-for-llm-proxy.<subdomain>.workers.dev`.
Then set the site's `llm_router` in both `agent-manifest.json` files:

```json
"llm_router": {
  "base_url": "https://acting-for-llm-proxy.<subdomain>.workers.dev/v1",
  "publisher_funded": true,
  "mock": false,
  "byok_router": "https://api.groq.com/openai/v1"
}
```

`base_url` and `byok_router` must be different URLs. Rebuild both networks with
`build_network.mjs` and push.

## What it does

- `POST /v1/chat/completions`: OpenAI chat format, streamed back unchanged. Only the
  model `openai/gpt-oss-120b` is allowed.
- `GET /v1/models`: lists that one model.
- Adds `Authorization: Bearer <GROQ_API_KEY>` on the server. It ignores any
  `Authorization` header from the browser.
- CORS allows the GitHub Pages site and local test ports.
- Caps `max_tokens` at 1024 and the body at 256 KB. Defaults `reasoning_effort` to `low` when missing or invalid so hidden reasoning does not use up the answer budget.
- Best-effort limit per IP (20 a minute) and global (200 a minute). Over the limit it
  answers 429 in plain text: "This site's free model allowance is used up for now. Add
  your own key in the AI model settings to keep going."

The limit is in memory in the Worker, not in a durable store. The free provider key's
own limits and Cloudflare's daily request cap are the hard ceiling.

## Test it

```shell
curl -sS -X POST "https://acting-for-llm-proxy.<subdomain>.workers.dev/v1/chat/completions" \
  -H "Content-Type: application/json" \
  -d '{"model":"openai/gpt-oss-120b","messages":[{"role":"user","content":"Reply with one word: ok"}],"max_tokens":10}'
```

No `Authorization` header is sent to the proxy. The reply must be a normal Groq chat
completion.
