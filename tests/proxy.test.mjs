// Checks the Mandate model proxy: origin gate, request budget, model lock, field
// allow-list and rate limit. It stubs the upstream fetch and calls no provider.
import assert from "node:assert/strict";
import test from "node:test";
import worker from "../proxy/worker.mjs";

const ORIGIN = "https://genesisaugustine98-web.github.io";
const ENV = { GROQ_API_KEY: "test-key" };

class ProxyTest {
  static async call(body, { origin = ORIGIN, ip = "1.1.1.1", headers = {}, raw = null } = {}) {
    const h = new Headers({ "Content-Type": "application/json", "CF-Connecting-IP": ip, ...headers });
    if (origin !== null) h.set("Origin", origin);
    const request = new Request("https://proxy.example/v1/chat/completions", {
      method: "POST",
      headers: h,
      body: raw ?? JSON.stringify(body),
    });
    const calls = [];
    const original = globalThis.fetch;
    globalThis.fetch = async (url, init) => {
      calls.push({ url, init, body: JSON.parse(init.body) });
      return new Response('{"ok":true}', { status: 200, headers: { "Content-Type": "application/json" } });
    };
    try {
      const response = await worker.fetch(request, ENV);
      return { response, text: await response.text(), calls };
    } finally {
      globalThis.fetch = original;
    }
  }

  static validBody(extra = {}) {
    return {
      model: "openai/gpt-oss-120b",
      messages: [{ role: "user", content: "Hello" }],
      ...extra,
    };
  }

  static async testOriginGate() {
    const noOrigin = await ProxyTest.call(ProxyTest.validBody(), { origin: null, ip: "1.1.1.2" });
    assert.equal(noOrigin.response.status, 403);
    assert.equal(noOrigin.calls.length, 0);

    const evil = await ProxyTest.call(ProxyTest.validBody(), { origin: "https://evil.example", ip: "1.1.1.3" });
    assert.equal(evil.response.status, 403);
    assert.equal(evil.calls.length, 0);

    const preflight = await worker.fetch(
      new Request("https://proxy.example/v1/chat/completions", { method: "OPTIONS", headers: { Origin: ORIGIN } }),
      ENV,
    );
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get("Access-Control-Allow-Origin"), ORIGIN);

    const health = await worker.fetch(new Request("https://proxy.example/health"), ENV);
    assert.equal(health.status, 200);
    assert.equal((await health.json()).model, "openai/gpt-oss-120b");
  }

  static async testModelLockAndAllowList() {
    const badModel = await ProxyTest.call(ProxyTest.validBody({ model: "other-model" }), { ip: "1.1.1.4" });
    assert.equal(badModel.response.status, 400);
    assert.equal(badModel.calls.length, 0);

    const result = await ProxyTest.call(
      ProxyTest.validBody({
        api_key: "attacker-key",
        n: 5,
        max_tokens: 99999,
        max_completion_tokens: 99999,
        reasoning_effort: "high",
        temperature: 99,
        top_p: 9,
        user: "tracking-id",
        tools: [{ type: "function", function: { name: "x" } }],
        tool_choice: "auto",
      }),
      { ip: "1.1.1.5" },
    );
    assert.equal(result.response.status, 200);
    assert.equal(result.calls.length, 1);
    const sent = result.calls[0].body;
    assert.equal(sent.model, "openai/gpt-oss-120b");
    assert.equal(sent.max_tokens, 768);
    assert.equal(sent.max_completion_tokens, 768);
    assert.equal(sent.reasoning_effort, "low");
    assert.equal(sent.temperature, 2);
    assert.equal(sent.top_p, 1);
    assert.equal(sent.api_key, undefined);
    assert.equal(sent.n, undefined);
    assert.equal(sent.user, undefined);
    assert.equal(sent.tools.length, 1);
    assert.equal(result.response.headers.get("Access-Control-Allow-Origin"), ORIGIN);
    assert.equal(result.calls[0].init.headers.Authorization, "Bearer test-key");
  }

  static async testInputBudget() {
    const tooMany = Array.from({ length: 25 }, () => ({ role: "user", content: "hi" }));
    const many = await ProxyTest.call(ProxyTest.validBody({ messages: tooMany }), { ip: "1.1.1.6" });
    assert.equal(many.response.status, 413);

    const long = await ProxyTest.call(
      ProxyTest.validBody({ messages: [{ role: "user", content: "a".repeat(30001) }] }),
      { ip: "1.1.1.7" },
    );
    assert.equal(long.response.status, 413);

    const extra = await ProxyTest.call(
      ProxyTest.validBody({ messages: [{ role: "user", content: "hi", junk: "x".repeat(50000) }] }),
      { ip: "1.1.1.10" },
    );
    assert.equal(extra.response.status, 200);
    assert.equal(extra.calls[0].body.messages[0].junk, undefined);

    const imagePart = await ProxyTest.call(
      ProxyTest.validBody({ messages: [{ role: "user", content: [{ type: "image_url", image_url: { url: "data:..." } }] }] }),
      { ip: "1.1.1.11" },
    );
    assert.equal(imagePart.response.status, 413);

    const bigTools = await ProxyTest.call(
      ProxyTest.validBody({ tools: [{ type: "function", function: { name: "x", description: "d".repeat(31000) } }] }),
      { ip: "1.1.1.12" },
    );
    assert.equal(bigTools.response.status, 200);
    assert.equal(bigTools.calls[0].body.tools, undefined);

    const huge = await ProxyTest.call(ProxyTest.validBody(), { ip: "1.1.1.8", raw: "x".repeat(129 * 1024) });
    assert.equal(huge.response.status, 413);

    const badMessage = await ProxyTest.call(ProxyTest.validBody({ messages: [{ role: "", content: "hi" }] }), { ip: "1.1.1.9" });
    assert.equal(badMessage.response.status, 413);
  }

  static async testRateLimit() {
    let last = null;
    for (let i = 0; i < 21; i += 1) {
      last = await ProxyTest.call(ProxyTest.validBody(), { ip: "9.9.9.9" });
      if (i < 20) assert.equal(last.response.status, 200);
    }
    assert.equal(last.response.status, 429);
    assert.equal(last.response.headers.get("Retry-After"), "60");
  }
}

test("proxy refuses missing and foreign origins", () => ProxyTest.testOriginGate());
test("proxy locks the model and forwards only allowed fields", () => ProxyTest.testModelLockAndAllowList());
test("proxy caps message count, size and body size", () => ProxyTest.testInputBudget());
test("proxy rate-limits one visitor", () => ProxyTest.testRateLimit());
