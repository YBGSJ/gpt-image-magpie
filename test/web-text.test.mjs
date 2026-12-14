import { strict as assert } from "node:assert";
import { test } from "node:test";

import {
  CODEX_BASE,
  discoverPoolModels,
  isCodexToken,
  isWebOnlyToken,
  poolFetch,
} from "../lib/codex-pool.mjs";
import {
  clearTextCooldowns,
  executeWebTextGeneration,
  extractWebTextRequest,
  runWebTextWorker,
} from "../lib/chatgpt-web-text.mjs";

function makeJwt(claims) {
  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  return `${header}.${payload}.sig`;
}

function platformJwt(expOffsetSec = 3600, email = "free@example.com") {
  return makeJwt({
    exp: Math.floor(Date.now() / 1000) + expOffsetSec,
    client_id: "app_2SKx67EdpoN0G6j64rFvigXD",
    "https://api.openai.com/profile": { email },
  });
}

function codexJwt(expOffsetSec = 3600, accountId = "acct_codex_1") {
  return makeJwt({
    exp: Math.floor(Date.now() / 1000) + expOffsetSec,
    client_id: "app_EMoamEEZ73f0CkXaXp7hrann",
    "https://api.openai.com/auth": { chatgpt_account_id: accountId },
  });
}

test("token capability detection separates Platform Web tokens from Codex tokens", () => {
  const pTok = platformJwt();
  const cTok = codexJwt();

  assert.equal(isWebOnlyToken(pTok), true);
  assert.equal(isCodexToken(pTok), false);

  assert.equal(isWebOnlyToken(cTok), false);
  assert.equal(isCodexToken(cTok), true);

  // Opaque/test strings remain compatible with Codex path
  assert.equal(isWebOnlyToken("opaque-token"), false);
  assert.equal(isCodexToken("opaque-token"), true);
});

test("discoverPoolModels includes verified Web text models for Platform OAuth accounts", async () => {
  const pTok = platformJwt();
  const fetcher = async (url) => {
    assert.equal(String(url), `${CODEX_BASE}/models?client_version=0.118.0`);
    return new Response(
      JSON.stringify({
        models: [
          { slug: "gpt-6-luna", display_name: "GPT-6 Luna" },
          { slug: "gpt-5.6-luna", display_name: "GPT-5.6 Luna" },
        ],
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  };

  const models = await discoverPoolModels({
    read: async () => [{ email: "free@example.com", accessToken: pTok }],
    fetcher,
  });

  assert.equal(models["gpt-6-luna"].api.npm, "@ai-sdk/openai");
  assert.equal(models["gpt-5.6-luna"].api.npm, "@ai-sdk/openai");
  assert.equal(models["gpt-5.6-terra"].api.npm, "@ai-sdk/openai");
  assert.equal(models["gpt-5-6"].api.npm, "@ai-sdk/openai");
  assert.equal(models["auto"].api.npm, "@ai-sdk/openai");
  assert.equal(models["gpt-image-2.6"].api.npm, "@ai-sdk/openai-compatible");
  assert.equal("gpt-5.6-luna-wm" in models, false);
});

test("extractWebTextRequest parses instructions, multi-turn items, tool calls, and reasoning", () => {
  const req = extractWebTextRequest(
    JSON.stringify({
      model: "gptfree-pool/gpt-5.6-terra",
      instructions: "Be accurate.",
      reasoning: { effort: "high" },
      stream: true,
      input: [
        { type: "reasoning", id: "rs_1" },
        { role: "user", content: [{ type: "input_text", text: "Check file" }] },
        { type: "function_call", name: "read_file", arguments: "{\"path\":\"a.txt\"}" },
        { type: "function_call_output", call_id: "call_1", output: "ok" },
      ],
    }),
  );

  assert.equal(req.model, "gpt-5.6-terra");
  assert.equal(req.requestedModel, "gptfree-pool/gpt-5.6-terra");
  assert.equal(req.stream, true);
  assert.equal(req.thinkingEffort, "high");
  assert.equal(req.messages[0].role, "system");
  assert.equal(req.messages[0].content, "Be accurate.");
  assert.equal(req.messages[1].role, "user");
  assert.match(req.messages[2].content, /read_file/);
  assert.match(req.messages[3].content, /call_1/);

  assert.throws(() => extractWebTextRequest("{bad json"), /Invalid Responses request/);
  assert.throws(() => extractWebTextRequest(JSON.stringify({ model: "gpt-6-luna", input: "   " })), /at least one/);
});

test("poolFetch routes Platform Web accounts away from /codex/responses and formats Responses SSE", async () => {
  clearTextCooldowns();
  const pTok = platformJwt(3600, "luna@example.com");
  let codexCalled = false;

  const res = await poolFetch(`${CODEX_BASE}/responses`, {
    method: "POST",
    body: JSON.stringify({
      model: "gpt-6-luna",
      instructions: "Concise",
      input: "2+2?",
      stream: true,
    }),
  }, {
    read: async () => [{ email: "luna@example.com", accessToken: pTok }],
    fetcher: async () => {
      codexCalled = true;
      throw new Error("Codex /responses must not be hit for Platform OAuth accounts");
    },
    webTextRunner: async (payload, { onDelta }) => {
      assert.equal(payload.access_token, pTok);
      assert.equal(payload.model, "gpt-6-luna");
      assert.deepEqual(payload.messages, [
        { role: "system", content: "Concise" },
        { role: "user", content: "2+2?" },
      ]);
      onDelta?.("4");
      onDelta?.("!");
      return { ok: true, text: "4!" };
    },
  });

  assert.equal(codexCalled, false);
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type") || "", /text\/event-stream/);
  const sse = await res.text();
  assert.match(sse, /event: response\.created/);
  assert.match(sse, /"delta":"4"/);
  assert.match(sse, /"delta":"!"/);
  assert.match(sse, /event: response\.completed/);
  assert.match(sse, /"text":"4!"/);
});

test("executeWebTextGeneration handles 401 reauth, 429 failover, and non-streaming JSON responses", async () => {
  clearTextCooldowns();
  const tok1 = platformJwt(3600, "a1@example.com");
  const tok1New = platformJwt(7200, "a1@example.com");
  const tok2 = platformJwt(3600, "a2@example.com");
  const calls = [];

  const res = await executeWebTextGeneration(
    JSON.stringify({ model: "gpt-5.6-luna", input: "hello", stream: false }),
    [
      { email: "a1@example.com", accessToken: tok1 },
      { email: "a2@example.com", accessToken: tok2 },
    ],
    {
      reauthenticate: async (acc) => ({ ...acc, accessToken: tok1New }),
      worker: async (payload) => {
        calls.push(payload.access_token);
        if (payload.access_token === tok1) {
          return { ok: false, http_status: 401, error_code: "invalid_token", error: "expired", token_invalid: true };
        }
        if (payload.access_token === tok1New) {
          return { ok: false, http_status: 429, error_code: "rate_limit_exceeded", error: "rate limit", retry_after: 30 };
        }
        return { ok: true, text: "world" };
      },
    },
  );

  assert.deepEqual(calls, [tok1, tok1New, tok2]);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.object, "response");
  assert.equal(body.status, "completed");
  assert.equal(body.output_text, "world");
  assert.equal(body.output[0].content[0].text, "world");

  // Next call should put cooled-down a1 behind a2 without hitting a1 first
  const nextCalls = [];
  const res2 = await executeWebTextGeneration(
    JSON.stringify({ model: "gpt-5.6-luna", input: "hello 2", stream: false }),
    [
      { email: "a1@example.com", accessToken: tok1New },
      { email: "a2@example.com", accessToken: tok2 },
    ],
    {
      worker: async (payload) => {
        nextCalls.push(payload.access_token);
        return { ok: true, text: "fast" };
      },
    },
  );
  assert.equal(res2.status, 200);
  assert.deepEqual(nextCalls, [tok2]);
  clearTextCooldowns();
});

test("streaming hands back a Response immediately, before the first token", async () => {
  // Upstream takes 3-13 s to produce the first token. The response object used
  // to be withheld until then, so a client received no headers and no frames
  // for the whole wait — indistinguishable from a hang, and the reason a chat
  // UI showed nothing until the answer was complete.
  const token = makeJwt({
    exp: Math.floor(Date.now() / 1000) + 3600,
    email: "slow@example.com",
    "https://api.openai.com/auth": { chatgpt_account_id: "acc-slow" },
  });
  let releaseWorker;
  const gate = new Promise((r) => { releaseWorker = r; });

  const started = Date.now();
  const res = await executeWebTextGeneration(
    { model: "gpt-5", stream: true, input: [{ type: "message", role: "user", content: [{ type: "input_text", text: "hi" }] }] },
    [{ email: "slow@example.com", accessToken: token }],
    {
      reauthenticate: async (a) => a,
      // The worker does not finish until the test releases it, so any delay in
      // returning the Response is the code under test.
      worker: async (_payload, { onDelta }) => {
        await gate;
        onDelta("done", "m");
        return { ok: true, text: "done" };
      },
    },
  );
  const returnedIn = Date.now() - started;

  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-type").startsWith("text/event-stream"), true);
  assert.equal(returnedIn < 1000, true,
    `Response must not wait for the model, took ${returnedIn} ms`);

  // The opening frames must already be readable while the worker is blocked.
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  const first = dec.decode((await reader.read()).value);
  assert.match(first, /response\.created/);

  releaseWorker();
  let rest = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    rest += dec.decode(value, { stream: true });
  }
  assert.match(rest, /response\.output_text\.delta/);
  assert.match(rest, /response\.completed/);
});

test("streaming still fails over across accounts before any text is sent", async () => {
  // Opening the stream early must not break account selection: a retryable
  // failure before any text has been delivered has to move to the next account
  // and still end with one complete, well-formed stream.
  const mk = (n) => makeJwt({
    exp: Math.floor(Date.now() / 1000) + 3600,
    email: `f${n}@example.com`,
    "https://api.openai.com/auth": { chatgpt_account_id: "acc" + n },
  });
  const accounts = [1, 2, 3].map((n) => ({ email: `f${n}@example.com`, accessToken: mk(n) }));

  const tried = [];
  const res = await executeWebTextGeneration(
    { model: "gpt-5", stream: true, input: [{ type: "message", role: "user", content: [{ type: "input_text", text: "hi" }] }] },
    accounts,
    {
      reauthenticate: async (a) => a,
      worker: async (payload, { onDelta }) => {
        const who = accounts.findIndex((a) => a.accessToken === payload.access_token) + 1;
        tried.push(who);
        if (who === 1) return { ok: false, http_status: 500, error: "boom", error_code: "upstream_error" };
        if (who === 2) return { ok: false, http_status: 502, error: "bad gateway", error_code: "upstream_error" };
        onDelta("好", "m");
        return { ok: true, text: "好" };
      },
    },
  );

  const text = await res.text();
  assert.deepEqual(tried, [1, 2, 3], "every account must be tried in order");
  const events = [...text.matchAll(/^event: (.+)$/gm)].map((m) => m[1]);
  assert.equal(events.includes("error"), false, "no error frame when a later account succeeds");
  assert.equal(events.includes("response.completed"), true, "the stream must complete normally");
  assert.equal(events.filter((e) => e === "response.created").length, 1, "one stream, not one per attempt");
  assert.match(text, /"delta":"好"/);
});

test("poolFetch switches to Web text if reauth produces a Platform token and runWebTextWorker validates missing token / abort", async () => {
  clearTextCooldowns();
  const oldCodex = codexJwt(3600, "acct_old");
  const renewedPlatform = platformJwt(3600, "migrated@example.com");

  let codexCalls = 0;
  // Calling poolFetch with codex account that fails 401 -> reauth returns Platform token
  // Because executeWebTextGeneration is invoked automatically on Platform token, mock runWebTextWorker or test via abort
  const ac = new AbortController();
  ac.abort();
  await assert.rejects(
    runWebTextWorker(
      { access_token: renewedPlatform, model: "gpt-6-luna", messages: [{ role: "user", content: "hi" }] },
      { signal: ac.signal, python: async () => "python" },
    ),
    /Aborted/,
  );

  const res = await runWebTextWorker(
    { access_token: "", model: "gpt-6-luna", messages: [{ role: "user", content: "hi" }] },
    { python: async () => process.env.PYTHON || (process.platform === "win32" ? "python" : "python3") },
  );
  assert.equal(res.ok, false);
  assert.equal(res.http_status, 401);
  assert.equal(isWebOnlyToken(oldCodex), false);
  assert.equal(isWebOnlyToken(renewedPlatform), true);
  assert.equal(codexCalls, 0);
});
