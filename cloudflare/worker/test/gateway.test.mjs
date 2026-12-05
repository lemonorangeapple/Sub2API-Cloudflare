import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import { routeRequest } from "../src/index.ts";
import { SQLiteD1Database } from "./sqlite-d1.mjs";

const migrations = await Promise.all([
    "0001_ent_core.sql",
    "0002_business_supplemental.sql",
    "0003_ops_usage_supplemental.sql",
    "0004_runtime_state.sql",
    "0005_auth_sessions.sql"
].map((name) => readFile(new URL(`../../d1/migrations/${name}`, import.meta.url), "utf8")));

async function fixture(options = {}) {
    const db = new SQLiteD1Database();
    for (const migration of migrations) db.exec(migration);
    const now = new Date().toISOString();
    const balance = options.balance ?? 100;
    const user = await db.prepare(`
        INSERT INTO users (created_at, updated_at, email, password_hash, role, status, username, totp_enabled, signup_source, token_version, balance)
        VALUES (?, ?, ?, ?, 'user', 'active', 'gateway-user', 0, 'email', 0, ?)
    `).bind(now, now, "gateway@example.com", "hash", balance).run();
    const userId = Number(user.meta.last_row_id);

    await db.prepare(`
        INSERT INTO api_keys (created_at, updated_at, key, name, status, user_id, ip_whitelist, ip_blacklist, quota, quota_used, rate_limit_5h, rate_limit_1d, rate_limit_7d, usage_5h, usage_1d, usage_7d)
        VALUES (?, ?, 'sk-gateway', 'Gateway', 'active', ?, ?, ?, ?, 0, 0, 0, 0, 0, 0, 0)
    `).bind(
        now,
        now,
        userId,
        JSON.stringify(options.ipWhitelist ?? []),
        JSON.stringify(options.ipBlacklist ?? []),
        options.quota ?? 0
    ).run();

    await db.prepare(`
        INSERT INTO accounts (created_at, updated_at, name, notes, platform, type, credentials, extra, concurrency, priority, rate_multiplier, status, auto_pause_on_expired, schedulable, quota_dimension)
        VALUES (?, ?, 'openai-main', '', 'openai', 'apikey', ?, '{}', 3, 50, 1, 'active', 1, 1, 'global')
    `).bind(now, now, JSON.stringify({ api_key: "upstream-secret", base_url: "https://upstream.example" })).run();
    return { db, userId };
}

test("gateway requires an API key", async () => {
    const { db } = await fixture();
    const response = await routeRequest(new Request("https://edge.example/v1/chat/completions", { method: "POST", body: "{}" }), { DB: db });
    assert.equal(response.status, 401);
    assert.equal((await response.json()).error.code, "invalid_api_key");
});

test("gateway rejects insufficient user balance", async () => {
    const { db } = await fixture({ balance: 0 });
    const response = await routeRequest(new Request("https://edge.example/v1/chat/completions", {
        method: "POST",
        headers: { authorization: "Bearer sk-gateway", "content-type": "application/json" },
        body: JSON.stringify({ model: "gpt-4o", messages: [] })
    }), { DB: db });
    assert.equal(response.status, 402);
    assert.equal((await response.json()).error.code, "insufficient_balance");
});

test("gateway enforces API key ip_whitelist and ip_blacklist", async () => {
    const { db } = await fixture({ ipWhitelist: ["10.0.0.0/24"], ipBlacklist: ["10.0.0.99"] });
    const denied = await routeRequest(new Request("https://edge.example/v1/chat/completions", {
        method: "POST",
        headers: { authorization: "Bearer sk-gateway", "cf-connecting-ip": "192.168.1.5", "content-type": "application/json" },
        body: JSON.stringify({ model: "gpt-4o", messages: [] })
    }), { DB: db });
    assert.equal(denied.status, 403);
    assert.equal((await denied.json()).error.code, "ip_not_allowed");

    const blacklisted = await routeRequest(new Request("https://edge.example/v1/chat/completions", {
        method: "POST",
        headers: { authorization: "Bearer sk-gateway", "cf-connecting-ip": "10.0.0.99", "content-type": "application/json" },
        body: JSON.stringify({ model: "gpt-4o", messages: [] })
    }), { DB: db });
    assert.equal(blacklisted.status, 403);
});

test("gateway selects an account, forwards credentials, records JSON usage and deducts balance", async (t) => {
    const { db, userId } = await fixture({ balance: 10, quota: 50 });
    const originalFetch = globalThis.fetch;
    let captured;
    globalThis.fetch = async (url, init) => {
        captured = { url: String(url), init, body: await new Response(init.body).text() };
        return new Response(JSON.stringify({
            id: "chatcmpl-1",
            usage: { prompt_tokens: 1000, completion_tokens: 500 }
        }), {
            status: 200,
            headers: { "content-type": "application/json", "x-upstream": "ok" }
        });
    };
    t.after(() => { globalThis.fetch = originalFetch; });

    const response = await routeRequest(new Request("https://edge.example/v1/chat/completions?trace=1", {
        method: "POST",
        headers: { authorization: "Bearer sk-gateway", "content-type": "application/json" },
        body: JSON.stringify({ model: "gpt-4o", messages: [] })
    }), { DB: db });

    assert.equal(response.status, 200);
    assert.equal(captured.url, "https://upstream.example/v1/chat/completions?trace=1");
    assert.equal(captured.init.headers.get("authorization"), "Bearer upstream-secret");
    assert.deepEqual(JSON.parse(captured.body), { model: "gpt-4o", messages: [] });
    assert.equal(response.headers.get("x-upstream"), "ok");
    assert.equal(response.headers.get("x-sub2api-account-id"), "1");

    const usageRow = await db.prepare("SELECT * FROM usage_logs WHERE user_id = ?").bind(userId).first();
    assert.ok(usageRow);
    assert.equal(usageRow.input_tokens, 1000);
    assert.equal(usageRow.output_tokens, 500);
    assert.ok(usageRow.actual_cost > 0);

    const keyRow = await db.prepare("SELECT quota_used, last_used_at FROM api_keys WHERE key = 'sk-gateway'").first();
    assert.equal(typeof keyRow.last_used_at, "string");
    assert.ok(keyRow.quota_used > 0);

    const userRow = await db.prepare("SELECT balance FROM users WHERE id = ?").bind(userId).first();
    assert.ok(userRow.balance < 10);
});

test("gateway streams SSE usage and bills on stream completion", async (t) => {
    const { db, userId } = await fixture({ balance: 10 });
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async (_url, init) => {
        const sentBody = JSON.parse(await new Response(init.body).text());
        assert.deepEqual(sentBody.stream_options, { include_usage: true });
        const sse = [
            `data: ${JSON.stringify({ choices: [{ delta: { content: "hi" } }] })}\n\n`,
            `data: ${JSON.stringify({ choices: [], usage: { prompt_tokens: 200, completion_tokens: 100 } })}\n\n`,
            "data: [DONE]\n\n"
        ].join("");
        return new Response(sse, {
            status: 200,
            headers: { "content-type": "text/event-stream" }
        });
    };
    t.after(() => { globalThis.fetch = originalFetch; });

    const response = await routeRequest(new Request("https://edge.example/v1/chat/completions", {
        method: "POST",
        headers: { authorization: "Bearer sk-gateway", "content-type": "application/json" },
        body: JSON.stringify({ model: "gpt-4o", stream: true, messages: [{ role: "user", content: "hi" }] })
    }), { DB: db });

    assert.equal(response.status, 200);
    const bodyText = await response.text();
    assert.ok(bodyText.includes("[DONE]"));

    const usageRow = await db.prepare("SELECT * FROM usage_logs WHERE user_id = ?").bind(userId).first();
    assert.ok(usageRow);
    assert.equal(usageRow.stream, 1);
    assert.equal(usageRow.input_tokens, 200);
    assert.equal(usageRow.output_tokens, 100);
});

test("gateway strips client Bearer and uses ?key= for Gemini apikey accounts and handles Anthropic OAuth headers", async (t) => {
    const { db } = await fixture();
    const now = new Date().toISOString();
    await db.prepare(`
        INSERT INTO accounts (created_at, updated_at, name, notes, platform, type, credentials, extra, concurrency, priority, rate_multiplier, status, auto_pause_on_expired, schedulable, quota_dimension)
        VALUES (?, ?, 'gemini-main', '', 'gemini', 'apikey', ?, '{}', 3, 10, 1, 'active', 1, 1, 'global')
    `).bind(now, now, JSON.stringify({ api_key: "gemini-secret" })).run();
    await db.prepare(`
        INSERT INTO accounts (created_at, updated_at, name, notes, platform, type, credentials, extra, concurrency, priority, rate_multiplier, status, auto_pause_on_expired, schedulable, quota_dimension)
        VALUES (?, ?, 'claude-oauth', '', 'anthropic', 'oauth', ?, '{}', 3, 10, 1, 'active', 1, 1, 'global')
    `).bind(now, now, JSON.stringify({
        access_token: "claude-oauth-token",
        expires_at: new Date(Date.now() + 3600_000).toISOString(),
        model_mapping: { "claude-alias": "claude-sonnet-4" }
    })).run();

    const originalFetch = globalThis.fetch;
    const calls = [];
    globalThis.fetch = async (url, init) => {
        calls.push({ url: String(url), headers: init.headers, body: await new Response(init.body).text() });
        return new Response(JSON.stringify({ usageMetadata: { promptTokenCount: 10, candidatesTokenCount: 5 } }), {
            status: 200,
            headers: { "content-type": "application/json" }
        });
    };
    t.after(() => { globalThis.fetch = originalFetch; });

    const gemRes = await routeRequest(new Request("https://edge.example/v1beta/models/gemini-2.5-flash:generateContent", {
        method: "POST",
        headers: { authorization: "Bearer sk-gateway", "content-type": "application/json" },
        body: JSON.stringify({ contents: [] })
    }), { DB: db });
    assert.equal(gemRes.status, 200);
    assert.ok(calls[0].url.includes("?key=gemini-secret"));
    assert.equal(calls[0].headers.get("authorization"), null);

    const claudeRes = await routeRequest(new Request("https://edge.example/v1/messages", {
        method: "POST",
        headers: { "x-api-key": "sk-gateway", "content-type": "application/json" },
        body: JSON.stringify({ model: "claude-alias", messages: [] })
    }), { DB: db });
    assert.equal(claudeRes.status, 200);
    assert.equal(calls[1].headers.get("authorization"), "Bearer claude-oauth-token");
    assert.ok(calls[1].headers.get("anthropic-beta").includes("oauth-2025-04-20"));
    assert.equal(JSON.parse(calls[1].body).model, "claude-sonnet-4");
});

test("gateway applies 429 cooldown and fails over to next account", async (t) => {
    const { db } = await fixture();
    const now = new Date().toISOString();
    const backup = await db.prepare(`
        INSERT INTO accounts (created_at, updated_at, name, notes, platform, type, credentials, extra, concurrency, priority, rate_multiplier, status, auto_pause_on_expired, schedulable, quota_dimension)
        VALUES (?, ?, 'openai-backup', '', 'openai', 'apikey', ?, '{}', 3, 60, 1, 'active', 1, 1, 'global')
    `).bind(now, now, JSON.stringify({ api_key: "backup-secret", base_url: "https://backup.example" })).run();
    const backupId = Number(backup.meta.last_row_id);

    const originalFetch = globalThis.fetch;
    globalThis.fetch = async (url) => {
        if (String(url).startsWith("https://upstream.example")) {
            return new Response(JSON.stringify({ error: { message: "rate limited" } }), {
                status: 429,
                headers: { "content-type": "application/json", "retry-after": "30" }
            });
        }
        return new Response(JSON.stringify({ id: "ok", usage: { prompt_tokens: 10, completion_tokens: 5 } }), {
            status: 200,
            headers: { "content-type": "application/json" }
        });
    };
    t.after(() => { globalThis.fetch = originalFetch; });

    const res = await routeRequest(new Request("https://edge.example/v1/chat/completions", {
        method: "POST",
        headers: { authorization: "Bearer sk-gateway", "content-type": "application/json" },
        body: JSON.stringify({ model: "gpt-4o", messages: [] })
    }), { DB: db });

    assert.equal(res.status, 200);
    assert.equal(res.headers.get("x-sub2api-account-id"), String(backupId));
    const firstAcct = await db.prepare("SELECT rate_limit_reset_at FROM accounts WHERE id = 1").first();
    assert.ok(firstAcct.rate_limit_reset_at !== null);
});

test("GET /v1/usage returns KeyUsageView raw payload", async () => {
    const { db, userId } = await fixture({ balance: 25, quota: 100 });
    const now = new Date().toISOString();
    await db.prepare(`
        INSERT INTO usage_logs (request_id, model, requested_model, input_tokens, output_tokens, total_cost, actual_cost, created_at, api_key_id, account_id, user_id)
        VALUES ('u-1', 'gpt-4o', 'gpt-4o', 100, 50, 0.05, 0.05, ?, 1, 1, ?)
    `).bind(now, userId).run();

    const res = await routeRequest(new Request("https://edge.example/v1/usage?days=7", {
        method: "GET",
        headers: { authorization: "Bearer sk-gateway" }
    }), { DB: db });

    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.isValid, true);
    assert.equal(data.mode, "quota_limited");
    assert.equal(data.quota.limit, 100);
    assert.equal(data.usage.today.requests, 1);
    assert.equal(data.model_stats.length, 1);
    assert.equal(data.daily_usage.length, 1);
});

test("gateway only proxies inference endpoints to shared upstream accounts", async (t) => {
    const { db } = await fixture();
    const originalFetch = globalThis.fetch;
    let upstreamCalls = 0;
    globalThis.fetch = async () => {
        upstreamCalls += 1;
        return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
    };
    t.after(() => { globalThis.fetch = originalFetch; });

    const blocked = [
        ["GET", "/v1/files"],
        ["GET", "/v1/files/file-abc/content"],
        ["DELETE", "/v1/files/file-abc"],
        ["POST", "/v1/batches"],
        ["GET", "/v1/batches"],
        ["GET", "/v1/responses/resp_123"],
        ["DELETE", "/v1/responses/resp_123"],
        ["GET", "/v1/assistants"],
        ["POST", "/v1/vector_stores"],
        ["GET", "/v1/messages/batches"],
        ["GET", "/v1/organization/users"],
        ["GET", "/v1beta/files"],
    ];
    for (const [method, path] of blocked) {
        const response = await routeRequest(new Request(`https://edge.example${path}`, {
            method,
            headers: { authorization: "Bearer sk-gateway", "content-type": "application/json" },
            body: method === "GET" || method === "DELETE" ? undefined : "{}"
        }), { DB: db });
        assert.equal(response.status, 404, `${method} ${path} should be rejected`);
        assert.equal((await response.json()).error.code, "unsupported_endpoint");
    }
    assert.equal(upstreamCalls, 0);

    const allowed = await routeRequest(new Request("https://edge.example/v1/models", {
        headers: { authorization: "Bearer sk-gateway" }
    }), { DB: db });
    assert.equal(allowed.status, 200);
    assert.equal(upstreamCalls, 1);
});

test("gateway enforces exclusive group access and keeps ungrouped keys off exclusive accounts", async (t) => {
    const { db, userId } = await fixture();
    const now = new Date().toISOString();
    const vip = Number((await db.prepare(`INSERT INTO groups (name, platform, rate_multiplier, is_exclusive, status, supported_model_scopes, messages_dispatch_model_config, models_list_config, created_at, updated_at) VALUES ('VIP', 'openai', 1, 1, 'active', '[]', '{}', '[]', ?, ?)`).bind(now, now).run()).meta.last_row_id);
    // Reserve the only account for the exclusive group.
    await db.prepare(`INSERT INTO account_groups (priority, created_at, account_id, group_id) VALUES (50, ?, 1, ?)`).bind(now, vip).run();
    const originalFetch = globalThis.fetch;
    let upstreamCalls = 0;
    globalThis.fetch = async () => {
        upstreamCalls += 1;
        return new Response(JSON.stringify({ usage: { prompt_tokens: 1, completion_tokens: 1 } }), { status: 200, headers: { "content-type": "application/json" } });
    };
    t.after(() => { globalThis.fetch = originalFetch; });
    const call = () => routeRequest(new Request("https://edge.example/v1/chat/completions", {
        method: "POST",
        headers: { authorization: "Bearer sk-gateway", "content-type": "application/json" },
        body: JSON.stringify({ model: "gpt-4o", messages: [] })
    }), { DB: db });

    const ungrouped = await call();
    assert.equal(ungrouped.status, 503);
    assert.equal((await ungrouped.json()).error.code, "no_available_account");

    await db.prepare("UPDATE api_keys SET group_id = ? WHERE key = 'sk-gateway'").bind(vip).run();
    const denied = await call();
    assert.equal(denied.status, 403);
    assert.equal((await denied.json()).error.code, "group_not_allowed");
    assert.equal(upstreamCalls, 0);

    await db.prepare(`INSERT INTO user_allowed_groups (user_id, group_id, created_at) VALUES (?, ?, ?)`).bind(userId, vip, now).run();
    const granted = await call();
    assert.equal(granted.status, 200);
    assert.equal(upstreamCalls, 1);

    await db.prepare("UPDATE groups SET status = 'disabled' WHERE id = ?").bind(vip).run();
    const disabled = await call();
    assert.equal(disabled.status, 403);
});
