import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import { routeRequest } from "../src/index.ts";
import { legacyTokenVersion } from "../src/utils/crypto.ts";
import { Hs256JwtSigner } from "../src/services/jwt.ts";
import { SQLiteD1Database } from "./sqlite-d1.mjs";

const migrations = await Promise.all([
    "0001_ent_core.sql",
    "0002_business_supplemental.sql",
    "0004_runtime_state.sql",
    "0005_auth_sessions.sql"
].map((name) => readFile(new URL(`../../d1/migrations/${name}`, import.meta.url), "utf8")));

const JWT_SECRET = "api-keys-test-jwt-secret-that-is-at-least-32-bytes-long";
const PASSWORD_HASH = "$2b$10$nOUIs5kJ7naTuTFkBy1veuK0kSxUFXfuaOKdOKf9xYT0KKIGSJwFa";

function createDatabase() {
    const db = new SQLiteD1Database();
    for (const migration of migrations) db.exec(migration);
    return db;
}

async function insertUser(db, overrides = {}) {
    const values = {
        email: "user@example.com",
        passwordHash: PASSWORD_HASH,
        role: "user",
        status: "active",
        username: "testuser",
        ...overrides
    };
    const result = await db.prepare(`
        INSERT INTO users (
            created_at, updated_at, email, password_hash, role, status,
            username, totp_enabled, totp_secret_encrypted, signup_source, token_version
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
    `).bind(
        "2026-07-01T00:00:00.000Z",
        "2026-07-01T00:00:00.000Z",
        values.email,
        values.passwordHash,
        values.role,
        values.status,
        values.username,
        0,
        null,
        "email"
    ).run();
    return Number(result.meta?.last_row_id ?? 0);
}

async function insertApiKey(db, overrides = {}) {
    const values = {
        key: "sk-test1234567890abcdef",
        name: "Test Key",
        userId: 1,
        status: "active",
        ...overrides
    };
    const result = await db.prepare(`
        INSERT INTO api_keys (
            created_at, updated_at, key, name, status, user_id, group_id,
            ip_whitelist, ip_blacklist, quota, quota_used, expires_at,
            rate_limit_5h, rate_limit_1d, rate_limit_7d,
            usage_5h, usage_1d, usage_7d
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, 0, 0, 0)
    `).bind(
        "2026-07-01T00:00:00.000Z",
        "2026-07-01T00:00:00.000Z",
        values.key,
        values.name,
        values.status,
        values.userId,
        null,
        "[]",
        "[]",
        0,
        null,
        0,
        0,
        0
    ).run();
    return Number(result.meta?.last_row_id ?? 0);
}

async function createToken(db, role = "user", userId = 1, email = "user@example.com") {
    const signer = new Hs256JwtSigner(JWT_SECRET, 7 * 24 * 60 * 60);
    const tokenVersion = await legacyTokenVersion(email, PASSWORD_HASH, 0n);
    const signed = await signer.sign({ id: userId, email, role, tokenVersion });
    return signed.token;
}

function env(db) {
    return {
        DB: db,
        JWT_SECRET,
        JWT_ACCESS_TOKEN_EXPIRES_SECONDS: "3600",
        JWT_REFRESH_TOKEN_EXPIRE_DAYS: "30"
    };
}

test("GET /api/v1/keys returns 401 without authorization", async () => {
    const db = createDatabase();
    const request = new Request("https://edge.example/api/v1/keys", { method: "GET" });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 401);
});

test("GET /api/v1/keys returns empty list for user with no keys", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    const token = await createToken(db, "user", userId);

    const request = new Request("https://edge.example/api/v1/keys", {
        method: "GET",
        headers: { authorization: `Bearer ${token}` }
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.code, 0);
    assert.equal(body.data.items.length, 0);
    assert.equal(body.data.total, 0);
});

test("GET /api/v1/keys returns list of keys", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    await insertApiKey(db, { userId, name: "Key 1", key: "sk-key1-1234567890abcdef" });
    await insertApiKey(db, { userId, name: "Key 2", key: "sk-key2-1234567890abcdef" });
    const token = await createToken(db, "user", userId);

    const request = new Request("https://edge.example/api/v1/keys", {
        method: "GET",
        headers: { authorization: `Bearer ${token}` }
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.code, 0);
    assert.equal(body.data.items.length, 2);
    assert.equal(body.data.total, 2);
    assert.equal(body.data.items[0].key, "sk-key2-1234567890abcdef");
    assert.equal(body.data.items[0].quota_used, 0);
    assert.equal(body.data.items[0].rate_limit_5h, 0);
    assert.equal("quotaUsed" in body.data.items[0], false);
});

test("POST /api/v1/keys creates a new key", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    const token = await createToken(db, "user", userId);

    const request = new Request("https://edge.example/api/v1/keys", {
        method: "POST",
        headers: {
            authorization: `Bearer ${token}`,
            "content-type": "application/json"
        },
        body: JSON.stringify({ name: "My New Key" })
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.code, 0);
    assert.equal(body.data.name, "My New Key");
    assert.ok(body.data.key.startsWith("sk-"));
    assert.equal(body.data.key.includes("****"), false);
    assert.equal(body.data.status, "active");
});

test("POST /api/v1/keys accepts custom_key and expires_in_days", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    const token = await createToken(db, "user", userId);

    const request = new Request("https://edge.example/api/v1/keys", {
        method: "POST",
        headers: {
            authorization: `Bearer ${token}`,
            "content-type": "application/json"
        },
        body: JSON.stringify({
            name: "Custom Exp Key",
            custom_key: "sk-custom-key-9876543210",
            expires_in_days: 7
        })
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.data.key, "sk-custom-key-9876543210");
    assert.ok(typeof body.data.expires_at === "string" && body.data.expires_at.length > 0);
});

test("POST /api/v1/keys rejects duplicate custom key", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    await insertApiKey(db, { userId, key: "sk-custom-key-12345678" });
    const token = await createToken(db, "user", userId);

    const request = new Request("https://edge.example/api/v1/keys", {
        method: "POST",
        headers: {
            authorization: `Bearer ${token}`,
            "content-type": "application/json"
        },
        body: JSON.stringify({ name: "Duplicate", key: "sk-custom-key-12345678" })
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 409);
});

test("POST /api/v1/keys rejects short custom key", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    const token = await createToken(db, "user", userId);

    const request = new Request("https://edge.example/api/v1/keys", {
        method: "POST",
        headers: {
            authorization: `Bearer ${token}`,
            "content-type": "application/json"
        },
        body: JSON.stringify({ name: "Short Key", key: "sk-short" })
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 400);
    const body = await response.json();
    assert.equal(body.reason, "key_too_short");
});

test("POST /api/v1/keys requires name", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    const token = await createToken(db, "user", userId);

    const request = new Request("https://edge.example/api/v1/keys", {
        method: "POST",
        headers: {
            authorization: `Bearer ${token}`,
            "content-type": "application/json"
        },
        body: JSON.stringify({})
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 400);
    const body = await response.json();
    assert.equal(body.reason, "name_required");
});

test("GET /api/v1/keys/:id returns unmasked snake_case key by ID", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    const keyId = await insertApiKey(db, { userId, name: "Specific Key", key: "sk-specific-1234567890" });
    const token = await createToken(db, "user", userId);

    const request = new Request(`https://edge.example/api/v1/keys/${keyId}`, {
        method: "GET",
        headers: { authorization: `Bearer ${token}` }
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.data.name, "Specific Key");
    assert.equal(body.data.key, "sk-specific-1234567890");
    assert.equal(body.data.quota_used, 0);
});

test("GET /api/v1/keys/:id returns 404 for non-existent key", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    const token = await createToken(db, "user", userId);

    const request = new Request("https://edge.example/api/v1/keys/99999", {
        method: "GET",
        headers: { authorization: `Bearer ${token}` }
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 404);
});

test("PUT /api/v1/keys/:id updates key name", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    const keyId = await insertApiKey(db, { userId, name: "Old Name", key: "sk-updatable-1234567890" });
    const token = await createToken(db, "user", userId);

    const request = new Request(`https://edge.example/api/v1/keys/${keyId}`, {
        method: "PUT",
        headers: {
            authorization: `Bearer ${token}`,
            "content-type": "application/json"
        },
        body: JSON.stringify({ name: "New Name" })
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.data.name, "New Name");
});

test("PUT /api/v1/keys/:id updates key status to disabled or inactive", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    const keyId = await insertApiKey(db, { userId, name: "Toggle Key", key: "sk-toggle-1234567890" });
    const token = await createToken(db, "user", userId);

    const request = new Request(`https://edge.example/api/v1/keys/${keyId}`, {
        method: "PUT",
        headers: {
            authorization: `Bearer ${token}`,
            "content-type": "application/json"
        },
        body: JSON.stringify({ status: "inactive" })
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.data.status, "inactive");
});

test("PUT /api/v1/keys/:id rejects invalid status", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    const keyId = await insertApiKey(db, { userId, key: "sk-invalid-1234567890" });
    const token = await createToken(db, "user", userId);

    const request = new Request(`https://edge.example/api/v1/keys/${keyId}`, {
        method: "PUT",
        headers: {
            authorization: `Bearer ${token}`,
            "content-type": "application/json"
        },
        body: JSON.stringify({ status: "invalid_status" })
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 400);
});

test("DELETE /api/v1/keys/:id deletes key with audit", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    const keyId = await insertApiKey(db, { userId, name: "Delete Me", key: "sk-delete-1234567890" });
    const token = await createToken(db, "user", userId);

    const request = new Request(`https://edge.example/api/v1/keys/${keyId}`, {
        method: "DELETE",
        headers: { authorization: `Bearer ${token}` }
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 200);

    const audit = await db.prepare("SELECT * FROM deleted_api_key_audits WHERE api_key_id = ?").bind(keyId).first();
    assert.ok(audit);
    assert.equal(audit.key, "sk-delete-1234567890");
    assert.equal(audit.key_name, "Delete Me");
});

test("DELETE /api/v1/keys/:id returns 404 for non-existent key", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    const token = await createToken(db, "user", userId);

    const request = new Request("https://edge.example/api/v1/keys/99999", {
        method: "DELETE",
        headers: { authorization: `Bearer ${token}` }
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 404);
});

test("PUT /api/v1/keys/:id resets quota usage", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    const keyId = await insertApiKey(db, { userId, key: "sk-reset-1234567890" });
    await db.prepare("UPDATE api_keys SET quota_used = 50 WHERE id = ?").bind(keyId).run();
    const token = await createToken(db, "user", userId);

    const request = new Request(`https://edge.example/api/v1/keys/${keyId}`, {
        method: "PUT",
        headers: {
            authorization: `Bearer ${token}`,
            "content-type": "application/json"
        },
        body: JSON.stringify({ reset_quota: true })
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.data.quota_used, 0);
});

test("GET /api/v1/keys supports search filter", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    await insertApiKey(db, { userId, name: "Production Key", key: "sk-prod-1234567890abcdef" });
    await insertApiKey(db, { userId, name: "Development Key", key: "sk-dev-1234567890abcdef" });
    const token = await createToken(db, "user", userId);

    const request = new Request("https://edge.example/api/v1/keys?search=prod", {
        method: "GET",
        headers: { authorization: `Bearer ${token}` }
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.data.items.length, 1);
    assert.equal(body.data.items[0].name, "Production Key");
});

test("GET /api/v1/keys supports status filter", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    await insertApiKey(db, { userId, name: "Active", key: "sk-active-1234567890abcdef", status: "active" });
    await insertApiKey(db, { userId, name: "Disabled", key: "sk-disabled-1234567890abcdef", status: "disabled" });
    const token = await createToken(db, "user", userId);

    const request = new Request("https://edge.example/api/v1/keys?status=disabled", {
        method: "GET",
        headers: { authorization: `Bearer ${token}` }
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.data.items.length, 1);
    assert.equal(body.data.items[0].name, "Disabled");
});

test("GET /api/v1/keys supports pagination", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    for (let i = 0; i < 5; i++) {
        await insertApiKey(db, { userId, name: `Key ${i}`, key: `sk-page${i}-1234567890abcdef` });
    }
    const token = await createToken(db, "user", userId);

    const request = new Request("https://edge.example/api/v1/keys?page=2&page_size=2", {
        method: "GET",
        headers: { authorization: `Bearer ${token}` }
    });
    const response = await routeRequest(request, env(db));
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.data.items.length, 2);
    assert.equal(body.data.total, 5);
    assert.equal(body.data.page, 2);
});

test("GET /api/v1/groups/available returns Group[] array and /groups/rates returns direct map", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    const ts = "2026-07-01T00:00:00.000Z";
    const gPublic = Number((await db.prepare(`INSERT INTO groups (name, description, platform, rate_multiplier, is_exclusive, status, supported_model_scopes, messages_dispatch_model_config, models_list_config, created_at, updated_at) VALUES (?, '', 'openai', 1.0, 0, 'active', '[]', '{}', '[]', ?, ?)`).bind("Public Group", ts, ts).run()).meta.last_row_id);
    const gExcl = Number((await db.prepare(`INSERT INTO groups (name, description, platform, rate_multiplier, is_exclusive, status, supported_model_scopes, messages_dispatch_model_config, models_list_config, created_at, updated_at) VALUES (?, '', 'anthropic', 1.2, 1, 'active', '[]', '{}', '[]', ?, ?)`).bind("VIP Group", ts, ts).run()).meta.last_row_id);
    await db.prepare(`INSERT INTO groups (name, description, platform, rate_multiplier, is_exclusive, status, supported_model_scopes, messages_dispatch_model_config, models_list_config, created_at, updated_at) VALUES (?, '', 'anthropic', 2.0, 1, 'active', '[]', '{}', '[]', ?, ?)`).bind("Hidden Exclusive", ts, ts).run();
    await db.prepare(`INSERT INTO user_allowed_groups (user_id, group_id, created_at) VALUES (?, ?, ?)`).bind(userId, gExcl, ts).run();
    await db.prepare(`INSERT INTO user_group_rate_multipliers (user_id, group_id, rate_multiplier, created_at, updated_at) VALUES (?, ?, 0.75, ?, ?)`).bind(userId, gPublic, ts, ts).run();

    const token = await createToken(db, "user", userId);
    const gRes = await routeRequest(new Request("https://edge.example/api/v1/groups/available", { headers: { authorization: `Bearer ${token}` } }), env(db));
    assert.equal(gRes.status, 200);
    const gBody = await gRes.json();
    assert.ok(Array.isArray(gBody.data));
    assert.equal(gBody.data.length, 2);
    assert.equal(typeof gBody.data[0].is_exclusive, "boolean");

    const rRes = await routeRequest(new Request("https://edge.example/api/v1/groups/rates", { headers: { authorization: `Bearer ${token}` } }), env(db));
    assert.equal(rRes.status, 200);
    const rBody = await rRes.json();
    assert.equal(rBody.data[String(gPublic)], 0.75);
});

test("PUT /api/v1/admin/api-keys/:id and GET /api/v1/admin/usage/search-api-keys work for admins", async () => {
    const db = createDatabase();
    const adminId = await insertUser(db, { role: "admin", email: "admin@example.com" });
    const userId = await insertUser(db, { role: "user", email: "owner@example.com", username: "owner" });
    const ts = "2026-07-01T00:00:00.000Z";
    const groupId = Number((await db.prepare(`INSERT INTO groups (name, description, platform, rate_multiplier, is_exclusive, status, supported_model_scopes, messages_dispatch_model_config, models_list_config, created_at, updated_at) VALUES (?, '', 'openai', 1.0, 0, 'active', '[]', '{}', '[]', ?, ?)`).bind("Assigned Group", ts, ts).run()).meta.last_row_id);
    const keyId = await insertApiKey(db, { userId, name: "Searchable Alpha Key", key: "sk-alpha-1234567890" });
    const adminToken = await createToken(db, "admin", adminId, "admin@example.com");

    const upd = await routeRequest(new Request(`https://edge.example/api/v1/admin/api-keys/${keyId}`, {
        method: "PUT",
        headers: { authorization: `Bearer ${adminToken}`, "content-type": "application/json" },
        body: JSON.stringify({ group_id: groupId })
    }), env(db));
    assert.equal(upd.status, 200);
    const updBody = await upd.json();
    assert.equal(updBody.data.group_id, groupId);
    assert.equal(updBody.data.group.name, "Assigned Group");

    const search = await routeRequest(new Request("https://edge.example/api/v1/admin/usage/search-api-keys?q=Alpha", {
        headers: { authorization: `Bearer ${adminToken}` }
    }), env(db));
    assert.equal(search.status, 200);
    const searchBody = await search.json();
    assert.equal(searchBody.data.length, 1);
    assert.equal(searchBody.data[0].id, keyId);
});

test("POST/PUT /api/v1/keys reject groups the user may not use", async () => {
    const db = createDatabase();
    const userId = await insertUser(db);
    const token = await createToken(db, "user", userId);
    const ts = "2026-07-01T00:00:00.000Z";
    const insertGroup = async (name, isExclusive, status = "active") => Number((await db.prepare(`INSERT INTO groups (name, description, platform, rate_multiplier, is_exclusive, status, supported_model_scopes, messages_dispatch_model_config, models_list_config, created_at, updated_at) VALUES (?, '', 'openai', 1.0, ?, ?, '[]', '{}', '[]', ?, ?)`).bind(name, isExclusive, status, ts, ts).run()).meta.last_row_id);
    const publicGroup = await insertGroup("Public", 0);
    const exclusiveGroup = await insertGroup("VIP", 1);
    const grantedGroup = await insertGroup("Granted VIP", 1);
    const disabledGroup = await insertGroup("Disabled", 0, "disabled");
    await db.prepare(`INSERT INTO user_allowed_groups (user_id, group_id, created_at) VALUES (?, ?, ?)`).bind(userId, grantedGroup, ts).run();

    const create = (groupId) => routeRequest(new Request("https://edge.example/api/v1/keys", {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: JSON.stringify({ name: `key-${groupId}`, group_id: groupId })
    }), env(db));

    assert.equal((await create(publicGroup)).status, 200);
    assert.equal((await create(grantedGroup)).status, 200);
    assert.equal((await create(exclusiveGroup)).status, 403);
    assert.equal((await create(disabledGroup)).status, 403);
    assert.equal((await create(999999)).status, 403);

    const keyId = await insertApiKey(db, { userId, name: "Existing", key: "sk-existing-1234567890" });
    const update = await routeRequest(new Request(`https://edge.example/api/v1/keys/${keyId}`, {
        method: "PUT",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: JSON.stringify({ group_id: exclusiveGroup })
    }), env(db));
    assert.equal(update.status, 403);
    const row = await db.prepare("SELECT group_id FROM api_keys WHERE id = ?").bind(keyId).first();
    assert.equal(row.group_id, null);
});
