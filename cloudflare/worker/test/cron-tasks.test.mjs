import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import { runScheduledMaintenance } from "../src/services/cron-tasks.ts";
import { SQLiteD1Database } from "./sqlite-d1.mjs";

const migrations = await Promise.all([
    "0001_ent_core.sql",
    "0002_business_supplemental.sql",
    "0003_ops_usage_supplemental.sql",
    "0004_runtime_state.sql",
    "0005_auth_sessions.sql",
].map((name) => readFile(new URL(`../../d1/migrations/${name}`, import.meta.url), "utf8")));

function createDb() {
    const db = new SQLiteD1Database();
    for (const sql of migrations) {
        db.exec(sql);
    }
    return db;
}

const PASSWORD_HASH = "$2b$10$nOUIs5kJ7naTuTFkBy1veuK0kSxUFXfuaOKdOKf9xYT0KKIGSJwFa";

test("runScheduledMaintenance skips gracefully without DB", async () => {
    const res = await runScheduledMaintenance({});
    assert.equal(res.skipped, true);
    assert.equal(res.channel_monitors.checked, 0);
    assert.equal(res.scheduled_test_plans.executed, 0);
});

test("runScheduledMaintenance executes all 5 maintenance jobs and updates ops_job_heartbeats", async () => {
    const db = createDb();
    const nowMs = Date.parse("2026-10-15T12:00:00.000Z");
    const nowIso = new Date(nowMs).toISOString();
    const pastIso = "2026-10-15T10:00:00.000Z";
    const recentIso = "2026-10-15T11:59:50.000Z";
    const futureIso = "2026-10-16T12:00:00.000Z";

    // Seed users, group, account, and API key
    await db.prepare(
        `INSERT INTO users (created_at, updated_at, email, password_hash, role, status, username, token_version, balance)
         VALUES (?, ?, 'cron-admin@test.com', ?, 'admin', 'active', 'cronadmin', 0, 0)`
    ).bind(pastIso, pastIso, PASSWORD_HASH).run();
    await db.prepare(
        `INSERT INTO users (created_at, updated_at, email, password_hash, role, status, username, token_version, balance)
         VALUES (?, ?, 'cron-user@test.com', ?, 'user', 'active', 'cronuser', 0, 10)`
    ).bind(pastIso, pastIso, PASSWORD_HASH).run();
    const userId = 2;

    await db.prepare(
        `INSERT INTO groups (created_at, updated_at, name, platform, subscription_type, rate_multiplier, status, supported_model_scopes, messages_dispatch_model_config, models_list_config)
         VALUES (?, ?, 'cron-group', 'openai', 'subscription', 1.0, 'active', '[]', '{}', '{}')`
    ).bind(pastIso, pastIso).run();

    await db.prepare(
        `INSERT INTO accounts (created_at, updated_at, name, platform, type, credentials, extra, status, error_message)
         VALUES (?, ?, 'cron-account', 'openai', 'manual', ?, '{}', 'error', 'previous error')`
    ).bind(pastIso, pastIso, JSON.stringify({ api_key: "sk-cron-test" })).run();
    const accountId = 1;

    await db.prepare(
        `INSERT INTO api_keys (created_at, updated_at, key, name, status, user_id, group_id)
         VALUES (?, ?, 'sk-user-cron-key', 'cron-key', 'active', ?, 1)`
    ).bind(pastIso, pastIso, userId).run();

    // 1. Channel monitors: 1 due (never checked), 1 not due (checked 10s ago with 60s interval)
    await db.prepare(
        `INSERT INTO channel_monitors (created_at, updated_at, name, provider, api_mode, endpoint, api_key_encrypted, primary_model, extra_models, enabled, interval_seconds, last_checked_at, created_by, extra_headers)
         VALUES (?, ?, 'Due Monitor', 'openai', 'chat_completions', 'https://upstream.example/v1/chat/completions', 'sk-mon', 'gpt-4o', '[]', 1, 60, NULL, 1, '{}')`
    ).bind(pastIso, pastIso).run();
    await db.prepare(
        `INSERT INTO channel_monitors (created_at, updated_at, name, provider, api_mode, endpoint, api_key_encrypted, primary_model, extra_models, enabled, interval_seconds, last_checked_at, created_by, extra_headers)
         VALUES (?, ?, 'Recent Monitor', 'openai', 'chat_completions', 'https://upstream.example/v1/chat/completions', 'sk-mon', 'gpt-4o', '[]', 1, 60, ?, 1, '{}')`
    ).bind(pastIso, pastIso, recentIso).run();

    // 2. Scheduled test plan with max_results = 2 and auto_recover = 1 + 2 existing old results
    await db.prepare(
        `INSERT INTO scheduled_test_plans (account_id, model_id, cron_expression, enabled, max_results, next_run_at, created_at, updated_at, auto_recover)
         VALUES (?, 'gpt-4o', '*/15 * * * *', 1, 2, ?, ?, ?, 1)`
    ).bind(accountId, pastIso, pastIso, pastIso).run();
    const planId = 1;
    await db.prepare(
        `INSERT INTO scheduled_test_results (plan_id, status, response_text, error_message, latency_ms, started_at, finished_at, created_at)
         VALUES (?, 'success', 'old1', '', 10, ?, ?, ?), (?, 'success', 'old2', '', 12, ?, ?, ?)`
    ).bind(planId, pastIso, pastIso, pastIso, planId, pastIso, pastIso, pastIso).run();

    // 3. Usage logs (2 matching filter, 1 outside filter) + pending cleanup task
    await db.prepare(
        `INSERT INTO usage_logs (created_at, request_id, model, user_id, api_key_id, account_id, input_tokens, output_tokens, total_cost, actual_cost, billing_type, stream)
         VALUES ('2026-09-01T00:00:00.000Z', 'old-1', 'gpt-4o', ?, 1, ?, 10, 5, 0.1, 0.1, 0, 0),
                ('2026-09-02T00:00:00.000Z', 'old-2', 'gpt-4o', ?, 1, ?, 10, 5, 0.1, 0.1, 0, 0),
                ('2026-10-14T00:00:00.000Z', 'keep-1', 'gpt-4o', ?, 1, ?, 10, 5, 0.1, 0.1, 0, 0)`
    ).bind(userId, accountId, userId, accountId, userId, accountId).run();
    await db.prepare(
        `INSERT INTO usage_cleanup_tasks (created_at, updated_at, status, filters, created_by, deleted_rows)
         VALUES (?, ?, 'pending', ?, 1, 0)`
    ).bind(pastIso, pastIso, JSON.stringify({ start_date: "2026-08-01T00:00:00.000Z", end_date: "2026-09-30T23:59:59.000Z", user_id: userId })).run();

    // 4. Expired & active subscriptions + pending payment orders
    await db.prepare(
        `INSERT INTO user_subscriptions (created_at, updated_at, starts_at, expires_at, status, assigned_at, group_id, user_id)
         VALUES (?, ?, ?, ?, 'active', ?, 1, ?),
                (?, ?, ?, ?, 'active', ?, 1, ?)`
    ).bind(pastIso, pastIso, pastIso, pastIso, pastIso, userId, pastIso, pastIso, pastIso, futureIso, pastIso, userId).run();

    await db.prepare(
        `INSERT INTO payment_orders (user_email, user_name, amount, pay_amount, recharge_code, out_trade_no, payment_type, payment_trade_no, order_type, status, expires_at, client_ip, src_host, created_at, updated_at, user_id)
         VALUES ('cron-user@test.com', 'cronuser', 10, 10, 'RC1', 'T1', 'alipay', '', 'balance', 'PENDING', ?, '1.2.3.4', 'edge.example', ?, ?, ?),
                ('cron-user@test.com', 'cronuser', 20, 20, 'RC2', 'T2', 'alipay', '', 'balance', 'PENDING', ?, '1.2.3.4', 'edge.example', ?, ?, ?)`
    ).bind(pastIso, pastIso, pastIso, userId, futureIso, pastIso, pastIso, userId).run();

    // 5. Affiliate frozen ledger (1 mature, 1 future)
    await db.prepare(
        `INSERT INTO user_affiliates (user_id, aff_code, aff_count, aff_quota, aff_history_quota, aff_frozen_quota, created_at, updated_at)
         VALUES (?, 'CRONAFF1', 1, 5, 30, 25, ?, ?)`
    ).bind(userId, pastIso, pastIso).run();
    await db.prepare(
        `INSERT INTO user_affiliate_ledger (user_id, action, amount, frozen_until, created_at, updated_at)
         VALUES (?, 'accrue', 15, ?, ?, ?),
                (?, 'accrue', 10, ?, ?, ?)`
    ).bind(userId, pastIso, pastIso, pastIso, userId, futureIso, pastIso, pastIso).run();

    const mockFetch = async () => new Response(JSON.stringify({
        choices: [{ message: { content: "OK" } }],
    }), { status: 200, headers: { "content-type": "application/json" } });

    const result = await runScheduledMaintenance({ DB: db }, nowMs, mockFetch);

    // Job 1 assertions
    assert.equal(result.channel_monitors.checked, 1);
    assert.equal(result.channel_monitors.failed, 0);
    const monHist = await db.prepare("SELECT monitor_id, status FROM channel_monitor_histories").all();
    assert.equal(monHist.results.length, 1);
    assert.equal(monHist.results[0].monitor_id, 1);
    assert.equal(monHist.results[0].status, "operational");

    // Job 2 assertions
    assert.equal(result.scheduled_test_plans.executed, 1);
    assert.equal(result.scheduled_test_plans.succeeded, 1);
    assert.equal(result.scheduled_test_plans.recovered, 1);
    const testResults = await db.prepare("SELECT id, status, response_text FROM scheduled_test_results WHERE plan_id = ? ORDER BY id ASC").bind(planId).all();
    assert.equal(testResults.results.length, 2, "old results beyond max_results=2 should be pruned");
    assert.equal(testResults.results[1].status, "success");
    assert.equal(testResults.results[1].response_text, "OK");
    const planRow = await db.prepare("SELECT last_run_at, next_run_at FROM scheduled_test_plans WHERE id = ?").bind(planId).first();
    assert.equal(planRow.last_run_at, nowIso);
    assert.equal(planRow.next_run_at, "2026-10-15T12:15:00.000Z");
    const accRow = await db.prepare("SELECT status, error_message FROM accounts WHERE id = ?").bind(accountId).first();
    assert.equal(accRow.status, "active");
    assert.equal(accRow.error_message, null);

    // Job 3 assertions
    assert.equal(result.usage_cleanup_tasks.processed, 1);
    assert.equal(result.usage_cleanup_tasks.deleted_rows, 2);
    const remainingLogs = await db.prepare("SELECT request_id FROM usage_logs").all();
    assert.deepEqual(remainingLogs.results.map((r) => r.request_id), ["keep-1"]);
    const taskRow = await db.prepare("SELECT status, deleted_rows, finished_at FROM usage_cleanup_tasks WHERE id = 1").first();
    assert.equal(taskRow.status, "succeeded");
    assert.equal(taskRow.deleted_rows, 2);
    assert.equal(taskRow.finished_at, nowIso);

    // Job 4 assertions
    assert.equal(result.expire_subscriptions_and_orders.expired_subscriptions, 1);
    assert.equal(result.expire_subscriptions_and_orders.expired_orders, 1);
    const subs = await db.prepare("SELECT id, status FROM user_subscriptions ORDER BY id ASC").all();
    assert.deepEqual(subs.results.map((r) => r.status), ["expired", "active"]);
    const orders = await db.prepare("SELECT out_trade_no, status FROM payment_orders ORDER BY id ASC").all();
    assert.deepEqual(orders.results.map((r) => r.status), ["EXPIRED", "PENDING"]);

    // Job 5 assertions
    assert.equal(result.affiliate_thaw.users_thawed, 1);
    assert.equal(result.affiliate_thaw.total_thawed, 15);
    const affRow = await db.prepare("SELECT aff_quota, aff_frozen_quota FROM user_affiliates WHERE user_id = ?").bind(userId).first();
    assert.equal(affRow.aff_quota, 20);
    assert.equal(affRow.aff_frozen_quota, 10);
    const ledgerRows = await db.prepare("SELECT amount, frozen_until FROM user_affiliate_ledger WHERE user_id = ? ORDER BY id ASC").bind(userId).all();
    assert.equal(ledgerRows.results[0].frozen_until, null);
    assert.equal(ledgerRows.results[1].frozen_until, futureIso);

    // Heartbeat assertions
    const heartbeats = await db.prepare("SELECT job_name, last_success_at, last_error FROM ops_job_heartbeats ORDER BY job_name ASC").all();
    assert.deepEqual(
        heartbeats.results.map((r) => r.job_name),
        [
            "affiliate_thaw",
            "channel_monitors",
            "expire_subscriptions_and_orders",
            "scheduled_test_plans",
            "usage_cleanup_tasks",
        ]
    );
    for (const hb of heartbeats.results) {
        assert.equal(hb.last_success_at, nowIso);
        assert.equal(hb.last_error, null);
    }

    db.close();
});
