import { D1AccountService } from "./accounts.ts";
import { allRows, firstRow, runStatement } from "../repositories/d1.ts";
import { runMonitorChecks } from "../router/staged-channel-monitors.ts";
import type { D1Database, D1Value } from "../types/d1.ts";

export interface CronMaintenanceEnv {
    DB?: D1Database;
}

export interface ChannelMonitorCronStats {
    checked: number;
    failed: number;
}

export interface ScheduledTestPlanCronStats {
    executed: number;
    succeeded: number;
    failed: number;
    recovered: number;
}

export interface UsageCleanupCronStats {
    processed: number;
    deleted_rows: number;
    failed: number;
}

export interface ExpirationCronStats {
    expired_subscriptions: number;
    expired_orders: number;
}

export interface AffiliateThawCronStats {
    users_thawed: number;
    total_thawed: number;
}

export interface ScheduledMaintenanceResult {
    skipped?: boolean;
    channel_monitors: ChannelMonitorCronStats;
    scheduled_test_plans: ScheduledTestPlanCronStats;
    usage_cleanup_tasks: UsageCleanupCronStats;
    expire_subscriptions_and_orders: ExpirationCronStats;
    affiliate_thaw: AffiliateThawCronStats;
}

function emptyResult(skipped = false): ScheduledMaintenanceResult {
    return {
        ...(skipped ? { skipped: true } : {}),
        channel_monitors: { checked: 0, failed: 0 },
        scheduled_test_plans: { executed: 0, succeeded: 0, failed: 0, recovered: 0 },
        usage_cleanup_tasks: { processed: 0, deleted_rows: 0, failed: 0 },
        expire_subscriptions_and_orders: { expired_subscriptions: 0, expired_orders: 0 },
        affiliate_thaw: { users_thawed: 0, total_thawed: 0 },
    };
}

function parseCronField(field: string, min: number, max: number, wrapSunday = false): Set<number> | null {
    const out = new Set<number>();
    const parts = field.split(",");
    for (const rawPart of parts) {
        const part = rawPart.trim();
        if (!part) return null;
        const slashIdx = part.indexOf("/");
        let rangeExpr = part;
        let step = 1;
        if (slashIdx !== -1) {
            rangeExpr = part.slice(0, slashIdx);
            const stepStr = part.slice(slashIdx + 1);
            step = Number.parseInt(stepStr, 10);
            if (!Number.isInteger(step) || step <= 0 || String(step) !== stepStr) return null;
        }
        let start = min;
        let end = max;
        if (rangeExpr !== "*") {
            const dashIdx = rangeExpr.indexOf("-");
            if (dashIdx !== -1) {
                const startStr = rangeExpr.slice(0, dashIdx);
                const endStr = rangeExpr.slice(dashIdx + 1);
                start = Number.parseInt(startStr, 10);
                end = Number.parseInt(endStr, 10);
                if (!Number.isInteger(start) || !Number.isInteger(end)) return null;
            } else {
                const single = Number.parseInt(rangeExpr, 10);
                if (!Number.isInteger(single)) return null;
                start = single;
                end = slashIdx !== -1 ? max : single;
            }
        }
        if (wrapSunday) {
            if (start === 7 && end === 7) {
                out.add(0);
                continue;
            }
            if (end > max + 1 || start < min) return null;
        } else if (start < min || end > max) {
            return null;
        }
        if (start > end) return null;
        for (let v = start; v <= end; v += step) {
            out.add(wrapSunday && v === 7 ? 0 : v);
        }
    }
    return out.size > 0 ? out : null;
}

export function computeNextCronRunISO(expr: string, fromMs: number): string {
    const fallback = new Date(fromMs + 30 * 60_000).toISOString();
    const fields = expr.trim().split(/\s+/u);
    if (fields.length !== 5) return fallback;

    const minutes = parseCronField(fields[0], 0, 59);
    const hours = parseCronField(fields[1], 0, 23);
    const doms = parseCronField(fields[2], 1, 31);
    const months = parseCronField(fields[3], 1, 12);
    const dows = parseCronField(fields[4], 0, 6, true);
    if (!minutes || !hours || !doms || !months || !dows) return fallback;

    const domIsWild = fields[2].trim() === "*";
    const dowIsWild = fields[4].trim() === "*";

    let cursor = Math.floor(fromMs / 60_000) * 60_000 + 60_000;
    const maxSteps = 40 * 24 * 60;
    for (let i = 0; i < maxSteps; i++) {
        const d = new Date(cursor);
        const month = d.getUTCMonth() + 1;
        const dom = d.getUTCDate();
        const dow = d.getUTCDay();
        const dateMatches = domIsWild && dowIsWild
            ? true
            : domIsWild
                ? dows.has(dow)
                : dowIsWild
                    ? doms.has(dom)
                    : doms.has(dom) || dows.has(dow);

        if (months.has(month) && dateMatches && hours.has(d.getUTCHours()) && minutes.has(d.getUTCMinutes())) {
            return d.toISOString();
        }
        cursor += 60_000;
    }
    return fallback;
}

async function runJobWithHeartbeat<T>(
    db: D1Database,
    jobName: string,
    nowMs: number,
    fallback: T,
    fn: () => Promise<T>
): Promise<T> {
    const startedAtMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    try {
        const result = await fn();
        const durationMs = Math.max(0, Date.now() - startedAtMs);
        try {
            await runStatement(
                db,
                `INSERT INTO ops_job_heartbeats (
                    job_name, last_run_at, last_success_at, last_error_at, last_error, last_duration_ms, updated_at, last_result
                ) VALUES (?, ?, ?, NULL, NULL, ?, ?, ?)
                ON CONFLICT(job_name) DO UPDATE SET
                    last_run_at = excluded.last_run_at,
                    last_success_at = excluded.last_success_at,
                    last_duration_ms = excluded.last_duration_ms,
                    updated_at = excluded.updated_at,
                    last_result = excluded.last_result`,
                [jobName, nowIso, nowIso, durationMs, nowIso, JSON.stringify(result)]
            );
        } catch {
            // Heartbeat recording must not fail maintenance runs when ops table is absent.
        }
        return result;
    } catch (error: unknown) {
        const durationMs = Math.max(0, Date.now() - startedAtMs);
        const errMessage = (error instanceof Error ? error.message : String(error)).slice(0, 500);
        try {
            await runStatement(
                db,
                `INSERT INTO ops_job_heartbeats (
                    job_name, last_run_at, last_success_at, last_error_at, last_error, last_duration_ms, updated_at, last_result
                ) VALUES (?, ?, NULL, ?, ?, ?, ?, ?)
                ON CONFLICT(job_name) DO UPDATE SET
                    last_run_at = excluded.last_run_at,
                    last_error_at = excluded.last_error_at,
                    last_error = excluded.last_error,
                    last_duration_ms = excluded.last_duration_ms,
                    updated_at = excluded.updated_at,
                    last_result = excluded.last_result`,
                [jobName, nowIso, nowIso, errMessage, durationMs, nowIso, JSON.stringify({ error: errMessage })]
            );
        } catch {
            // Ignore heartbeat errors.
        }
        return fallback;
    }
}

async function runChannelMonitorsJob(
    db: D1Database,
    nowMs: number,
    fetchImpl: typeof fetch
): Promise<ChannelMonitorCronStats> {
    const rows = await allRows<{ id: number; interval_seconds: number; last_checked_at: string | null }>(
        db,
        `SELECT id, interval_seconds, last_checked_at
         FROM channel_monitors
         WHERE enabled = 1
         ORDER BY id ASC
         LIMIT 20`
    );

    const due = rows.filter((row) => {
        if (!row.last_checked_at) return true;
        const lastMs = Date.parse(row.last_checked_at);
        if (Number.isNaN(lastMs)) return true;
        const intervalMs = Math.max(15, row.interval_seconds || 60) * 1000;
        return nowMs - lastMs >= intervalMs;
    }).slice(0, 5);

    let checked = 0;
    let failed = 0;
    for (const row of due) {
        try {
            await runMonitorChecks(db, row.id, () => nowMs, fetchImpl);
            checked++;
        } catch {
            failed++;
        }
    }
    return { checked, failed };
}

function parseTestStreamOutput(sseText: string): { success: boolean; responseText: string; errorMessage: string } {
    let success = false;
    let seenComplete = false;
    let responseText = "";
    let errorMessage = "";

    for (const line of sseText.split(/\r?\n/u)) {
        if (!line.startsWith("data:")) continue;
        const rawJson = line.slice(5).trim();
        if (!rawJson) continue;
        try {
            const payload = JSON.parse(rawJson) as Record<string, unknown>;
            if (payload.type === "content" && typeof payload.text === "string") {
                responseText += payload.text;
            } else if (payload.type === "error" && typeof payload.error === "string") {
                errorMessage = payload.error;
            } else if (payload.type === "test_complete") {
                seenComplete = true;
                success = Boolean(payload.success);
                if (typeof payload.error === "string" && payload.error) {
                    errorMessage = payload.error;
                }
            }
        } catch {
            // Ignore malformed SSE chunks.
        }
    }

    if (!seenComplete && !errorMessage) {
        errorMessage = "Test stream did not complete";
    }
    return { success, responseText, errorMessage };
}

async function runScheduledTestPlansJob(
    db: D1Database,
    nowMs: number,
    fetchImpl: typeof fetch
): Promise<ScheduledTestPlanCronStats> {
    const nowIso = new Date(nowMs).toISOString();
    const plans = await allRows<{
        id: number;
        account_id: number;
        model_id: string;
        cron_expression: string;
        max_results: number;
        auto_recover: number;
        account_status: string;
    }>(
        db,
        `SELECT p.id, p.account_id, p.model_id, p.cron_expression, p.max_results, p.auto_recover, a.status AS account_status
         FROM scheduled_test_plans p
         JOIN accounts a ON a.id = p.account_id AND a.deleted_at IS NULL
         WHERE p.enabled = 1 AND (p.next_run_at IS NULL OR p.next_run_at <= ?)
         ORDER BY p.id ASC
         LIMIT 10`,
        [nowIso]
    );

    const accountService = new D1AccountService(db);
    let executed = 0;
    let succeeded = 0;
    let failed = 0;
    let recovered = 0;

    for (const plan of plans) {
        const startedMs = Date.now();
        const startedIso = new Date(nowMs).toISOString();
        let success = false;
        let responseText = "";
        let errorMessage = "";

        try {
            const resp = await accountService.testAccountStream(
                plan.account_id,
                { model_id: plan.model_id || undefined },
                fetchImpl
            );
            const sseText = await resp.text();
            const parsed = parseTestStreamOutput(sseText);
            success = parsed.success;
            responseText = parsed.responseText;
            errorMessage = parsed.errorMessage;
        } catch (error: unknown) {
            success = false;
            errorMessage = error instanceof Error ? error.message : String(error);
        }

        const latencyMs = Math.max(0, Date.now() - startedMs);
        const finishedIso = new Date(nowMs).toISOString();
        const resultStatus = success ? "success" : "failed";

        await runStatement(
            db,
            `INSERT INTO scheduled_test_results (
                plan_id, status, response_text, error_message, latency_ms, started_at, finished_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            [plan.id, resultStatus, responseText, errorMessage, latencyMs, startedIso, finishedIso, finishedIso]
        );

        const maxResults = Math.max(1, plan.max_results || 50);
        await runStatement(
            db,
            `DELETE FROM scheduled_test_results
             WHERE plan_id = ?
               AND id NOT IN (
                   SELECT id FROM scheduled_test_results WHERE plan_id = ? ORDER BY id DESC LIMIT ?
               )`,
            [plan.id, plan.id, maxResults]
        );

        const nextRunAt = computeNextCronRunISO(plan.cron_expression, nowMs);
        await runStatement(
            db,
            `UPDATE scheduled_test_plans SET last_run_at = ?, next_run_at = ?, updated_at = ? WHERE id = ?`,
            [nowIso, nextRunAt, nowIso, plan.id]
        );

        executed++;
        if (success) {
            succeeded++;
            if (plan.auto_recover === 1 && plan.account_status === "error") {
                const rec = await runStatement(
                    db,
                    `UPDATE accounts
                     SET status = 'active', error_message = NULL, temp_unschedulable_until = NULL, temp_unschedulable_reason = NULL, updated_at = ?
                     WHERE id = ? AND status = 'error'`,
                    [nowIso, plan.account_id]
                );
                if ((rec.meta?.changes ?? 0) > 0) recovered++;
            }
        } else {
            failed++;
        }
    }

    return { executed, succeeded, failed, recovered };
}

function buildUsageCleanupWhere(filters: Record<string, unknown>): { where: string; params: D1Value[] } {
    const conditions: string[] = [];
    const params: D1Value[] = [];

    if (typeof filters.start_date === "string" && filters.start_date.trim() !== "") {
        conditions.push("created_at >= ?");
        params.push(filters.start_date.trim());
    }
    if (typeof filters.end_date === "string" && filters.end_date.trim() !== "") {
        conditions.push("created_at <= ?");
        params.push(filters.end_date.trim());
    }
    for (const col of ["user_id", "api_key_id", "account_id", "group_id", "billing_type"] as const) {
        if (filters[col] !== undefined && filters[col] !== null && filters[col] !== "") {
            const num = Number(filters[col]);
            if (Number.isInteger(num)) {
                conditions.push(`${col} = ?`);
                params.push(num);
            }
        }
    }
    if (typeof filters.model === "string" && filters.model.trim() !== "") {
        const model = filters.model.trim();
        if (model.includes("%")) {
            conditions.push("model LIKE ?");
            params.push(model);
        } else {
            conditions.push("model = ?");
            params.push(model);
        }
    }
    if (typeof filters.stream === "boolean") {
        conditions.push("stream = ?");
        params.push(filters.stream ? 1 : 0);
    } else if (filters.stream === 0 || filters.stream === 1) {
        conditions.push("stream = ?");
        params.push(filters.stream);
    }

    return { where: conditions.join(" AND "), params };
}

async function runUsageCleanupTasksJob(db: D1Database, nowMs: number): Promise<UsageCleanupCronStats> {
    const nowIso = new Date(nowMs).toISOString();
    const tasks = await allRows<{ id: number; filters: string }>(
        db,
        `SELECT id, filters FROM usage_cleanup_tasks WHERE status = 'pending' ORDER BY id ASC LIMIT 5`
    );

    let processed = 0;
    let deletedRows = 0;
    let failed = 0;

    for (const task of tasks) {
        await runStatement(
            db,
            `UPDATE usage_cleanup_tasks SET status = 'running', started_at = ?, updated_at = ? WHERE id = ?`,
            [nowIso, nowIso, task.id]
        );
        try {
            let filters: Record<string, unknown> = {};
            try {
                const parsed = JSON.parse(task.filters) as unknown;
                if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
                    filters = parsed as Record<string, unknown>;
                }
            } catch {
                filters = {};
            }
            const { where, params } = buildUsageCleanupWhere(filters);
            if (!where) {
                throw new Error("cleanup task has no valid filters");
            }
            const delResult = await runStatement(db, `DELETE FROM usage_logs WHERE ${where}`, params);
            const count = Number(delResult.meta?.changes ?? 0);
            await runStatement(
                db,
                `UPDATE usage_cleanup_tasks SET status = 'succeeded', deleted_rows = ?, finished_at = ?, updated_at = ? WHERE id = ?`,
                [count, nowIso, nowIso, task.id]
            );
            processed++;
            deletedRows += count;
        } catch (error: unknown) {
            const msg = (error instanceof Error ? error.message : String(error)).slice(0, 500);
            await runStatement(
                db,
                `UPDATE usage_cleanup_tasks SET status = 'failed', error_message = ?, finished_at = ?, updated_at = ? WHERE id = ?`,
                [msg, nowIso, nowIso, task.id]
            );
            failed++;
        }
    }

    return { processed, deleted_rows: deletedRows, failed };
}

async function runExpireSubscriptionsAndOrdersJob(db: D1Database, nowMs: number): Promise<ExpirationCronStats> {
    const nowIso = new Date(nowMs).toISOString();
    const subRes = await runStatement(
        db,
        `UPDATE user_subscriptions SET status = 'expired', updated_at = ? WHERE status = 'active' AND deleted_at IS NULL AND expires_at <= ?`,
        [nowIso, nowIso]
    );
    const orderRes = await runStatement(
        db,
        `UPDATE payment_orders SET status = 'EXPIRED', updated_at = ? WHERE status = 'PENDING' AND expires_at <= ?`,
        [nowIso, nowIso]
    );
    return {
        expired_subscriptions: Number(subRes.meta?.changes ?? 0),
        expired_orders: Number(orderRes.meta?.changes ?? 0),
    };
}

async function runAffiliateThawJob(db: D1Database, nowMs: number): Promise<AffiliateThawCronStats> {
    const nowIso = new Date(nowMs).toISOString();
    const users = await allRows<{ user_id: number }>(
        db,
        `SELECT DISTINCT user_id FROM user_affiliate_ledger WHERE action = 'accrue' AND frozen_until IS NOT NULL AND frozen_until <= ? LIMIT 100`,
        [nowIso]
    );

    let usersThawed = 0;
    let totalThawed = 0;

    for (const row of users) {
        const sumRow = await firstRow<{ total: number }>(
            db,
            `SELECT COALESCE(SUM(amount), 0) AS total
             FROM user_affiliate_ledger
             WHERE user_id = ? AND action = 'accrue' AND frozen_until IS NOT NULL AND frozen_until <= ?`,
            [row.user_id, nowIso]
        );
        const amount = Number(sumRow?.total ?? 0);
        if (amount > 0) {
            await runStatement(
                db,
                `UPDATE user_affiliates
                 SET aff_quota = aff_quota + ?, aff_frozen_quota = MAX(0, aff_frozen_quota - ?), updated_at = ?
                 WHERE user_id = ?`,
                [amount, amount, nowIso, row.user_id]
            );
            await runStatement(
                db,
                `UPDATE user_affiliate_ledger
                 SET frozen_until = NULL, updated_at = ?
                 WHERE user_id = ? AND action = 'accrue' AND frozen_until IS NOT NULL AND frozen_until <= ?`,
                [nowIso, row.user_id, nowIso]
            );
            usersThawed++;
            totalThawed += amount;
        } else {
            await runStatement(
                db,
                `UPDATE user_affiliate_ledger
                 SET frozen_until = NULL, updated_at = ?
                 WHERE user_id = ? AND action = 'accrue' AND frozen_until IS NOT NULL AND frozen_until <= ?`,
                [nowIso, row.user_id, nowIso]
            );
        }
    }

    return { users_thawed: usersThawed, total_thawed: totalThawed };
}

export async function runScheduledMaintenance(
    env: CronMaintenanceEnv,
    nowMs = Date.now(),
    fetchImpl: typeof fetch = globalThis.fetch
): Promise<ScheduledMaintenanceResult> {
    if (!env.DB) {
        return emptyResult(true);
    }
    const db = env.DB;

    const channel_monitors = await runJobWithHeartbeat(
        db,
        "channel_monitors",
        nowMs,
        { checked: 0, failed: 0 },
        () => runChannelMonitorsJob(db, nowMs, fetchImpl)
    );
    const scheduled_test_plans = await runJobWithHeartbeat(
        db,
        "scheduled_test_plans",
        nowMs,
        { executed: 0, succeeded: 0, failed: 0, recovered: 0 },
        () => runScheduledTestPlansJob(db, nowMs, fetchImpl)
    );
    const usage_cleanup_tasks = await runJobWithHeartbeat(
        db,
        "usage_cleanup_tasks",
        nowMs,
        { processed: 0, deleted_rows: 0, failed: 0 },
        () => runUsageCleanupTasksJob(db, nowMs)
    );
    const expire_subscriptions_and_orders = await runJobWithHeartbeat(
        db,
        "expire_subscriptions_and_orders",
        nowMs,
        { expired_subscriptions: 0, expired_orders: 0 },
        () => runExpireSubscriptionsAndOrdersJob(db, nowMs)
    );
    const affiliate_thaw = await runJobWithHeartbeat(
        db,
        "affiliate_thaw",
        nowMs,
        { users_thawed: 0, total_thawed: 0 },
        () => runAffiliateThawJob(db, nowMs)
    );

    return {
        channel_monitors,
        scheduled_test_plans,
        usage_cleanup_tasks,
        expire_subscriptions_and_orders,
        affiliate_thaw,
    };
}
