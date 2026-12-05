import type { D1Database, D1Value } from "../types/d1.ts";
import { allRows, firstRow, runStatement } from "../repositories/d1.ts";
import { resolveDefaultModelPricing, type ModelPricingResult } from "./channel-pricing-catalog.ts";

export interface GatewayKeyRow {
    id: number;
    key: string;
    name: string;
    user_id: number;
    group_id: number | null;
    status: string;
    ip_whitelist: string | null;
    ip_blacklist: string | null;
    quota: number;
    quota_used: number;
    expires_at: string | null;
    rate_limit_5h: number;
    rate_limit_1d: number;
    rate_limit_7d: number;
    usage_5h: number;
    usage_1d: number;
    usage_7d: number;
    window_5h_start: string | null;
    window_1d_start: string | null;
    window_7d_start: string | null;
    user_status: string;
    user_balance: number;
    user_concurrency: number;
    user_rpm_limit: number;
    group_name?: string | null;
    group_platform?: string | null;
    group_rate_multiplier?: number | null;
    group_subscription_type?: string | null;
    group_daily_limit_usd?: number | null;
    group_weekly_limit_usd?: number | null;
    group_monthly_limit_usd?: number | null;
    group_default_mapped_model?: string | null;
    group_allow_batch_image?: number | null;
    group_row_id?: number | null;
    group_status?: string | null;
    group_is_exclusive?: number | null;
    group_user_allowed?: number | null;
}

export interface GatewaySubscriptionRow {
    id: number;
    user_id: number;
    group_id: number;
    status: string;
    expires_at: string;
    daily_window_start: string | null;
    weekly_window_start: string | null;
    monthly_window_start: string | null;
    daily_usage_usd: number;
    weekly_usage_usd: number;
    monthly_usage_usd: number;
}

export interface ExtractedUsage {
    inputTokens: number;
    outputTokens: number;
    cacheCreationTokens: number;
    cacheReadTokens: number;
    imageCount: number;
}

export interface AccessCheckResult {
    allowed: boolean;
    response?: Response;
    subscription: GatewaySubscriptionRow | null;
    clientIp: string;
    reset5hWindow: boolean;
    reset1dWindow: boolean;
    reset7dWindow: boolean;
}

const MS_5H = 5 * 3_600_000;
const MS_1D = 24 * 3_600_000;
const MS_7D = 7 * 24 * 3_600_000;
const MS_30D = 30 * 24 * 3_600_000;

export function gatewayError(status: number, code: string, message: string): Response {
    return new Response(JSON.stringify({ error: { message, type: code, code } }), {
        status,
        headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
    });
}

export function extractClientIp(request: Request): string {
    const cf = request.headers.get("cf-connecting-ip")?.trim();
    if (cf) return cf;
    const xff = request.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
    if (xff) return xff;
    return request.headers.get("x-real-ip")?.trim() ?? "";
}

function parseJsonStringArray(raw: string | null | undefined): string[] {
    if (!raw) return [];
    try {
        const parsed = JSON.parse(raw);
        return Array.isArray(parsed)
            ? parsed.filter((item): item is string => typeof item === "string" && item.trim() !== "").map((s) => s.trim())
            : [];
    } catch {
        return [];
    }
}

function ipv4ToInt(ip: string): number | null {
    const parts = ip.split(".");
    if (parts.length !== 4) return null;
    let out = 0;
    for (const part of parts) {
        if (!/^\d+$/.test(part)) return null;
        const n = Number(part);
        if (n < 0 || n > 255) return null;
        out = ((out << 8) | n) >>> 0;
    }
    return out;
}

function matchesIpRule(ip: string, rule: string): boolean {
    const normalizedRule = rule.trim();
    if (normalizedRule === "" || ip === "") return false;
    if (normalizedRule === "*" || normalizedRule === ip) return true;
    const slashIdx = normalizedRule.indexOf("/");
    if (slashIdx > 0) {
        const baseIp = ipv4ToInt(normalizedRule.slice(0, slashIdx));
        const targetIp = ipv4ToInt(ip);
        const prefix = Number(normalizedRule.slice(slashIdx + 1));
        if (baseIp !== null && targetIp !== null && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32) {
            const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
            return (baseIp & mask) === (targetIp & mask);
        }
    }
    if (normalizedRule.endsWith(".*")) {
        return ip.startsWith(normalizedRule.slice(0, -1));
    }
    return false;
}

function windowElapsed(windowStart: string | null, durationMs: number, nowMs: number): boolean {
    if (!windowStart) return false;
    const parsed = Date.parse(windowStart);
    return Number.isFinite(parsed) && nowMs - parsed >= durationMs;
}

export async function lookupGatewayKey(db: D1Database, rawKey: string): Promise<GatewayKeyRow | null> {
    return firstRow<GatewayKeyRow>(db, `
        SELECT k.id, k.key, k.name, k.user_id, k.group_id, k.status,
               k.ip_whitelist, k.ip_blacklist, k.quota, k.quota_used, k.expires_at,
               k.rate_limit_5h, k.rate_limit_1d, k.rate_limit_7d,
               k.usage_5h, k.usage_1d, k.usage_7d,
               k.window_5h_start, k.window_1d_start, k.window_7d_start,
               u.status AS user_status, u.balance AS user_balance,
               u.concurrency AS user_concurrency, u.rpm_limit AS user_rpm_limit,
               g.name AS group_name, g.platform AS group_platform,
               g.rate_multiplier AS group_rate_multiplier,
               g.subscription_type AS group_subscription_type,
               g.daily_limit_usd AS group_daily_limit_usd,
               g.weekly_limit_usd AS group_weekly_limit_usd,
               g.monthly_limit_usd AS group_monthly_limit_usd,
               g.default_mapped_model AS group_default_mapped_model,
               g.allow_batch_image_generation AS group_allow_batch_image,
               g.id AS group_row_id, g.status AS group_status,
               g.is_exclusive AS group_is_exclusive,
               EXISTS (
                   SELECT 1 FROM user_allowed_groups uag
                   WHERE uag.user_id = k.user_id AND uag.group_id = k.group_id
               ) AS group_user_allowed
        FROM api_keys k
        JOIN users u ON u.id = k.user_id AND u.deleted_at IS NULL
        LEFT JOIN groups g ON g.id = k.group_id AND g.deleted_at IS NULL
        WHERE k.key = ? AND k.deleted_at IS NULL
        LIMIT 1
    `, [rawKey]);
}

function extractTextFromBody(body: Record<string, unknown> | null): string {
    if (!body) return "";
    const parts: string[] = [];
    const visit = (value: unknown, depth: number) => {
        if (depth > 5 || parts.join(" ").length > 32768) return;
        if (typeof value === "string") {
            parts.push(value);
            return;
        }
        if (Array.isArray(value)) {
            for (const item of value) visit(item, depth + 1);
            return;
        }
        if (value && typeof value === "object") {
            const rec = value as Record<string, unknown>;
            for (const k of ["text", "content", "input", "prompt", "parts", "messages", "contents"]) {
                if (k in rec) visit(rec[k], depth + 1);
            }
        }
    };
    visit(body, 0);
    return parts.join("\n");
}

async function checkRiskControl(
    db: D1Database,
    keyRow: GatewayKeyRow,
    requestPath: string,
    bodyJson: Record<string, unknown> | null,
    nowIso: string
): Promise<Response | null> {
    try {
        const rows = await allRows<{ key: string; value: string }>(
            db,
            `SELECT key, value FROM settings WHERE key IN ('risk_control_enabled', 'content_moderation_config')`
        );
        const map: Record<string, string> = {};
        for (const r of rows) map[r.key] = r.value;
        if (map.risk_control_enabled !== "true") return null;
        if (!map.content_moderation_config) return null;
        const cfg = JSON.parse(map.content_moderation_config) as {
            enabled?: boolean;
            all_groups?: boolean;
            group_ids?: number[];
            blocked_keywords?: string[];
            keyword_blocking_mode?: string;
            block_status?: number;
            block_message?: string;
        };
        if (!cfg.enabled) return null;
        if (cfg.all_groups === false && keyRow.group_id !== null && Array.isArray(cfg.group_ids)) {
            if (!cfg.group_ids.includes(keyRow.group_id)) return null;
        }
        const keywords = Array.isArray(cfg.blocked_keywords)
            ? cfg.blocked_keywords.filter((k) => typeof k === "string" && k.trim() !== "")
            : [];
        if (keywords.length === 0) return null;
        const text = extractTextFromBody(bodyJson);
        if (!text) return null;
        const haystack = text.toLowerCase();
        const matched = keywords.find((kw) => haystack.includes(kw.trim().toLowerCase()));
        if (!matched) return null;

        // Best-effort moderation audit log
        try {
            await runStatement(db, `
                INSERT INTO content_moderation_logs (
                    request_id, user_id, api_key_id, api_key_name, group_id, group_name,
                    endpoint, provider, model, mode, action, flagged, matched_keyword,
                    input_excerpt, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'blocked', 1, ?, ?, ?)
            `, [
                crypto.randomUUID(),
                keyRow.user_id,
                keyRow.id,
                keyRow.name,
                keyRow.group_id,
                keyRow.group_name ?? "",
                requestPath,
                keyRow.group_platform ?? "",
                typeof bodyJson?.model === "string" ? bodyJson.model : "",
                cfg.keyword_blocking_mode ?? "keyword",
                matched,
                text.slice(0, 200),
                nowIso,
            ]);
        } catch {
            // Optional table or FK constraints shouldn't skip risk control block
        }

        const blockStatus = typeof cfg.block_status === "number" && cfg.block_status >= 400 && cfg.block_status < 600
            ? cfg.block_status
            : 403;
        return gatewayError(blockStatus, "content_moderation_blocked", cfg.block_message || "Request blocked by content moderation");
    } catch {
        return null;
    }
}

export async function checkKeyAccessAndLimits(
    db: D1Database,
    request: Request,
    keyRow: GatewayKeyRow | null,
    nowMs: number,
    bodyJson: Record<string, unknown> | null = null
): Promise<AccessCheckResult> {
    const clientIp = extractClientIp(request);
    if (keyRow === null) {
        return { allowed: false, response: gatewayError(401, "invalid_api_key", "Invalid API key"), subscription: null, clientIp, reset5hWindow: false, reset1dWindow: false, reset7dWindow: false };
    }
    if (keyRow.status !== "active" || keyRow.user_status !== "active") {
        return { allowed: false, response: gatewayError(403, "account_inactive", "API key or user is inactive"), subscription: null, clientIp, reset5hWindow: false, reset1dWindow: false, reset7dWindow: false };
    }
    if (keyRow.expires_at !== null && Date.parse(keyRow.expires_at) <= nowMs) {
        return { allowed: false, response: gatewayError(401, "api_key_expired", "API key has expired"), subscription: null, clientIp, reset5hWindow: false, reset1dWindow: false, reset7dWindow: false };
    }

    const blacklist = parseJsonStringArray(keyRow.ip_blacklist);
    if (clientIp !== "" && blacklist.some((rule) => matchesIpRule(clientIp, rule))) {
        return { allowed: false, response: gatewayError(403, "ip_not_allowed", "Client IP is blacklisted for this API key"), subscription: null, clientIp, reset5hWindow: false, reset1dWindow: false, reset7dWindow: false };
    }
    const whitelist = parseJsonStringArray(keyRow.ip_whitelist);
    if (whitelist.length > 0 && (clientIp === "" || !whitelist.some((rule) => matchesIpRule(clientIp, rule)))) {
        return { allowed: false, response: gatewayError(403, "ip_not_allowed", "Client IP is not in API key whitelist"), subscription: null, clientIp, reset5hWindow: false, reset1dWindow: false, reset7dWindow: false };
    }

    if (keyRow.quota > 0 && keyRow.quota_used >= keyRow.quota) {
        return { allowed: false, response: gatewayError(429, "quota_exceeded", "API key quota has been exhausted"), subscription: null, clientIp, reset5hWindow: false, reset1dWindow: false, reset7dWindow: false };
    }

    const reset5hWindow = windowElapsed(keyRow.window_5h_start, MS_5H, nowMs);
    const reset1dWindow = windowElapsed(keyRow.window_1d_start, MS_1D, nowMs);
    const reset7dWindow = windowElapsed(keyRow.window_7d_start, MS_7D, nowMs);
    const eff5h = reset5hWindow ? 0 : keyRow.usage_5h;
    const eff1d = reset1dWindow ? 0 : keyRow.usage_1d;
    const eff7d = reset7dWindow ? 0 : keyRow.usage_7d;

    if (keyRow.rate_limit_5h > 0 && eff5h >= keyRow.rate_limit_5h) {
        return { allowed: false, response: gatewayError(429, "rate_limit_exceeded", "5-hour API key rate limit exceeded"), subscription: null, clientIp, reset5hWindow, reset1dWindow, reset7dWindow };
    }
    if (keyRow.rate_limit_1d > 0 && eff1d >= keyRow.rate_limit_1d) {
        return { allowed: false, response: gatewayError(429, "rate_limit_exceeded", "Daily API key rate limit exceeded"), subscription: null, clientIp, reset5hWindow, reset1dWindow, reset7dWindow };
    }
    if (keyRow.rate_limit_7d > 0 && eff7d >= keyRow.rate_limit_7d) {
        return { allowed: false, response: gatewayError(429, "rate_limit_exceeded", "7-day API key rate limit exceeded"), subscription: null, clientIp, reset5hWindow, reset1dWindow, reset7dWindow };
    }

    const nowIso = new Date(nowMs).toISOString();
    let subscription: GatewaySubscriptionRow | null = null;
    if (keyRow.group_id !== null) {
        subscription = await firstRow<GatewaySubscriptionRow>(db, `
            SELECT id, user_id, group_id, status, expires_at,
                   daily_window_start, weekly_window_start, monthly_window_start,
                   daily_usage_usd, weekly_usage_usd, monthly_usage_usd
            FROM user_subscriptions
            WHERE user_id = ? AND group_id = ? AND status = 'active' AND deleted_at IS NULL
              AND (expires_at IS NULL OR expires_at > ?)
            ORDER BY expires_at DESC
            LIMIT 1
        `, [keyRow.user_id, keyRow.group_id, nowIso]);
    }

    if (keyRow.group_id !== null) {
        const groupUsable = keyRow.group_row_id !== null && keyRow.group_row_id !== undefined
            && keyRow.group_status === "active";
        const groupAuthorized = !keyRow.group_is_exclusive
            || Boolean(keyRow.group_user_allowed)
            || subscription !== null;
        if (!groupUsable || !groupAuthorized) {
            return { allowed: false, response: gatewayError(403, "group_not_allowed", "API key group is unavailable or not permitted for this user"), subscription: null, clientIp, reset5hWindow, reset1dWindow, reset7dWindow };
        }
    }

    if (subscription !== null) {
        const subDaily = windowElapsed(subscription.daily_window_start, MS_1D, nowMs) ? 0 : subscription.daily_usage_usd;
        const subWeekly = windowElapsed(subscription.weekly_window_start, MS_7D, nowMs) ? 0 : subscription.weekly_usage_usd;
        const subMonthly = windowElapsed(subscription.monthly_window_start, MS_30D, nowMs) ? 0 : subscription.monthly_usage_usd;
        if (keyRow.group_daily_limit_usd && keyRow.group_daily_limit_usd > 0 && subDaily >= keyRow.group_daily_limit_usd) {
            return { allowed: false, response: gatewayError(429, "subscription_quota_exceeded", "Daily subscription limit exceeded"), subscription, clientIp, reset5hWindow, reset1dWindow, reset7dWindow };
        }
        if (keyRow.group_weekly_limit_usd && keyRow.group_weekly_limit_usd > 0 && subWeekly >= keyRow.group_weekly_limit_usd) {
            return { allowed: false, response: gatewayError(429, "subscription_quota_exceeded", "Weekly subscription limit exceeded"), subscription, clientIp, reset5hWindow, reset1dWindow, reset7dWindow };
        }
        if (keyRow.group_monthly_limit_usd && keyRow.group_monthly_limit_usd > 0 && subMonthly >= keyRow.group_monthly_limit_usd) {
            return { allowed: false, response: gatewayError(429, "subscription_quota_exceeded", "Monthly subscription limit exceeded"), subscription, clientIp, reset5hWindow, reset1dWindow, reset7dWindow };
        }
    } else if (keyRow.user_balance <= 0) {
        return { allowed: false, response: gatewayError(402, "insufficient_balance", "Insufficient account balance"), subscription: null, clientIp, reset5hWindow, reset1dWindow, reset7dWindow };
    }

    const requestPath = new URL(request.url).pathname;
    const riskRejection = await checkRiskControl(db, keyRow, requestPath, bodyJson, nowIso);
    if (riskRejection !== null) {
        return { allowed: false, response: riskRejection, subscription, clientIp, reset5hWindow, reset1dWindow, reset7dWindow };
    }

    return { allowed: true, subscription, clientIp, reset5hWindow, reset1dWindow, reset7dWindow };
}

export function resolveModelMapping(
    requestedModel: string,
    credentials: Record<string, unknown>,
    extra: Record<string, unknown>,
    groupDefaultMappedModel?: string | null
): string {
    if (!requestedModel) return groupDefaultMappedModel?.trim() || requestedModel;
    const mapping = (credentials.model_mapping ?? extra.model_mapping) as Record<string, unknown> | undefined;
    if (mapping && typeof mapping === "object" && !Array.isArray(mapping)) {
        const exact = mapping[requestedModel];
        if (typeof exact === "string" && exact.trim() !== "") return exact.trim();
        const wildcard = mapping["*"];
        if (typeof wildcard === "string" && wildcard.trim() !== "") return wildcard.trim();
    }
    return groupDefaultMappedModel?.trim() || requestedModel;
}

export function extractUsageFromJson(platform: string, payload: unknown): ExtractedUsage {
    const empty: ExtractedUsage = { inputTokens: 0, outputTokens: 0, cacheCreationTokens: 0, cacheReadTokens: 0, imageCount: 0 };
    if (!payload || typeof payload !== "object") return empty;
    const rec = payload as Record<string, unknown>;

    // Gemini usageMetadata
    if (rec.usageMetadata && typeof rec.usageMetadata === "object") {
        const um = rec.usageMetadata as Record<string, unknown>;
        const prompt = Number(um.promptTokenCount ?? 0) || 0;
        const candidates = Number(um.candidatesTokenCount ?? 0) || 0;
        const thoughts = Number(um.thoughtsTokenCount ?? 0) || 0;
        const cached = Number(um.cachedContentTokenCount ?? 0) || 0;
        return {
            inputTokens: Math.max(0, prompt - cached),
            outputTokens: candidates + thoughts,
            cacheCreationTokens: 0,
            cacheReadTokens: cached,
            imageCount: 0,
        };
    }

    // OpenAI Chat / Responses / Anthropic Messages
    const rawUsage = (rec.usage && typeof rec.usage === "object"
        ? rec.usage
        : (rec.response && typeof rec.response === "object" && (rec.response as Record<string, unknown>).usage && typeof (rec.response as Record<string, unknown>).usage === "object"
            ? (rec.response as Record<string, unknown>).usage
            : null)) as Record<string, unknown> | null;
    if (!rawUsage) {
        // Image generation responses
        if (Array.isArray(rec.data)) {
            return { ...empty, imageCount: rec.data.length };
        }
        return empty;
    }

    if (platform === "anthropic" || platform === "antigravity") {
        const input = Number(rawUsage.input_tokens ?? rawUsage.prompt_tokens ?? 0) || 0;
        const output = Number(rawUsage.output_tokens ?? rawUsage.completion_tokens ?? 0) || 0;
        const cacheCreate = Number(rawUsage.cache_creation_input_tokens ?? 0) || 0;
        const cacheRead = Number(rawUsage.cache_read_input_tokens ?? 0) || 0;
        return {
            inputTokens: input,
            outputTokens: output,
            cacheCreationTokens: cacheCreate,
            cacheReadTokens: cacheRead,
            imageCount: 0,
        };
    }

    // OpenAI / Grok / generic
    const promptDetails = rawUsage.prompt_tokens_details as Record<string, unknown> | undefined;
    const inputDetails = rawUsage.input_tokens_details as Record<string, unknown> | undefined;
    const cached = Number(promptDetails?.cached_tokens ?? inputDetails?.cached_tokens ?? rawUsage.cache_read_input_tokens ?? 0) || 0;
    const totalInput = Number(rawUsage.prompt_tokens ?? rawUsage.input_tokens ?? 0) || 0;
    const output = Number(rawUsage.completion_tokens ?? rawUsage.output_tokens ?? 0) || 0;
    return {
        inputTokens: Math.max(0, totalInput - cached),
        outputTokens: output,
        cacheCreationTokens: Number(rawUsage.cache_creation_input_tokens ?? 0) || 0,
        cacheReadTokens: cached,
        imageCount: 0,
    };
}

export function createSseUsageTapStream(
    body: ReadableStream<Uint8Array>,
    platform: string,
    startedAt: number,
    onComplete: (usage: ExtractedUsage, durationMs: number, firstTokenMs: number | null) => Promise<void>,
    waitUntil?: (p: Promise<unknown>) => void
): ReadableStream<Uint8Array> {
    const decoder = new TextDecoder();
    let buffer = "";
    let firstTokenMs: number | null = null;
    const accum: ExtractedUsage = { inputTokens: 0, outputTokens: 0, cacheCreationTokens: 0, cacheReadTokens: 0, imageCount: 0 };

    const processLine = (rawLine: string) => {
        const line = rawLine.trim();
        if (!line.startsWith("data:")) return;
        const dataStr = line.slice(5).trim();
        if (dataStr === "" || dataStr === "[DONE]") return;
        if (firstTokenMs === null) {
            firstTokenMs = Math.max(0, Date.now() - startedAt);
        }
        try {
            const parsed = JSON.parse(dataStr) as Record<string, unknown>;
            // Anthropic message_start carries usage inside message.usage
            if (parsed.type === "message_start" && parsed.message && typeof parsed.message === "object") {
                const msgUsage = extractUsageFromJson("anthropic", parsed.message);
                if (msgUsage.inputTokens > 0) accum.inputTokens = msgUsage.inputTokens;
                if (msgUsage.cacheCreationTokens > 0) accum.cacheCreationTokens = msgUsage.cacheCreationTokens;
                if (msgUsage.cacheReadTokens > 0) accum.cacheReadTokens = msgUsage.cacheReadTokens;
                if (msgUsage.outputTokens > 0) accum.outputTokens = msgUsage.outputTokens;
                return;
            }
            const next = extractUsageFromJson(platform, parsed);
            if (next.inputTokens > 0) accum.inputTokens = next.inputTokens;
            if (next.outputTokens > 0) accum.outputTokens = next.outputTokens;
            if (next.cacheCreationTokens > 0) accum.cacheCreationTokens = next.cacheCreationTokens;
            if (next.cacheReadTokens > 0) accum.cacheReadTokens = next.cacheReadTokens;
            if (next.imageCount > 0) accum.imageCount = next.imageCount;
        } catch {
            // Ignore partial / non-JSON SSE chunks
        }
    };

    const transformer = new TransformStream<Uint8Array, Uint8Array>({
        transform(chunk, controller) {
            controller.enqueue(chunk);
            buffer += decoder.decode(chunk, { stream: true });
            const lines = buffer.split("\n");
            buffer = lines.pop() ?? "";
            for (const line of lines) processLine(line);
        },
        async flush() {
            buffer += decoder.decode();
            if (buffer) {
                for (const line of buffer.split("\n")) processLine(line);
            }
            const durationMs = Math.max(0, Date.now() - startedAt);
            const promise = onComplete(accum, durationMs, firstTokenMs).catch(() => undefined);
            if (waitUntil) {
                waitUntil(promise);
            } else {
                await promise;
            }
        },
    });

    return body.pipeThrough(transformer);
}

async function resolveChannelPricing(
    db: D1Database,
    groupId: number | null,
    modelsToTry: string[]
): Promise<{ channelId: number | null; billingMode: string; perRequestPrice: number | null; pricing: ModelPricingResult }> {
    if (groupId !== null) {
        try {
            const rows = await allRows<{
                channel_id: number;
                models: string;
                input_price: number | null;
                output_price: number | null;
                cache_write_price: number | null;
                cache_read_price: number | null;
                image_output_price: number | null;
                billing_mode: string;
                per_request_price: number | null;
            }>(db, `
                SELECT cmp.channel_id, cmp.models, cmp.input_price, cmp.output_price,
                       cmp.cache_write_price, cmp.cache_read_price, cmp.image_output_price,
                       cmp.billing_mode, cmp.per_request_price
                FROM channel_model_pricing cmp
                JOIN channel_groups cg ON cg.channel_id = cmp.channel_id
                JOIN channels c ON c.id = cmp.channel_id AND c.status = 'active'
                WHERE cg.group_id = ?
            `, [groupId]);
            const candidates = modelsToTry.map((m) => m.trim().toLowerCase()).filter(Boolean);
            for (const row of rows) {
                const list = parseJsonStringArray(row.models).map((m) => m.toLowerCase());
                if (candidates.some((c) => list.includes(c)) || list.includes("*")) {
                    return {
                        channelId: row.channel_id,
                        billingMode: row.billing_mode || "token",
                        perRequestPrice: row.per_request_price,
                        pricing: {
                            found: true,
                            inputPrice: row.input_price ?? 0,
                            outputPrice: row.output_price ?? 0,
                            cacheWritePrice: row.cache_write_price,
                            cacheReadPrice: row.cache_read_price,
                            imageOutputPrice: row.image_output_price,
                        },
                    };
                }
            }
        } catch {
            // Optional table missing in minimal test schemas: fall back to catalog
        }
    }
    for (const m of modelsToTry) {
        const res = resolveDefaultModelPricing(m);
        if (res.found) {
            return { channelId: null, billingMode: "token", perRequestPrice: null, pricing: res };
        }
    }
    return { channelId: null, billingMode: "token", perRequestPrice: null, pricing: { found: false } };
}

export interface RecordUsageParams {
    requestId: string;
    keyRow: GatewayKeyRow;
    accountId: number;
    accountRateMultiplier: number;
    requestedModel: string;
    upstreamModel: string;
    usage: ExtractedUsage;
    stream: boolean;
    durationMs: number;
    firstTokenMs: number | null;
    userAgent: string | null;
    clientIp: string;
    subscription: GatewaySubscriptionRow | null;
    reset5hWindow: boolean;
    reset1dWindow: boolean;
    reset7dWindow: boolean;
    nowMs: number;
}

export async function recordGatewayUsage(db: D1Database, params: RecordUsageParams): Promise<void> {
    const nowIso = new Date(params.nowMs).toISOString();
    const { pricing, channelId, billingMode, perRequestPrice } = await resolveChannelPricing(
        db,
        params.keyRow.group_id,
        [params.upstreamModel, params.requestedModel]
    );

    let effectiveGroupRate = params.keyRow.group_rate_multiplier ?? 1;
    if (params.keyRow.group_id !== null) {
        try {
            const override = await firstRow<{ rate_multiplier: number | null }>(
                db,
                `SELECT rate_multiplier FROM user_group_rate_multipliers WHERE user_id = ? AND group_id = ? LIMIT 1`,
                [params.keyRow.user_id, params.keyRow.group_id]
            );
            if (override?.rate_multiplier !== null && override?.rate_multiplier !== undefined) {
                effectiveGroupRate = override.rate_multiplier;
            }
        } catch {
            // Optional table
        }
    }

    let inputCost = 0;
    let outputCost = 0;
    let cacheCreationCost = 0;
    let cacheReadCost = 0;
    let totalCost = 0;

    if (billingMode === "per_request" && perRequestPrice !== null && perRequestPrice > 0) {
        totalCost = perRequestPrice;
    } else if (pricing.found) {
        inputCost = params.usage.inputTokens * (pricing.inputPrice ?? 0);
        outputCost = params.usage.outputTokens * (pricing.outputPrice ?? 0);
        cacheCreationCost = params.usage.cacheCreationTokens * (pricing.cacheWritePrice ?? (pricing.inputPrice ?? 0) * 1.25);
        cacheReadCost = params.usage.cacheReadTokens * (pricing.cacheReadPrice ?? (pricing.inputPrice ?? 0) * 0.1);
        const imageCost = params.usage.imageCount * (pricing.imageOutputPrice ?? 0);
        totalCost = inputCost + outputCost + cacheCreationCost + cacheReadCost + imageCost;
    }

    const actualCost = totalCost * effectiveGroupRate * (params.accountRateMultiplier || 1);
    const billingType = params.subscription !== null ? 1 : 0;

    await runStatement(db, `
        INSERT INTO usage_logs (
            request_id, model, requested_model, upstream_model, channel_id, billing_mode,
            input_tokens, output_tokens, cache_creation_tokens, cache_read_tokens,
            input_cost, output_cost, cache_creation_cost, cache_read_cost, total_cost, actual_cost,
            rate_multiplier, account_rate_multiplier, billing_type, stream, duration_ms, first_token_ms,
            user_agent, ip_address, image_count, created_at, api_key_id, account_id, group_id, user_id, subscription_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `, [
        params.requestId,
        params.upstreamModel || params.requestedModel || "unknown",
        params.requestedModel || null,
        params.upstreamModel || null,
        channelId,
        billingMode,
        params.usage.inputTokens,
        params.usage.outputTokens,
        params.usage.cacheCreationTokens,
        params.usage.cacheReadTokens,
        inputCost,
        outputCost,
        cacheCreationCost,
        cacheReadCost,
        totalCost,
        actualCost,
        effectiveGroupRate,
        params.accountRateMultiplier || 1,
        billingType,
        params.stream ? 1 : 0,
        params.durationMs,
        params.firstTokenMs,
        params.userAgent,
        params.clientIp || null,
        params.usage.imageCount,
        nowIso,
        params.keyRow.id,
        params.accountId,
        params.keyRow.group_id,
        params.keyRow.user_id,
        params.subscription?.id ?? null,
    ]);

    const keySets: string[] = ["last_used_at = ?", "updated_at = ?", "quota_used = quota_used + ?"];
    const keyVals: D1Value[] = [nowIso, nowIso, actualCost];

    if (params.reset5hWindow || !params.keyRow.window_5h_start) {
        keySets.push("usage_5h = ?", "window_5h_start = ?");
        keyVals.push(actualCost, nowIso);
    } else {
        keySets.push("usage_5h = usage_5h + ?");
        keyVals.push(actualCost);
    }
    if (params.reset1dWindow || !params.keyRow.window_1d_start) {
        keySets.push("usage_1d = ?", "window_1d_start = ?");
        keyVals.push(actualCost, nowIso);
    } else {
        keySets.push("usage_1d = usage_1d + ?");
        keyVals.push(actualCost);
    }
    if (params.reset7dWindow || !params.keyRow.window_7d_start) {
        keySets.push("usage_7d = ?", "window_7d_start = ?");
        keyVals.push(actualCost, nowIso);
    } else {
        keySets.push("usage_7d = usage_7d + ?");
        keyVals.push(actualCost);
    }
    keyVals.push(params.keyRow.id);

    const ops: Array<Promise<unknown>> = [
        runStatement(db, `UPDATE api_keys SET ${keySets.join(", ")} WHERE id = ?`, keyVals),
        runStatement(db, `UPDATE accounts SET last_used_at = ?, updated_at = ?, error_message = NULL WHERE id = ?`, [nowIso, nowIso, params.accountId]),
    ];

    if (params.subscription !== null) {
        const subDailyReset = windowElapsed(params.subscription.daily_window_start, MS_1D, params.nowMs) || !params.subscription.daily_window_start;
        const subWeeklyReset = windowElapsed(params.subscription.weekly_window_start, MS_7D, params.nowMs) || !params.subscription.weekly_window_start;
        const subMonthlyReset = windowElapsed(params.subscription.monthly_window_start, MS_30D, params.nowMs) || !params.subscription.monthly_window_start;
        ops.push(runStatement(db, `
            UPDATE user_subscriptions
            SET daily_usage_usd = ${subDailyReset ? "?" : "daily_usage_usd + ?"},
                daily_window_start = ?,
                weekly_usage_usd = ${subWeeklyReset ? "?" : "weekly_usage_usd + ?"},
                weekly_window_start = ?,
                monthly_usage_usd = ${subMonthlyReset ? "?" : "monthly_usage_usd + ?"},
                monthly_window_start = ?,
                updated_at = ?
            WHERE id = ?
        `, [
            actualCost,
            subDailyReset ? nowIso : params.subscription.daily_window_start,
            actualCost,
            subWeeklyReset ? nowIso : params.subscription.weekly_window_start,
            actualCost,
            subMonthlyReset ? nowIso : params.subscription.monthly_window_start,
            nowIso,
            params.subscription.id,
        ]));
    } else if (actualCost > 0) {
        ops.push(runStatement(
            db,
            `UPDATE users SET balance = CASE WHEN balance - ? < 0 THEN 0 ELSE balance - ? END, updated_at = ? WHERE id = ?`,
            [actualCost, actualCost, nowIso, params.keyRow.user_id]
        ));
    }

    await Promise.all(ops);
}

export async function recordGatewayOpsError(
    db: D1Database,
    entry: {
        requestId: string;
        keyRow: GatewayKeyRow | null;
        accountId: number | null;
        platform: string;
        requestedModel: string;
        upstreamModel: string;
        requestPath: string;
        stream: boolean;
        statusCode: number;
        errorPhase: string;
        errorType: string;
        message: string;
        durationMs: number;
        clientIp: string;
        userAgent: string | null;
        retryAfterSeconds?: number | null;
    }
): Promise<void> {
    try {
        await runStatement(db, `
            INSERT INTO ops_error_logs (
                request_id, user_id, api_key_id, account_id, group_id, client_ip,
                platform, model, requested_model, upstream_model, request_path,
                stream, user_agent, error_phase, error_type, severity,
                status_code, upstream_status_code, error_message, upstream_error_message,
                retry_after_seconds, duration_ms, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `, [
            entry.requestId,
            entry.keyRow?.user_id ?? null,
            entry.keyRow?.id ?? null,
            entry.accountId,
            entry.keyRow?.group_id ?? null,
            entry.clientIp || null,
            entry.platform,
            entry.requestedModel || null,
            entry.requestedModel || null,
            entry.upstreamModel || null,
            entry.requestPath,
            entry.stream ? 1 : 0,
            entry.userAgent,
            entry.errorPhase,
            entry.errorType,
            entry.statusCode >= 500 ? "P1" : "P2",
            entry.statusCode,
            entry.statusCode,
            entry.message.slice(0, 500),
            entry.message.slice(0, 500),
            entry.retryAfterSeconds ?? null,
            entry.durationMs,
            new Date().toISOString(),
        ]);
    } catch {
        // Best-effort ops error recording
    }
}

export async function handleApiKeyUsageQuery(
    request: Request,
    db: D1Database,
    keyRow: GatewayKeyRow,
    nowMs = Date.now()
): Promise<Response> {
    const url = new URL(request.url);
    const daysRaw = Number.parseInt(url.searchParams.get("days") ?? "30", 10);
    const days = Number.isInteger(daysRaw) && daysRaw > 0 && daysRaw <= 365 ? daysRaw : 30;
    const startParam = url.searchParams.get("start_date")?.trim() ?? "";
    const endParam = url.searchParams.get("end_date")?.trim() ?? "";
    const nowIso = new Date(nowMs).toISOString();
    const todayStart = new Date(Date.UTC(new Date(nowMs).getUTCFullYear(), new Date(nowMs).getUTCMonth(), new Date(nowMs).getUTCDate())).toISOString();
    const rangeStart = startParam ? (startParam.includes("T") ? startParam : `${startParam}T00:00:00.000Z`) : null;
    const rangeEnd = endParam ? (endParam.includes("T") ? endParam : `${endParam}T23:59:59.999Z`) : null;
    const dailyStart = new Date(nowMs - days * MS_1D).toISOString();
    const minuteAgo = new Date(nowMs - 60_000).toISOString();

    let subscription: GatewaySubscriptionRow | null = null;
    if (keyRow.group_id !== null) {
        subscription = await firstRow<GatewaySubscriptionRow>(db, `
            SELECT id, user_id, group_id, status, expires_at,
                   daily_window_start, weekly_window_start, monthly_window_start,
                   daily_usage_usd, weekly_usage_usd, monthly_usage_usd
            FROM user_subscriptions
            WHERE user_id = ? AND group_id = ? AND status = 'active' AND deleted_at IS NULL
              AND (expires_at IS NULL OR expires_at > ?)
            ORDER BY expires_at DESC
            LIMIT 1
        `, [keyRow.user_id, keyRow.group_id, nowIso]);
    }

    const aggConditions = ["api_key_id = ?"];
    const aggVals: D1Value[] = [keyRow.id];
    if (rangeStart) { aggConditions.push("created_at >= ?"); aggVals.push(rangeStart); }
    if (rangeEnd) { aggConditions.push("created_at <= ?"); aggVals.push(rangeEnd); }
    const aggWhere = aggConditions.join(" AND ");

    const [todayRow, totalRow, rpmRow, modelRows, dailyRows] = await Promise.all([
        firstRow<{ requests: number; input_tokens: number; output_tokens: number; cache_creation_tokens: number; cache_read_tokens: number; cost: number; actual_cost: number }>(db, `
            SELECT COUNT(*) AS requests,
                   COALESCE(SUM(input_tokens), 0) AS input_tokens,
                   COALESCE(SUM(output_tokens), 0) AS output_tokens,
                   COALESCE(SUM(cache_creation_tokens), 0) AS cache_creation_tokens,
                   COALESCE(SUM(cache_read_tokens), 0) AS cache_read_tokens,
                   COALESCE(SUM(total_cost), 0) AS cost,
                   COALESCE(SUM(actual_cost), 0) AS actual_cost
            FROM usage_logs WHERE api_key_id = ? AND created_at >= ?
        `, [keyRow.id, todayStart]),
        firstRow<{ requests: number; input_tokens: number; output_tokens: number; cache_creation_tokens: number; cache_read_tokens: number; cost: number; actual_cost: number; avg_duration_ms: number | null }>(db, `
            SELECT COUNT(*) AS requests,
                   COALESCE(SUM(input_tokens), 0) AS input_tokens,
                   COALESCE(SUM(output_tokens), 0) AS output_tokens,
                   COALESCE(SUM(cache_creation_tokens), 0) AS cache_creation_tokens,
                   COALESCE(SUM(cache_read_tokens), 0) AS cache_read_tokens,
                   COALESCE(SUM(total_cost), 0) AS cost,
                   COALESCE(SUM(actual_cost), 0) AS actual_cost,
                   AVG(duration_ms) AS avg_duration_ms
            FROM usage_logs WHERE ${aggWhere}
        `, aggVals),
        firstRow<{ rpm: number; tpm: number }>(db, `
            SELECT COUNT(*) AS rpm,
                   COALESCE(SUM(input_tokens + output_tokens + cache_creation_tokens + cache_read_tokens), 0) AS tpm
            FROM usage_logs WHERE api_key_id = ? AND created_at >= ?
        `, [keyRow.id, minuteAgo]),
        allRows<{ model: string; requests: number; input_tokens: number; output_tokens: number; cache_creation_tokens: number; cache_read_tokens: number; cost: number; actual_cost: number }>(db, `
            SELECT COALESCE(NULLIF(requested_model, ''), model) AS model,
                   COUNT(*) AS requests,
                   COALESCE(SUM(input_tokens), 0) AS input_tokens,
                   COALESCE(SUM(output_tokens), 0) AS output_tokens,
                   COALESCE(SUM(cache_creation_tokens), 0) AS cache_creation_tokens,
                   COALESCE(SUM(cache_read_tokens), 0) AS cache_read_tokens,
                   COALESCE(SUM(total_cost), 0) AS cost,
                   COALESCE(SUM(actual_cost), 0) AS actual_cost
            FROM usage_logs WHERE ${aggWhere}
            GROUP BY COALESCE(NULLIF(requested_model, ''), model)
            ORDER BY actual_cost DESC
        `, aggVals),
        allRows<{ date: string; requests: number; input_tokens: number; output_tokens: number; cache_read_tokens: number; cache_write_tokens: number; cost: number; actual_cost: number }>(db, `
            SELECT substr(created_at, 1, 10) AS date,
                   COUNT(*) AS requests,
                   COALESCE(SUM(input_tokens), 0) AS input_tokens,
                   COALESCE(SUM(output_tokens), 0) AS output_tokens,
                   COALESCE(SUM(cache_read_tokens), 0) AS cache_read_tokens,
                   COALESCE(SUM(cache_creation_tokens), 0) AS cache_write_tokens,
                   COALESCE(SUM(total_cost), 0) AS cost,
                   COALESCE(SUM(actual_cost), 0) AS actual_cost
            FROM usage_logs
            WHERE api_key_id = ? AND created_at >= ?
            GROUP BY substr(created_at, 1, 10)
            ORDER BY date ASC
        `, [keyRow.id, dailyStart]),
    ]);

    const formatTotals = (row: typeof todayRow) => {
        const input = row?.input_tokens ?? 0;
        const output = row?.output_tokens ?? 0;
        const cc = row?.cache_creation_tokens ?? 0;
        const cr = row?.cache_read_tokens ?? 0;
        return {
            requests: row?.requests ?? 0,
            input_tokens: input,
            output_tokens: output,
            cache_creation_tokens: cc,
            cache_read_tokens: cr,
            total_tokens: input + output + cc + cr,
            cost: row?.cost ?? 0,
            actual_cost: row?.actual_cost ?? 0,
        };
    };

    const expired = keyRow.expires_at !== null && Date.parse(keyRow.expires_at) <= nowMs;
    const quotaExhausted = keyRow.quota > 0 && keyRow.quota_used >= keyRow.quota;
    const isQuotaLimited = keyRow.quota > 0 || keyRow.rate_limit_5h > 0 || keyRow.rate_limit_1d > 0 || keyRow.rate_limit_7d > 0;
    const effectiveStatus = expired ? "expired" : quotaExhausted ? "quota_exhausted" : keyRow.status;

    const rateLimits: Array<{ window: string; limit: number; used: number; reset_at: string | null }> = [];
    const pushWindow = (win: string, limit: number, used: number, start: string | null, durationMs: number) => {
        if (limit <= 0) return;
        const elapsed = windowElapsed(start, durationMs, nowMs);
        const startMs = start ? Date.parse(start) : NaN;
        const resetAt = !elapsed && Number.isFinite(startMs) ? new Date(startMs + durationMs).toISOString() : null;
        rateLimits.push({ window: win, limit, used: elapsed ? 0 : used, reset_at: resetAt });
    };
    pushWindow("5h", keyRow.rate_limit_5h, keyRow.usage_5h, keyRow.window_5h_start, MS_5H);
    pushWindow("1d", keyRow.rate_limit_1d, keyRow.usage_1d, keyRow.window_1d_start, MS_1D);
    pushWindow("7d", keyRow.rate_limit_7d, keyRow.usage_7d, keyRow.window_7d_start, MS_7D);

    const daysUntilExpiry = keyRow.expires_at
        ? Math.max(0, Math.ceil((Date.parse(keyRow.expires_at) - nowMs) / MS_1D))
        : null;

    const payload = {
        isValid: keyRow.status === "active" && keyRow.user_status === "active" && !expired && !quotaExhausted,
        mode: isQuotaLimited ? "quota_limited" : (subscription ? "subscription" : "balance"),
        status: effectiveStatus,
        planName: keyRow.group_name ?? (subscription ? "Subscription" : "Wallet Balance"),
        balance: keyRow.user_balance,
        remaining: keyRow.quota > 0 ? Math.max(0, keyRow.quota - keyRow.quota_used) : keyRow.user_balance,
        quota: keyRow.quota > 0
            ? { limit: keyRow.quota, used: keyRow.quota_used, remaining: Math.max(0, keyRow.quota - keyRow.quota_used) }
            : null,
        rate_limits: rateLimits,
        expires_at: keyRow.expires_at,
        days_until_expiry: daysUntilExpiry,
        subscription: subscription
            ? {
                daily_usage_usd: windowElapsed(subscription.daily_window_start, MS_1D, nowMs) ? 0 : subscription.daily_usage_usd,
                daily_limit_usd: keyRow.group_daily_limit_usd ?? 0,
                weekly_usage_usd: windowElapsed(subscription.weekly_window_start, MS_7D, nowMs) ? 0 : subscription.weekly_usage_usd,
                weekly_limit_usd: keyRow.group_weekly_limit_usd ?? 0,
                monthly_usage_usd: windowElapsed(subscription.monthly_window_start, MS_30D, nowMs) ? 0 : subscription.monthly_usage_usd,
                monthly_limit_usd: keyRow.group_monthly_limit_usd ?? 0,
                expires_at: subscription.expires_at,
            }
            : null,
        usage: {
            today: formatTotals(todayRow),
            total: formatTotals(totalRow),
            rpm: rpmRow?.rpm ?? 0,
            tpm: rpmRow?.tpm ?? 0,
            average_duration_ms: totalRow?.avg_duration_ms ?? 0,
        },
        model_stats: modelRows.map((m) => ({
            model: m.model,
            requests: m.requests,
            input_tokens: m.input_tokens,
            output_tokens: m.output_tokens,
            cache_creation_tokens: m.cache_creation_tokens,
            cache_read_tokens: m.cache_read_tokens,
            total_tokens: m.input_tokens + m.output_tokens + m.cache_creation_tokens + m.cache_read_tokens,
            cost: m.cost,
            actual_cost: m.actual_cost,
        })),
        daily_usage: dailyRows.map((d) => ({
            date: d.date,
            requests: d.requests,
            input_tokens: d.input_tokens,
            output_tokens: d.output_tokens,
            cache_read_tokens: d.cache_read_tokens,
            cache_write_tokens: d.cache_write_tokens,
            cost: d.cost,
            actual_cost: d.actual_cost,
        })),
    };

    return new Response(JSON.stringify(payload), {
        status: 200,
        headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
    });
}

function formatBatchJob(row: Record<string, unknown>) {
    const unixSec = (iso: unknown) => {
        if (typeof iso !== "string" || !iso) return null;
        const ms = Date.parse(iso);
        return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
    };
    return {
        id: row.batch_id,
        object: "image_batch",
        task_name: row.task_name ?? "",
        status: row.status,
        model: row.model,
        provider: row.provider,
        item_count: row.item_count ?? 0,
        success_count: row.success_count ?? 0,
        fail_count: row.fail_count ?? 0,
        estimated_cost: row.estimated_cost ?? 0,
        hold_amount: row.hold_amount ?? 0,
        actual_cost: row.actual_cost ?? null,
        created_at: unixSec(row.created_at) ?? 0,
        submitted_at: unixSec(row.submitted_at),
        settled_at: unixSec(row.settled_at),
        downloaded_at: unixSec(row.downloaded_at),
        output_deleted_at: unixSec(row.output_deleted_at),
    };
}

export async function handleBatchImageGatewayRoute(
    request: Request,
    url: URL,
    db: D1Database,
    keyRow: GatewayKeyRow,
    nowMs = Date.now()
): Promise<Response | null> {
    const pathname = url.pathname;
    if (!pathname.startsWith("/v1/images/batches")) return null;

    const jsonOk = (data: unknown, status = 200) => new Response(JSON.stringify(data), {
        status,
        headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
    });

    if (pathname === "/v1/images/batches/models" && request.method === "GET") {
        return jsonOk({
            object: "list",
            data: [
                { id: "gemini-2.5-flash-image", object: "model", provider: "gemini_api" },
                { id: "gpt-image-1", object: "model", provider: "openai" },
            ],
        });
    }

    if (pathname === "/v1/images/batches" && request.method === "GET") {
        const limitRaw = Number.parseInt(url.searchParams.get("limit") ?? "20", 10);
        const limit = Number.isInteger(limitRaw) && limitRaw > 0 && limitRaw <= 100 ? limitRaw : 20;
        const statusFilter = url.searchParams.get("status")?.trim();
        const taskName = url.searchParams.get("task_name")?.trim();
        const conds = ["user_id = ?", "user_deleted_at IS NULL"];
        const vals: D1Value[] = [keyRow.user_id];
        if (statusFilter) { conds.push("status = ?"); vals.push(statusFilter); }
        if (taskName) { conds.push("task_name LIKE ?"); vals.push(`%${taskName}%`); }
        const rows = await allRows<Record<string, unknown>>(db, `
            SELECT * FROM batch_image_jobs WHERE ${conds.join(" AND ")} ORDER BY id DESC LIMIT ?
        `, [...vals, limit + 1]);
        const hasMore = rows.length > limit;
        const sliced = rows.slice(0, limit).map(formatBatchJob);
        return jsonOk({ object: "list", data: sliced, has_more: hasMore });
    }

    if (pathname === "/v1/images/batches" && request.method === "POST") {
        let body: Record<string, unknown>;
        try {
            body = await request.json() as Record<string, unknown>;
        } catch {
            return gatewayError(400, "invalid_request", "Request body must be valid JSON");
        }
        const model = typeof body.model === "string" ? body.model.trim() : "";
        const items = Array.isArray(body.items) ? body.items : [];
        if (!model || items.length === 0) {
            return gatewayError(400, "invalid_request", "model and non-empty items are required");
        }
        if (keyRow.group_id !== null && keyRow.group_allow_batch_image === 0) {
            return gatewayError(403, "batch_image_disabled", "Batch image generation is not enabled for this group");
        }
        const idempotencyKey = request.headers.get("idempotency-key")?.trim() || null;
        if (idempotencyKey) {
            const existing = await firstRow<Record<string, unknown>>(
                db,
                `SELECT * FROM batch_image_jobs WHERE user_id = ? AND idempotency_key = ? AND user_deleted_at IS NULL LIMIT 1`,
                [keyRow.user_id, idempotencyKey]
            );
            if (existing) return jsonOk(formatBatchJob(existing), 200);
        }
        const nowIso = new Date(nowMs).toISOString();
        const batchId = `batch_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
        const provider = (typeof body.provider === "string" && body.provider.trim()) || (model.includes("gpt") ? "openai" : "gemini_api");
        const taskName = typeof body.task_name === "string" ? body.task_name.trim() : model;
        const estimatedCost = items.length * 0.04;

        await runStatement(db, `
            INSERT INTO batch_image_jobs (
                batch_id, user_id, api_key_id, provider, model, task_name, status,
                item_count, estimated_cost, hold_amount, currency, idempotency_key,
                created_at, updated_at, submitted_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, 'USD', ?, ?, ?, ?)
        `, [batchId, keyRow.user_id, keyRow.id, provider, model, taskName, items.length, estimatedCost, estimatedCost, idempotencyKey, nowIso, nowIso, nowIso]);

        for (let i = 0; i < items.length; i += 1) {
            const item = (items[i] && typeof items[i] === "object" ? items[i] : {}) as Record<string, unknown>;
            const customId = typeof item.custom_id === "string" && item.custom_id.trim() ? item.custom_id.trim() : `item_${i + 1}`;
            const promptPreview = typeof item.prompt === "string" ? item.prompt.slice(0, 200) : "";
            await runStatement(db, `
                INSERT INTO batch_image_items (job_id, custom_id, status, prompt_preview, image_count, created_at)
                VALUES (?, ?, 'queued', ?, 0, ?)
            `, [batchId, customId, promptPreview, nowIso]);
        }
        await runStatement(db, `INSERT INTO batch_image_events (job_id, event_type, payload, created_at) VALUES (?, 'created', ?, ?)`, [
            batchId,
            JSON.stringify({ item_count: items.length, model }),
            nowIso,
        ]);
        const created = await firstRow<Record<string, unknown>>(db, `SELECT * FROM batch_image_jobs WHERE batch_id = ?`, [batchId]);
        return jsonOk(formatBatchJob(created!), 201);
    }

    const cancelMatch = /^\/v1\/images\/batches\/([^/]+)\/cancel$/u.exec(pathname);
    if (cancelMatch && request.method === "POST") {
        const batchId = decodeURIComponent(cancelMatch[1]);
        const job = await firstRow<Record<string, unknown>>(db, `SELECT * FROM batch_image_jobs WHERE batch_id = ? AND user_id = ? AND user_deleted_at IS NULL`, [batchId, keyRow.user_id]);
        if (!job) return gatewayError(404, "not_found", "Batch image job not found");
        const nowIso = new Date(nowMs).toISOString();
        await runStatement(db, `UPDATE batch_image_jobs SET status = 'cancelled', updated_at = ?, finished_at = ? WHERE batch_id = ?`, [nowIso, nowIso, batchId]);
        await runStatement(db, `UPDATE batch_image_items SET status = 'cancelled' WHERE job_id = ? AND status IN ('queued', 'running')`, [batchId]);
        const updated = await firstRow<Record<string, unknown>>(db, `SELECT * FROM batch_image_jobs WHERE batch_id = ?`, [batchId]);
        return jsonOk(formatBatchJob(updated!));
    }

    const itemsMatch = /^\/v1\/images\/batches\/([^/]+)\/items$/u.exec(pathname);
    if (itemsMatch && request.method === "GET") {
        const batchId = decodeURIComponent(itemsMatch[1]);
        const job = await firstRow<Record<string, unknown>>(db, `SELECT * FROM batch_image_jobs WHERE batch_id = ? AND user_id = ? AND user_deleted_at IS NULL`, [batchId, keyRow.user_id]);
        if (!job) return gatewayError(404, "not_found", "Batch image job not found");
        const statusFilter = url.searchParams.get("status")?.trim();
        const rows = statusFilter
            ? await allRows<Record<string, unknown>>(db, `SELECT * FROM batch_image_items WHERE job_id = ? AND status = ? ORDER BY id ASC`, [batchId, statusFilter])
            : await allRows<Record<string, unknown>>(db, `SELECT * FROM batch_image_items WHERE job_id = ? ORDER BY id ASC`, [batchId]);
        return jsonOk({
            object: "list",
            data: rows.map((r) => ({
                batch_id: r.job_id,
                source_task_name: String(job.task_name ?? ""),
                custom_id: r.custom_id,
                status: r.status,
                prompt_preview: r.prompt_preview ?? null,
                mime_type: r.mime_type ?? null,
                file_extension: r.file_extension ?? null,
                image_count: r.image_count ?? 0,
                error: r.error_message ? { code: r.error_code ?? "error", message: r.error_message } : null,
            })),
            has_more: false,
        });
    }

    const idMatch = /^\/v1\/images\/batches\/([^/]+)$/u.exec(pathname);
    if (idMatch) {
        const batchId = decodeURIComponent(idMatch[1]);
        const job = await firstRow<Record<string, unknown>>(db, `SELECT * FROM batch_image_jobs WHERE batch_id = ? AND user_id = ? AND user_deleted_at IS NULL`, [batchId, keyRow.user_id]);
        if (!job) return gatewayError(404, "not_found", "Batch image job not found");
        if (request.method === "GET") return jsonOk(formatBatchJob(job));
        if (request.method === "DELETE") {
            const nowIso = new Date(nowMs).toISOString();
            await runStatement(db, `UPDATE batch_image_jobs SET user_deleted_at = ?, updated_at = ? WHERE batch_id = ?`, [nowIso, nowIso, batchId]);
            return jsonOk({ deleted: true, id: batchId });
        }
        return gatewayError(405, "method_not_allowed", "Method not allowed for batch image job");
    }

    const contentMatch = /^\/v1\/images\/batches\/([^/]+)\/(?:download|items\/[^/]+\/content)$/u.exec(pathname);
    if (contentMatch && request.method === "GET") {
        const batchId = decodeURIComponent(contentMatch[1]);
        const job = await firstRow<Record<string, unknown>>(db, `SELECT * FROM batch_image_jobs WHERE batch_id = ? AND user_id = ? AND user_deleted_at IS NULL`, [batchId, keyRow.user_id]);
        if (!job) return gatewayError(404, "not_found", "Batch image job not found");
        return gatewayError(409, "batch_output_not_ready", "Batch job outputs have not been generated yet");
    }

    return gatewayError(404, "not_found", "Unknown batch image endpoint");
}
