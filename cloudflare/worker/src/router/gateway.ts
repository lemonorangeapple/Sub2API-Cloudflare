import type { D1Database, D1Value } from "../types/d1.ts";
import { allRows, firstRow, runStatement } from "../repositories/d1.ts";
import { classifyBackendRoute } from "../routes.ts";
import { routerError } from "./responses.ts";
import {
    checkKeyAccessAndLimits,
    createSseUsageTapStream,
    extractClientIp,
    extractUsageFromJson,
    gatewayError,
    handleApiKeyUsageQuery,
    handleBatchImageGatewayRoute,
    lookupGatewayKey,
    recordGatewayOpsError,
    recordGatewayUsage,
    resolveModelMapping,
    type GatewayKeyRow,
} from "../services/gateway-billing.ts";

interface GatewayEnv {
    DB?: D1Database;
    ANTIGRAVITY_OAUTH_CLIENT_SECRET?: string;
    GEMINI_OAUTH_CLIENT_SECRET?: string;
}

interface GatewayAccountRow {
    id: number;
    platform: string;
    type: string;
    credentials: string;
    extra: string;
    rate_multiplier: number;
}

const GATEWAY_FAMILIES = new Set([
    "v1", "v1beta", "responses", "alpha-search", "images", "videos",
    "chat-completions", "embeddings", "antigravity", "backend-api"
]);

const DEFAULT_OAUTH_CONFIG: Record<string, { tokenUrl: string; defaultClientId: string }> = {
    openai: { tokenUrl: "https://auth.openai.com/oauth/token", defaultClientId: "app_EMoamEEZ73f0CkXaXp7hrann" },
    grok: { tokenUrl: "https://auth.x.ai/oauth2/token", defaultClientId: "b1a00492-073a-47ea-816f-4c329264a828" },
    gemini: { tokenUrl: "https://oauth2.googleapis.com/token", defaultClientId: "681255809395-oo8ft2oprdrnp9e3aqf6av3hmdib135j.apps.googleusercontent.com" },
    antigravity: { tokenUrl: "https://oauth2.googleapis.com/token", defaultClientId: "1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com" },
    anthropic: { tokenUrl: "https://console.anthropic.com/v1/oauth/token", defaultClientId: "9d1c250a-e61b-44d9-88ed-5944d1962f5e" },
};

export async function routeGateway(
    request: Request,
    env: GatewayEnv,
    ctx?: { waitUntil(promise: Promise<unknown>): void }
): Promise<Response | null> {
    const url = new URL(request.url);
    const family = classifyBackendRoute(url.pathname);
    if (family === null || !GATEWAY_FAMILIES.has(family)) return null;
    if (env.DB === undefined) return routerError(503, "database_not_configured", "Configure the Cloudflare D1 DB binding");

    const nowMs = Date.now();
    const rawKey = readApiKey(request, url);
    if (rawKey === "") return gatewayError(401, "invalid_api_key", "Missing API key");

    const keyRow = await lookupGatewayKey(env.DB, rawKey);

    if (url.pathname === "/v1/usage") {
        if (request.method !== "GET") {
            return routerError(405, "method_not_allowed", "/v1/usage requires GET", { allow: "GET" });
        }
        if (keyRow === null) return gatewayError(401, "invalid_api_key", "Invalid API key");
        return handleApiKeyUsageQuery(request, env.DB, keyRow, nowMs);
    }

    if (url.pathname.startsWith("/v1/images/batches")) {
        if (keyRow === null) return gatewayError(401, "invalid_api_key", "Invalid API key");
        const access = await checkKeyAccessAndLimits(env.DB, request, keyRow, nowMs);
        if (!access.allowed && access.response) return access.response;
        const batchResp = await handleBatchImageGatewayRoute(request, url, env.DB, keyRow, nowMs);
        if (batchResp !== null) return batchResp;
    }

    // Only inference endpoints are proxied. Upstream accounts are shared between
    // tenants, so management/storage endpoints (files, batches, stored responses,
    // assistants, vector stores, ...) must never be reachable with a user key.
    if (!isAllowedGatewayEndpoint(request.method, url.pathname)) {
        return gatewayError(404, "unsupported_endpoint", "This endpoint is not supported by the gateway");
    }

    let rawBodyText: string | null = null;
    let rawBodyBytes: ArrayBuffer | null = null;
    let bodyJson: Record<string, unknown> | null = null;

    if (request.method !== "GET" && request.method !== "HEAD") {
        const contentType = request.headers.get("content-type")?.toLowerCase() ?? "";
        if (contentType.includes("application/json")) {
            rawBodyText = await request.text();
            if (rawBodyText.trim() !== "") {
                try {
                    const parsed = JSON.parse(rawBodyText);
                    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
                        bodyJson = parsed as Record<string, unknown>;
                    }
                } catch {
                    bodyJson = null;
                }
            }
        } else {
            rawBodyBytes = await request.arrayBuffer();
        }
    }

    const access = await checkKeyAccessAndLimits(env.DB, request, keyRow, nowMs, bodyJson);
    if (!access.allowed) return access.response!;
    const validKey = keyRow!;

    const requestedModel = inferRequestedModel(url.pathname, bodyJson);
    const streamRequested = bodyJson?.stream === true;
    const preferredPlatforms = inferPreferredPlatforms(url.pathname, requestedModel, validKey.group_platform);
    const candidates = await selectCandidateAccounts(env.DB, validKey.group_id, preferredPlatforms, url.pathname, nowMs);
    if (candidates.length === 0) {
        return gatewayError(503, "no_available_account", "No schedulable upstream account is available");
    }

    const requestId = crypto.randomUUID();
    const userAgent = request.headers.get("user-agent");
    const waitUntil = ctx ? (p: Promise<unknown>) => ctx.waitUntil(p) : undefined;
    let lastErrorResponse: Response | null = null;
    let lastErrorMessage = "Upstream request failed";

    for (const account of candidates) {
        let credentials = parseObject(account.credentials);
        const extra = parseObject(account.extra);

        credentials = await refreshAccountOAuthIfNeeded(env.DB, env, account, credentials, false, nowMs);

        let upstreamModel = resolveModelMapping(
            requestedModel,
            credentials,
            extra,
            validKey.group_default_mapped_model
        );
        let attempt = 0;

        while (attempt < 2) {
            attempt += 1;
            let built: { url: URL; headers: Headers; body: BodyInit | null };
            try {
                built = buildUpstream(
                    request,
                    url,
                    account,
                    credentials,
                    extra,
                    bodyJson,
                    rawBodyText,
                    rawBodyBytes,
                    requestedModel,
                    upstreamModel
                );
            } catch (error) {
                lastErrorMessage = error instanceof Error ? error.message : "Invalid account configuration";
                break;
            }

            const startedAt = Date.now();
            try {
                const upstreamResp = await fetch(built.url, {
                    method: request.method,
                    headers: built.headers,
                    body: request.method === "GET" || request.method === "HEAD" ? undefined : built.body,
                    redirect: "manual",
                });
                const latencyMs = Math.max(0, Date.now() - startedAt);

                // Refresh and retry once on 401 for OAuth accounts
                if (upstreamResp.status === 401 && attempt === 1 && account.type === "oauth" && stringValue(credentials.refresh_token)) {
                    const refreshed = await refreshAccountOAuthIfNeeded(env.DB, env, account, credentials, true, Date.now());
                    if (stringValue(refreshed.access_token, refreshed.token) !== stringValue(credentials.access_token, credentials.token)) {
                        credentials = refreshed;
                        continue;
                    }
                }

                // Cooldown and failover on 429 / 529
                if (upstreamResp.status === 429 || upstreamResp.status === 529) {
                    const retryAfter = parseRetryAfterSeconds(upstreamResp.headers.get("retry-after"));
                    const errBodyText = await upstreamResp.text().catch(() => "");
                    await applyAccountCooldown(env.DB, account.id, upstreamResp.status, retryAfter, errBodyText);
                    await recordGatewayOpsError(env.DB, {
                        requestId,
                        keyRow: validKey,
                        accountId: account.id,
                        platform: account.platform,
                        requestedModel,
                        upstreamModel,
                        requestPath: url.pathname,
                        stream: streamRequested,
                        statusCode: upstreamResp.status,
                        errorPhase: "upstream",
                        errorType: upstreamResp.status === 429 ? "rate_limit" : "overload",
                        message: errBodyText || `Upstream returned ${upstreamResp.status}`,
                        durationMs: latencyMs,
                        clientIp: access.clientIp,
                        userAgent,
                        retryAfterSeconds: retryAfter,
                    });
                    lastErrorResponse = cloneErrorResponse(upstreamResp, errBodyText, account.id, latencyMs);
                    break;
                }

                // Failover on 5xx upstream errors
                if (upstreamResp.status >= 500) {
                    const errBodyText = await upstreamResp.text().catch(() => "");
                    await runStatement(
                        env.DB,
                        "UPDATE accounts SET error_message = ?, updated_at = ? WHERE id = ?",
                        [errBodyText.slice(0, 500) || `HTTP ${upstreamResp.status}`, new Date().toISOString(), account.id]
                    );
                    await recordGatewayOpsError(env.DB, {
                        requestId,
                        keyRow: validKey,
                        accountId: account.id,
                        platform: account.platform,
                        requestedModel,
                        upstreamModel,
                        requestPath: url.pathname,
                        stream: streamRequested,
                        statusCode: upstreamResp.status,
                        errorPhase: "upstream",
                        errorType: "upstream_5xx",
                        message: errBodyText || `Upstream returned ${upstreamResp.status}`,
                        durationMs: latencyMs,
                        clientIp: access.clientIp,
                        userAgent,
                    });
                    lastErrorResponse = cloneErrorResponse(upstreamResp, errBodyText, account.id, latencyMs);
                    break;
                }

                const respHeaders = new Headers(upstreamResp.headers);
                respHeaders.set("x-sub2api-account-id", String(account.id));
                respHeaders.set("x-sub2api-upstream-latency-ms", String(latencyMs));

                if (!upstreamResp.ok) {
                    const errText = await upstreamResp.text().catch(() => "");
                    const p = recordGatewayOpsError(env.DB, {
                        requestId,
                        keyRow: validKey,
                        accountId: account.id,
                        platform: account.platform,
                        requestedModel,
                        upstreamModel,
                        requestPath: url.pathname,
                        stream: streamRequested,
                        statusCode: upstreamResp.status,
                        errorPhase: "upstream",
                        errorType: "upstream_4xx",
                        message: errText || `Upstream returned ${upstreamResp.status}`,
                        durationMs: latencyMs,
                        clientIp: access.clientIp,
                        userAgent,
                    });
                    if (waitUntil) waitUntil(p); else await p;
                    return new Response(errText, {
                        status: upstreamResp.status,
                        statusText: upstreamResp.statusText,
                        headers: respHeaders,
                    });
                }

                const respContentType = upstreamResp.headers.get("content-type")?.toLowerCase() ?? "";
                const commonUsageParams = {
                    requestId,
                    keyRow: validKey,
                    accountId: account.id,
                    accountRateMultiplier: account.rate_multiplier || 1,
                    requestedModel: requestedModel || upstreamModel || "unknown",
                    upstreamModel: upstreamModel || requestedModel || "unknown",
                    stream: streamRequested || respContentType.includes("text/event-stream"),
                    userAgent,
                    clientIp: access.clientIp,
                    subscription: access.subscription,
                    reset5hWindow: access.reset5hWindow,
                    reset1dWindow: access.reset1dWindow,
                    reset7dWindow: access.reset7dWindow,
                    nowMs: Date.now(),
                };

                if (respContentType.includes("text/event-stream") && upstreamResp.body) {
                    const tappedBody = createSseUsageTapStream(
                        upstreamResp.body,
                        account.platform.toLowerCase(),
                        startedAt,
                        async (usage, totalDurationMs, firstTokenMs) => {
                            await recordGatewayUsage(env.DB!, {
                                ...commonUsageParams,
                                usage,
                                durationMs: totalDurationMs,
                                firstTokenMs,
                                nowMs: Date.now(),
                            });
                        },
                        waitUntil
                    );
                    respHeaders.delete("content-length");
                    return new Response(tappedBody, {
                        status: upstreamResp.status,
                        statusText: upstreamResp.statusText,
                        headers: respHeaders,
                    });
                }

                if (respContentType.includes("application/json")) {
                    const text = await upstreamResp.text();
                    let parsed: unknown = null;
                    try { parsed = JSON.parse(text); } catch { parsed = null; }
                    const usage = extractUsageFromJson(account.platform.toLowerCase(), parsed);
                    const p = recordGatewayUsage(env.DB, {
                        ...commonUsageParams,
                        usage,
                        durationMs: latencyMs,
                        firstTokenMs: null,
                    });
                    if (waitUntil) waitUntil(p); else await p;
                    respHeaders.delete("content-length");
                    return new Response(text, {
                        status: upstreamResp.status,
                        statusText: upstreamResp.statusText,
                        headers: respHeaders,
                    });
                }

                // Binary / non-JSON response
                const p = recordGatewayUsage(env.DB, {
                    ...commonUsageParams,
                    usage: { inputTokens: 0, outputTokens: 0, cacheCreationTokens: 0, cacheReadTokens: 0, imageCount: 0 },
                    durationMs: latencyMs,
                    firstTokenMs: null,
                });
                if (waitUntil) waitUntil(p); else await p;
                return new Response(upstreamResp.body, {
                    status: upstreamResp.status,
                    statusText: upstreamResp.statusText,
                    headers: respHeaders,
                });
            } catch (error) {
                const msg = error instanceof Error ? error.message : "Upstream request failed";
                lastErrorMessage = msg;
                const latencyMs = Math.max(0, Date.now() - startedAt);
                await runStatement(
                    env.DB,
                    "UPDATE accounts SET error_message = ?, updated_at = ? WHERE id = ?",
                    [msg.slice(0, 500), new Date().toISOString(), account.id]
                );
                await recordGatewayOpsError(env.DB, {
                    requestId,
                    keyRow: validKey,
                    accountId: account.id,
                    platform: account.platform,
                    requestedModel,
                    upstreamModel,
                    requestPath: url.pathname,
                    stream: streamRequested,
                    statusCode: 502,
                    errorPhase: "upstream",
                    errorType: "network_error",
                    message: msg,
                    durationMs: latencyMs,
                    clientIp: access.clientIp,
                    userAgent,
                });
                break;
            }
        }
    }

    if (lastErrorResponse !== null) return lastErrorResponse;
    return gatewayError(502, "upstream_error", lastErrorMessage);
}

function cloneErrorResponse(resp: Response, bodyText: string, accountId: number, latencyMs: number): Response {
    const headers = new Headers(resp.headers);
    headers.set("x-sub2api-account-id", String(accountId));
    headers.set("x-sub2api-upstream-latency-ms", String(latencyMs));
    headers.delete("content-length");
    return new Response(bodyText, { status: resp.status, statusText: resp.statusText, headers });
}

function readApiKey(request: Request, url: URL): string {
    const authorization = request.headers.get("authorization")?.trim() ?? "";
    if (authorization.toLowerCase().startsWith("bearer ")) return authorization.slice(7).trim();
    const headerKey = (
        request.headers.get("x-api-key")
        ?? request.headers.get("api-key")
        ?? request.headers.get("x-goog-api-key")
        ?? ""
    ).trim();
    if (headerKey) return headerKey;
    return url.searchParams.get("key")?.trim() ?? "";
}

const GEMINI_ACTIONS = "generateContent|streamGenerateContent|countTokens|embedContent|batchEmbedContents";

const ALLOWED_GATEWAY_ENDPOINTS: Readonly<Record<string, readonly RegExp[]>> = {
    GET: [
        /^\/v1\/models(?:\/[^/:]+)?$/u,
        /^\/v1beta\/models(?:\/[^/:]+)?$/u,
        /^\/antigravity\/models$/u,
        /^\/antigravity\/v1\/models(?:\/[^/:]+)?$/u,
        /^\/antigravity\/v1beta\/models(?:\/[^/:]+)?$/u,
    ],
    POST: [
        /^(?:\/antigravity)?\/v1\/messages(?:\/count_tokens)?$/u,
        /^\/v1\/complete$/u,
        /^(?:\/v1)?\/chat\/completions$/u,
        /^\/v1\/completions$/u,
        /^(?:\/v1|\/backend-api\/codex)?\/responses(?:\/compact)?$/u,
        /^(?:\/v1)?\/embeddings$/u,
        /^(?:\/v1)?\/images\/(?:generations|edits)$/u,
        new RegExp(`^(?:/antigravity)?/v1beta/models/[^/:]+:(?:${GEMINI_ACTIONS})$`, "u"),
        new RegExp(`^/v1/models/[^/:]+:(?:${GEMINI_ACTIONS})$`, "u"),
        /^\/videos\/generations$/u,
        /^\/alpha\/search$/u,
    ],
};

export function isAllowedGatewayEndpoint(method: string, pathname: string): boolean {
    const patterns = ALLOWED_GATEWAY_ENDPOINTS[method.toUpperCase() === "HEAD" ? "GET" : method.toUpperCase()];
    return patterns !== undefined && patterns.some((pattern) => pattern.test(pathname));
}

function inferRequestedModel(pathname: string, bodyJson: Record<string, unknown> | null): string {
    if (bodyJson && typeof bodyJson.model === "string" && bodyJson.model.trim() !== "") {
        return bodyJson.model.trim();
    }
    const geminiMatch = /\/models\/([^/:]+)/u.exec(pathname);
    if (geminiMatch) return decodeURIComponent(geminiMatch[1]);
    return "";
}

function inferPreferredPlatforms(pathname: string, model: string, groupPlatform?: string | null): string[] {
    if (pathname.startsWith("/v1beta/")) return ["gemini", "antigravity"];
    if (pathname.startsWith("/antigravity/")) return ["antigravity", "anthropic"];
    if (pathname === "/v1/messages" || pathname.startsWith("/v1/messages/") || pathname === "/v1/complete") {
        if (groupPlatform === "openai") return ["openai", "anthropic", "antigravity"];
        return ["anthropic", "antigravity"];
    }
    const lower = model.toLowerCase();
    if (lower.startsWith("claude")) return ["anthropic", "antigravity"];
    if (lower.startsWith("gemini")) return ["gemini", "antigravity"];
    if (lower.startsWith("grok")) return ["grok"];
    if (lower.startsWith("gpt") || lower.startsWith("o1") || lower.startsWith("o3") || lower.startsWith("o4") || lower.includes("embedding") || lower.includes("dall-e")) {
        return ["openai"];
    }
    if (groupPlatform) return [groupPlatform.toLowerCase()];
    return [];
}

async function selectCandidateAccounts(
    db: D1Database,
    groupId: number | null,
    preferredPlatforms: string[],
    pathname: string,
    nowMs: number
): Promise<GatewayAccountRow[]> {
    const nowIso = new Date(nowMs).toISOString();
    const values: D1Value[] = [nowIso, nowIso, nowIso, nowIso];
    let groupClause = "";
    if (groupId !== null) {
        groupClause = "AND EXISTS (SELECT 1 FROM account_groups ag WHERE ag.account_id = a.id AND ag.group_id = ?)";
        values.push(groupId);
    } else {
        // Keys without a group must not reach accounts reserved for exclusive groups.
        groupClause = `AND NOT EXISTS (
            SELECT 1 FROM account_groups ag
            JOIN groups g ON g.id = ag.group_id
            WHERE ag.account_id = a.id AND g.is_exclusive = 1 AND g.deleted_at IS NULL
        )`;
    }
    let protocolClause = "";
    if (pathname.startsWith("/v1beta/")) {
        protocolClause = "AND a.platform IN ('gemini', 'antigravity')";
    }

    // A bare integer in ORDER BY is a column index in SQLite, so the rank term
    // is omitted entirely when there is no platform preference.
    let rankSql = "";
    if (preferredPlatforms.length > 0) {
        const cases = preferredPlatforms.map((p, idx) => {
            values.push(p);
            return `WHEN LOWER(a.platform) = ? THEN ${idx}`;
        });
        rankSql = `CASE ${cases.join(" ")} ELSE ${preferredPlatforms.length} END, `;
    }

    return allRows<GatewayAccountRow>(db, `
        SELECT a.id, a.platform, a.type, a.credentials, a.extra, a.rate_multiplier
        FROM accounts a
        WHERE a.deleted_at IS NULL
          AND a.status = 'active'
          AND a.schedulable = 1
          AND (a.expires_at IS NULL OR a.expires_at > ?)
          AND (a.rate_limit_reset_at IS NULL OR a.rate_limit_reset_at <= ?)
          AND (a.overload_until IS NULL OR a.overload_until <= ?)
          AND (a.temp_unschedulable_until IS NULL OR a.temp_unschedulable_until <= ?)
          ${groupClause}
          ${protocolClause}
        ORDER BY ${rankSql}a.priority ASC, COALESCE(a.last_used_at, a.created_at) ASC, a.id ASC
        LIMIT 5
    `, values);
}

function parseExpiresAtMs(credentials: Record<string, unknown>): number | null {
    const raw = credentials.expires_at ?? credentials.expiresAt ?? credentials.expiry;
    if (typeof raw === "number" && Number.isFinite(raw)) {
        return raw < 1e12 ? raw * 1000 : raw;
    }
    if (typeof raw === "string" && raw.trim() !== "") {
        const num = Number(raw.trim());
        if (Number.isFinite(num)) return num < 1e12 ? num * 1000 : num;
        const parsed = Date.parse(raw.trim());
        if (Number.isFinite(parsed)) return parsed;
    }
    return null;
}

async function refreshAccountOAuthIfNeeded(
    db: D1Database,
    env: GatewayEnv,
    account: GatewayAccountRow,
    credentials: Record<string, unknown>,
    force: boolean,
    nowMs: number
): Promise<Record<string, unknown>> {
    if (account.type !== "oauth") return credentials;
    const refreshToken = stringValue(credentials.refresh_token, credentials.refreshToken);
    if (!refreshToken) return credentials;

    const expiresMs = parseExpiresAtMs(credentials);
    if (!force && expiresMs !== null && expiresMs > nowMs + 300_000) {
        return credentials;
    }
    if (!force && expiresMs === null && stringValue(credentials.access_token, credentials.accessToken, credentials.token)) {
        return credentials;
    }

    const platform = account.platform.toLowerCase();
    const oauthCfg = DEFAULT_OAUTH_CONFIG[platform];
    if (!oauthCfg) return credentials;

    const clientId = stringValue(credentials.client_id, credentials.clientId) || oauthCfg.defaultClientId;
    if (!clientId) return credentials;

    const clientSecret = stringValue(credentials.client_secret, credentials.clientSecret)
        || (platform === "antigravity" ? (env.ANTIGRAVITY_OAUTH_CLIENT_SECRET?.trim() ?? "") : "")
        || (platform === "gemini" ? (env.GEMINI_OAUTH_CLIENT_SECRET?.trim() ?? "") : "");

    try {
        let resp: Response;
        if (platform === "anthropic") {
            resp = await fetch(oauthCfg.tokenUrl, {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify({
                    grant_type: "refresh_token",
                    refresh_token: refreshToken,
                    client_id: clientId,
                }),
            });
        } else {
            const params = new URLSearchParams({
                grant_type: "refresh_token",
                refresh_token: refreshToken,
                client_id: clientId,
            });
            if (clientSecret) params.set("client_secret", clientSecret);
            resp = await fetch(oauthCfg.tokenUrl, {
                method: "POST",
                headers: { "content-type": "application/x-www-form-urlencoded" },
                body: params.toString(),
            });
        }
        if (!resp.ok) return credentials;
        const data = await resp.json() as Record<string, unknown>;
        const newAccessToken = stringValue(data.access_token);
        if (!newAccessToken) return credentials;

        const expiresInSec = Number(data.expires_in ?? 3600);
        const newExpiresAt = new Date(nowMs + (Number.isFinite(expiresInSec) ? expiresInSec : 3600) * 1000).toISOString();
        const updatedCreds: Record<string, unknown> = {
            ...credentials,
            access_token: newAccessToken,
            ...(stringValue(data.refresh_token) ? { refresh_token: stringValue(data.refresh_token) } : {}),
            expires_at: newExpiresAt,
        };
        await runStatement(
            db,
            "UPDATE accounts SET credentials = ?, updated_at = ? WHERE id = ?",
            [JSON.stringify(updatedCreds), new Date(nowMs).toISOString(), account.id]
        );
        return updatedCreds;
    } catch {
        return credentials;
    }
}

function parseRetryAfterSeconds(headerVal: string | null): number | null {
    if (!headerVal) return null;
    const trimmed = headerVal.trim();
    const num = Number(trimmed);
    if (Number.isFinite(num) && num >= 0) return Math.ceil(num);
    const dateMs = Date.parse(trimmed);
    if (Number.isFinite(dateMs)) return Math.max(0, Math.ceil((dateMs - Date.now()) / 1000));
    return null;
}

async function applyAccountCooldown(
    db: D1Database,
    accountId: number,
    status: number,
    retryAfterSec: number | null,
    errMessage: string
): Promise<void> {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    let cooldownSec = status === 529 ? 60 : 5;
    try {
        const settingKey = status === 529 ? "overload_cooldown_settings" : "rate_limit_429_cooldown_settings";
        const row = await firstRow<{ value: string }>(db, "SELECT value FROM settings WHERE key = ?", [settingKey]);
        if (row?.value) {
            const parsed = JSON.parse(row.value) as { enabled?: boolean; cooldown_seconds?: number; cooldown_minutes?: number };
            if (parsed.enabled) {
                if (typeof parsed.cooldown_seconds === "number" && parsed.cooldown_seconds > 0) {
                    cooldownSec = parsed.cooldown_seconds;
                } else if (typeof parsed.cooldown_minutes === "number" && parsed.cooldown_minutes > 0) {
                    cooldownSec = parsed.cooldown_minutes * 60;
                }
            }
        }
    } catch {
        // Use defaults
    }
    if (retryAfterSec !== null && retryAfterSec > cooldownSec) {
        cooldownSec = retryAfterSec;
    }
    const resetIso = new Date(nowMs + cooldownSec * 1000).toISOString();
    if (status === 529) {
        await runStatement(
            db,
            "UPDATE accounts SET overload_until = ?, rate_limited_at = ?, error_message = ?, updated_at = ? WHERE id = ?",
            [resetIso, nowIso, errMessage.slice(0, 500) || "HTTP 529 overloaded", nowIso, accountId]
        );
    } else {
        await runStatement(
            db,
            "UPDATE accounts SET rate_limit_reset_at = ?, rate_limited_at = ?, error_message = ?, updated_at = ? WHERE id = ?",
            [resetIso, nowIso, errMessage.slice(0, 500) || "HTTP 429 rate limited", nowIso, accountId]
        );
    }
}

function buildUpstream(
    request: Request,
    incoming: URL,
    account: GatewayAccountRow,
    credentials: Record<string, unknown>,
    extra: Record<string, unknown>,
    bodyJson: Record<string, unknown> | null,
    rawBodyText: string | null,
    rawBodyBytes: ArrayBuffer | null,
    requestedModel: string,
    upstreamModel: string
): { url: URL; headers: Headers; body: BodyInit | null } {
    const platform = account.platform.toLowerCase();
    const defaultBase = platform === "anthropic" || platform === "antigravity"
        ? "https://api.anthropic.com"
        : platform === "gemini"
            ? "https://generativelanguage.googleapis.com"
            : platform === "grok"
                ? "https://api.x.ai"
                : "https://api.openai.com";
    const base = stringValue(credentials.base_url, credentials.baseUrl, extra.base_url, extra.baseUrl) || defaultBase;
    const upstream = new URL(base);
    upstream.pathname = joinPath(upstream.pathname, incoming.pathname);
    upstream.search = incoming.search;
    upstream.searchParams.delete("key");

    const headers = new Headers(request.headers);
    headers.delete("host");
    headers.delete("content-length");
    headers.delete("cf-connecting-ip");
    headers.delete("x-forwarded-for");
    headers.delete("x-real-ip");
    headers.delete("authorization");
    headers.delete("x-api-key");
    headers.delete("api-key");
    headers.delete("x-goog-api-key");

    const apiKeyToken = stringValue(credentials.api_key, credentials.apiKey);
    const oauthToken = stringValue(credentials.access_token, credentials.accessToken, credentials.token);
    const isOAuth = account.type === "oauth" || (apiKeyToken === "" && oauthToken !== "");
    const token = isOAuth ? (oauthToken || apiKeyToken) : (apiKeyToken || oauthToken);
    if (token === "") throw new Error(`Account ${account.id} has no upstream credential`);

    if (platform === "anthropic") {
        if (isOAuth) {
            headers.set("authorization", `Bearer ${token}`);
            const beta = headers.get("anthropic-beta") ?? "";
            const parts = beta.split(",").map((s) => s.trim()).filter(Boolean);
            if (!parts.includes("oauth-2025-04-20")) parts.push("oauth-2025-04-20");
            headers.set("anthropic-beta", parts.join(","));
        } else {
            headers.set("x-api-key", token);
        }
        if (!headers.has("anthropic-version")) headers.set("anthropic-version", "2023-06-01");
    } else if (platform === "gemini") {
        if (isOAuth) {
            headers.set("authorization", `Bearer ${token}`);
        } else {
            upstream.searchParams.set("key", token);
        }
    } else if (platform === "antigravity") {
        if (isOAuth) {
            headers.set("authorization", `Bearer ${token}`);
        } else {
            headers.set("x-api-key", token);
        }
        if (!headers.has("anthropic-version")) headers.set("anthropic-version", "2023-06-01");
    } else {
        headers.set("authorization", `Bearer ${token}`);
    }

    let outgoingBody: BodyInit | null = rawBodyBytes ?? rawBodyText;
    if (bodyJson !== null) {
        let modified = false;
        const patched: Record<string, unknown> = { ...bodyJson };
        if (upstreamModel && upstreamModel !== requestedModel && typeof patched.model === "string") {
            patched.model = upstreamModel;
            modified = true;
        }
        if (
            platform === "openai"
            && patched.stream === true
            && !patched.stream_options
            && incoming.pathname.includes("/chat/completions")
        ) {
            patched.stream_options = { include_usage: true };
            modified = true;
        }
        if (modified) {
            outgoingBody = JSON.stringify(patched);
        }
    }

    return { url: upstream, headers, body: outgoingBody };
}

function parseObject(value: string): Record<string, unknown> {
    try {
        const parsed = JSON.parse(value);
        return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) ? parsed as Record<string, unknown> : {};
    } catch {
        return {};
    }
}

function stringValue(...values: unknown[]): string {
    for (const value of values) if (typeof value === "string" && value.trim() !== "") return value.trim();
    return "";
}

function joinPath(base: string, path: string): string {
    const prefix = base === "/" ? "" : base.replace(/\/$/, "");
    const normalizedPath = path.replace(/^\//, "");
    const normalizedPrefix = prefix.replace(/^\//, "");
    if (normalizedPrefix !== "" && (normalizedPath === normalizedPrefix || normalizedPath.startsWith(`${normalizedPrefix}/`))) {
        return `/${normalizedPath}`;
    }
    const prefixSegment = normalizedPrefix.split("/").filter(Boolean).pop();
    if (prefixSegment && (normalizedPath === prefixSegment || normalizedPath.startsWith(`${prefixSegment}/`))) {
        return `${prefix}/${normalizedPath.slice(prefixSegment.length).replace(/^\//, "")}`;
    }
    return `${prefix}/${normalizedPath}`;
}
