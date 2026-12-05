import { D1AuthSessionRepository } from "../repositories/auth-sessions.ts";
import { D1AuthUserRepository } from "../repositories/auth-users.ts";
import { AccessAuthError, AccessAuthService } from "../services/access-auth.ts";
import { D1OpsRepositoryImpl } from "../repositories/ops.ts";
import { D1OpsService, OpsError } from "../services/ops.ts";
import { AuthTokenService } from "../services/auth-tokens.ts";
import { Hs256JwtSigner, Hs256JwtVerifier } from "../services/jwt.ts";
import type { D1Database } from "../types/d1.ts";
import { DEFAULT_PRESERVE_MAP_KEYS, toSnakeCase } from "../utils/case.ts";
import {
    legacyError,
    legacyInternalError,
    legacySuccess,
    middlewareAuthError,
    routerError,
} from "./responses.ts";

const OPS_PRESERVE_KEYS = new Set([
    ...DEFAULT_PRESERVE_MAP_KEYS,
    "feature_flags",
    "experimental_features",
    "by_type",
    "by_phase",
]);

const OPS_PATHS = {
    concurrency: "/api/v1/admin/ops/concurrency",
    userConcurrency: "/api/v1/admin/ops/user-concurrency",
    accountAvailability: "/api/v1/admin/ops/account-availability",
    realtimeTraffic: "/api/v1/admin/ops/realtime-traffic",
    wsQps: "/api/v1/admin/ops/ws/qps",

    alertRules: "/api/v1/admin/ops/alert-rules",
    alertRulesId: (id: string) => `/api/v1/admin/ops/alert-rules/${id}`,
    alertEvents: "/api/v1/admin/ops/alert-events",
    alertEventsId: (id: string) => `/api/v1/admin/ops/alert-events/${id}`,
    alertEventsIdStatus: (id: string) => `/api/v1/admin/ops/alert-events/${id}/status`,
    alertSilences: "/api/v1/admin/ops/alert-silences",

    emailNotificationConfig: "/api/v1/admin/ops/email-notification/config",
    alertRuntimeSettings: "/api/v1/admin/ops/runtime/alert",
    runtimeLogConfig: "/api/v1/admin/ops/runtime/logging",
    runtimeLogConfigReset: "/api/v1/admin/ops/runtime/logging/reset",

    advancedSettings: "/api/v1/admin/ops/advanced-settings",
    metricThresholds: "/api/v1/admin/ops/settings/metric-thresholds",

    errors: "/api/v1/admin/ops/errors",
    errorsId: (id: string) => `/api/v1/admin/ops/errors/${id}`,
    errorsIdResolve: (id: string) => `/api/v1/admin/ops/errors/${id}/resolve`,

    requestErrors: "/api/v1/admin/ops/request-errors",
    requestErrorsId: (id: string) => `/api/v1/admin/ops/request-errors/${id}`,
    requestErrorsIdUpstream: (id: string) => `/api/v1/admin/ops/request-errors/${id}/upstream-errors`,
    requestErrorsIdResolve: (id: string) => `/api/v1/admin/ops/request-errors/${id}/resolve`,

    upstreamErrors: "/api/v1/admin/ops/upstream-errors",
    upstreamErrorsId: (id: string) => `/api/v1/admin/ops/upstream-errors/${id}`,
    upstreamErrorsIdResolve: (id: string) => `/api/v1/admin/ops/upstream-errors/${id}/resolve`,

    requests: "/api/v1/admin/ops/requests",

    systemLogs: "/api/v1/admin/ops/system-logs",
    systemLogsCleanup: "/api/v1/admin/ops/system-logs/cleanup",
    systemLogsHealth: "/api/v1/admin/ops/system-logs/health",

    dashboardSnapshotV2: "/api/v1/admin/ops/dashboard/snapshot-v2",
    dashboardOverview: "/api/v1/admin/ops/dashboard/overview",
    dashboardThroughputTrend: "/api/v1/admin/ops/dashboard/throughput-trend",
    dashboardLatencyHistogram: "/api/v1/admin/ops/dashboard/latency-histogram",
    dashboardErrorTrend: "/api/v1/admin/ops/dashboard/error-trend",
    dashboardErrorDistribution: "/api/v1/admin/ops/dashboard/error-distribution",
    dashboardOpenAITokenStats: "/api/v1/admin/ops/dashboard/openai-token-stats",
} as const;

export interface StagedOpsEnv {
    DB?: D1Database;
    JWT_SECRET?: string;
    JWT_ACCESS_TOKEN_EXPIRES_SECONDS?: string;
    JWT_REFRESH_TOKEN_EXPIRE_DAYS?: string;
}

function boundedIntegerEnv(value: string | undefined, defaultValue: number, min: number, max: number): number {
    if (value === undefined || value.trim() === "") return defaultValue;
    const parsed = Number.parseInt(value.trim(), 10);
    if (!Number.isInteger(parsed)) return defaultValue;
    return Math.min(max, Math.max(min, parsed));
}

export function isOpsPath(path: string): boolean {
    return path.startsWith("/api/v1/admin/ops");
}

async function authenticateAdmin(request: Request, env: StagedOpsEnv, clock: () => number): Promise<{ userId: number; role: string }> {
    let authHeader = request.headers.get("authorization");
    if (!authHeader) {
        const protocols = request.headers.get("sec-websocket-protocol") ?? "";
        for (const raw of protocols.split(",")) {
            const p = raw.trim();
            if (p.startsWith("jwt.") && p.length > 4) {
                authHeader = `Bearer ${p.slice(4)}`;
                break;
            }
        }
    }
    if (!authHeader) throw new AccessAuthError("UNAUTHORIZED", "Missing authorization header");
    const secret = env.JWT_SECRET?.trim() ?? "";
    if (!secret) throw new AccessAuthError("UNAUTHORIZED", "JWT secret is not configured");
    const users = new D1AuthUserRepository(env.DB!);
    const sessions = new D1AuthSessionRepository(env.DB!);
    const signer = new Hs256JwtSigner(secret, boundedIntegerEnv(env.JWT_ACCESS_TOKEN_EXPIRES_SECONDS, 24 * 60 * 60, 1, 7 * 24 * 60 * 60), clock);
    const verifier = new Hs256JwtVerifier(secret, clock);
    const tokens = new AuthTokenService(sessions, signer, boundedIntegerEnv(env.JWT_REFRESH_TOKEN_EXPIRE_DAYS, 30, 1, 365), clock);
    const auth = new AccessAuthService(users, verifier, tokens, clock);
    const subject = await auth.authenticateAuthorization(authHeader);
    return { userId: subject.user.id, role: subject.user.role };
}

function snakeToCamel(obj: Record<string, unknown>): Record<string, unknown> {
    const result: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(obj)) {
        const camelKey = key.replace(/_([a-z])/g, (_, letter) => letter.toUpperCase());
        result[camelKey] = value;
    }
    return result;
}

function opsSnake(value: unknown): unknown {
    return toSnakeCase(value, OPS_PRESERVE_KEYS);
}

function parseOptionalInt(url: URL, key: string): number | undefined {
    const v = url.searchParams.get(key);
    if (v === null || v.trim() === "") return undefined;
    const n = Number.parseInt(v.trim(), 10);
    return Number.isInteger(n) ? n : undefined;
}

export async function routeStagedOps(
    request: Request,
    env: StagedOpsEnv
): Promise<Response | null> {
    const url = new URL(request.url);
    const pathname = url.pathname;
    const method = request.method;

    if (!isOpsPath(pathname)) return null;
    if (env.DB === undefined) return middlewareAuthError(503, "database_not_configured", "Configure the Cloudflare D1 DB binding");

    try {
        const auth = await authenticateAdmin(request, env, Date.now);
        if (auth.role !== "admin") return middlewareAuthError(403, "FORBIDDEN", "Admin access required");

        const repo = new D1OpsRepositoryImpl(env.DB);
        const svc = new D1OpsService(repo);

        // WebSocket QPS stream
        if (pathname === OPS_PATHS.wsQps && method === "GET") {
            const upgrade = request.headers.get("upgrade")?.toLowerCase();
            const WsPairCtor = (globalThis as { WebSocketPair?: new () => [WebSocket, WebSocket & { accept(): void }] }).WebSocketPair;
            if (upgrade === "websocket" && typeof WsPairCtor === "function") {
                const [client, server] = new WsPairCtor();
                server.accept();
                const summary = opsSnake(await svc.getRealtimeTrafficSummary()) as Record<string, unknown>;
                try {
                    server.send(JSON.stringify({ type: "qps", ...summary }));
                } catch {
                    // ignore closed client
                }
                return new Response(null, { status: 101, webSocket: client } as ResponseInit & { webSocket: WebSocket });
            }
            return routerError(426, "upgrade_required", "WebSocket upgrade required", { upgrade: "websocket" });
        }

        // Realtime ops signals
        if (pathname === OPS_PATHS.concurrency && method === "GET") {
            return legacySuccess(opsSnake(await svc.getConcurrencyStats()));
        }
        if (pathname === OPS_PATHS.userConcurrency && method === "GET") {
            return legacySuccess(opsSnake(await svc.getUserConcurrencyStats()));
        }
        if (pathname === OPS_PATHS.accountAvailability && method === "GET") {
            return legacySuccess(opsSnake(await svc.getAccountAvailability()));
        }
        if (pathname === OPS_PATHS.realtimeTraffic && method === "GET") {
            return legacySuccess(opsSnake(await svc.getRealtimeTrafficSummary()));
        }

        // Alert rules
        if (pathname === OPS_PATHS.alertRules && method === "GET") {
            return legacySuccess(opsSnake(await svc.listAlertRules()));
        }
        if (pathname === OPS_PATHS.alertRules && method === "POST") {
            const body = await request.json() as Record<string, unknown>;
            return legacySuccess({ id: await svc.createAlertRule(snakeToCamel(body) as any) });
        }
        const alertRuleIdMatch = /^\/api\/v1\/admin\/ops\/alert-rules\/(\d+)$/.exec(pathname);
        if (alertRuleIdMatch && method === "PUT") {
            const body = await request.json() as Record<string, unknown>;
            await svc.updateAlertRule(Number(alertRuleIdMatch[1]), snakeToCamel(body));
            return legacySuccess({});
        }
        if (alertRuleIdMatch && method === "DELETE") {
            await svc.deleteAlertRule(Number(alertRuleIdMatch[1]));
            return legacySuccess({});
        }

        // Alert events
        if (pathname === OPS_PATHS.alertEvents && method === "GET") {
            const status = url.searchParams.get("status") ?? undefined;
            const ruleId = parseOptionalInt(url, "rule_id");
            const limit = parseOptionalInt(url, "limit");
            const offset = parseOptionalInt(url, "offset");
            return legacySuccess(opsSnake(await svc.listAlertEvents({ status, ruleId, limit, offset })));
        }
        const alertEventStatusMatch = /^\/api\/v1\/admin\/ops\/alert-events\/(\d+)\/status$/.exec(pathname);
        if (alertEventStatusMatch && method === "PUT") {
            const body = await request.json() as Record<string, unknown>;
            await svc.updateAlertEventStatus(Number(alertEventStatusMatch[1]), String(body.status));
            return legacySuccess({});
        }
        const alertEventIdMatch = /^\/api\/v1\/admin\/ops\/alert-events\/(\d+)$/.exec(pathname);
        if (alertEventIdMatch && method === "GET") {
            return legacySuccess(opsSnake(await svc.getAlertEvent(Number(alertEventIdMatch[1]))));
        }

        // Alert silences
        if (pathname === OPS_PATHS.alertSilences && method === "POST") {
            const body = await request.json() as Record<string, unknown>;
            return legacySuccess({ id: await svc.createAlertSilence(snakeToCamel(body) as any) });
        }

        // Email notification config
        if (pathname === OPS_PATHS.emailNotificationConfig && method === "GET") {
            return legacySuccess(opsSnake(await svc.getEmailNotificationConfig()));
        }
        if (pathname === OPS_PATHS.emailNotificationConfig && method === "PUT") {
            const body = await request.json() as Record<string, unknown>;
            await svc.updateEmailNotificationConfig(body as any);
            return legacySuccess({});
        }

        // Runtime settings
        if (pathname === OPS_PATHS.alertRuntimeSettings && method === "GET") {
            return legacySuccess(opsSnake(await svc.getAlertRuntimeSettings()));
        }
        if (pathname === OPS_PATHS.alertRuntimeSettings && method === "PUT") {
            const body = await request.json() as Record<string, unknown>;
            await svc.updateAlertRuntimeSettings(body as any);
            return legacySuccess({});
        }
        if (pathname === OPS_PATHS.runtimeLogConfig && method === "GET") {
            return legacySuccess(opsSnake(await svc.getRuntimeLogConfig()));
        }
        if (pathname === OPS_PATHS.runtimeLogConfig && method === "PUT") {
            const body = await request.json() as Record<string, unknown>;
            await svc.updateRuntimeLogConfig(body as any);
            return legacySuccess({});
        }
        if (pathname === OPS_PATHS.runtimeLogConfigReset && method === "POST") {
            await svc.resetRuntimeLogConfig();
            return legacySuccess({});
        }

        // Advanced settings
        if (pathname === OPS_PATHS.advancedSettings && method === "GET") {
            return legacySuccess(opsSnake(await svc.getAdvancedSettings()));
        }
        if (pathname === OPS_PATHS.advancedSettings && method === "PUT") {
            const body = await request.json() as Record<string, unknown>;
            await svc.updateAdvancedSettings(body as any);
            return legacySuccess({});
        }

        // Metric thresholds
        if (pathname === OPS_PATHS.metricThresholds && method === "GET") {
            return legacySuccess(opsSnake(await svc.getMetricThresholds()));
        }
        if (pathname === OPS_PATHS.metricThresholds && method === "PUT") {
            const body = await request.json() as Record<string, unknown>;
            await svc.updateMetricThresholds(body as any);
            return legacySuccess({});
        }

        // Error logs
        if (pathname === OPS_PATHS.errors && method === "GET") {
            const statusCode = parseOptionalInt(url, "status_code");
            const platform = url.searchParams.get("platform") ?? undefined;
            const userId = parseOptionalInt(url, "user_id");
            const resolved = url.searchParams.get("resolved") === "true" ? true : url.searchParams.get("resolved") === "false" ? false : undefined;
            const limit = parseOptionalInt(url, "limit");
            const offset = parseOptionalInt(url, "offset");
            return legacySuccess(opsSnake(await svc.listErrorLogs({ statusCode, platform, userId, resolved, limit, offset })));
        }
        const errorResolveMatch = /^\/api\/v1\/admin\/ops\/errors\/(\d+)\/resolve$/.exec(pathname);
        if (errorResolveMatch && method === "PUT") {
            const body = await request.json() as Record<string, unknown>;
            await svc.updateErrorResolution(Number(errorResolveMatch[1]), Boolean(body.resolved), auth.userId);
            return legacySuccess({});
        }
        const errorIdMatch = /^\/api\/v1\/admin\/ops\/errors\/(\d+)$/.exec(pathname);
        if (errorIdMatch && method === "GET") {
            return legacySuccess(opsSnake(await svc.getErrorLog(Number(errorIdMatch[1]))));
        }

        // Request errors
        if (pathname === OPS_PATHS.requestErrors && method === "GET") {
            const statusCode = parseOptionalInt(url, "status_code");
            const platform = url.searchParams.get("platform") ?? undefined;
            const limit = parseOptionalInt(url, "limit");
            const offset = parseOptionalInt(url, "offset");
            return legacySuccess(opsSnake(await svc.listRequestErrors({ statusCode, platform, limit, offset })));
        }
        const requestErrorUpstreamMatch = /^\/api\/v1\/admin\/ops\/request-errors\/(\d+)\/upstream-errors$/.exec(pathname);
        if (requestErrorUpstreamMatch && method === "GET") {
            return legacySuccess(opsSnake(await svc.listRequestErrorUpstreamErrors(Number(requestErrorUpstreamMatch[1]))));
        }
        const requestErrorResolveMatch = /^\/api\/v1\/admin\/ops\/request-errors\/(\d+)\/resolve$/.exec(pathname);
        if (requestErrorResolveMatch && method === "PUT") {
            await svc.resolveRequestError(Number(requestErrorResolveMatch[1]));
            return legacySuccess({});
        }
        const requestErrorIdMatch = /^\/api\/v1\/admin\/ops\/request-errors\/(\d+)$/.exec(pathname);
        if (requestErrorIdMatch && method === "GET") {
            return legacySuccess(opsSnake(await svc.getRequestError(Number(requestErrorIdMatch[1]))));
        }

        // Upstream errors
        if (pathname === OPS_PATHS.upstreamErrors && method === "GET") {
            const platform = url.searchParams.get("platform") ?? undefined;
            const limit = parseOptionalInt(url, "limit");
            const offset = parseOptionalInt(url, "offset");
            return legacySuccess(opsSnake(await svc.listUpstreamErrors({ platform, limit, offset })));
        }
        const upstreamErrorResolveMatch = /^\/api\/v1\/admin\/ops\/upstream-errors\/(\d+)\/resolve$/.exec(pathname);
        if (upstreamErrorResolveMatch && method === "PUT") {
            await svc.resolveUpstreamError(Number(upstreamErrorResolveMatch[1]));
            return legacySuccess({});
        }
        const upstreamErrorIdMatch = /^\/api\/v1\/admin\/ops\/upstream-errors\/(\d+)$/.exec(pathname);
        if (upstreamErrorIdMatch && method === "GET") {
            return legacySuccess(opsSnake(await svc.getUpstreamError(Number(upstreamErrorIdMatch[1]))));
        }

        // Request details
        if (pathname === OPS_PATHS.requests && method === "GET") {
            const statusCode = parseOptionalInt(url, "status_code");
            const platform = url.searchParams.get("platform") ?? undefined;
            const userId = parseOptionalInt(url, "user_id");
            const limit = parseOptionalInt(url, "limit");
            const offset = parseOptionalInt(url, "offset");
            return legacySuccess(opsSnake(await svc.listRequestDetails({ statusCode, platform, userId, limit, offset })));
        }

        // System logs
        if (pathname === OPS_PATHS.systemLogs && method === "GET") {
            const level = url.searchParams.get("level") ?? undefined;
            const component = url.searchParams.get("component") ?? undefined;
            const limit = parseOptionalInt(url, "limit");
            const offset = parseOptionalInt(url, "offset");
            return legacySuccess(opsSnake(await svc.listSystemLogs({ level, component, limit, offset })));
        }
        if (pathname === OPS_PATHS.systemLogsCleanup && method === "POST") {
            const body = await request.json() as Record<string, unknown>;
            return legacySuccess({ deleted: await svc.cleanupSystemLogs(String(body.before_date)) });
        }
        if (pathname === OPS_PATHS.systemLogsHealth && method === "GET") {
            return legacySuccess(opsSnake(await svc.getSystemLogIngestionHealth()));
        }

        // Dashboard vNext
        if (pathname === OPS_PATHS.dashboardSnapshotV2 && method === "GET") {
            return legacySuccess(opsSnake(await svc.getDashboardSnapshotV2()));
        }
        if (pathname === OPS_PATHS.dashboardOverview && method === "GET") {
            return legacySuccess(opsSnake(await svc.getDashboardOverview()));
        }
        if (pathname === OPS_PATHS.dashboardThroughputTrend && method === "GET") {
            return legacySuccess(opsSnake(await svc.getDashboardThroughputTrend()));
        }
        if (pathname === OPS_PATHS.dashboardLatencyHistogram && method === "GET") {
            return legacySuccess(opsSnake(await svc.getDashboardLatencyHistogram()));
        }
        if (pathname === OPS_PATHS.dashboardErrorTrend && method === "GET") {
            return legacySuccess(opsSnake(await svc.getDashboardErrorTrend()));
        }
        if (pathname === OPS_PATHS.dashboardErrorDistribution && method === "GET") {
            return legacySuccess(opsSnake(await svc.getDashboardErrorDistribution()));
        }
        if (pathname === OPS_PATHS.dashboardOpenAITokenStats && method === "GET") {
            return legacySuccess(opsSnake(await svc.getDashboardOpenAITokenStats()));
        }

        return null;
    } catch (error: unknown) {
        if (error instanceof AccessAuthError) return middlewareAuthError(401, error.code, error.message);
        if (error instanceof OpsError) return legacyError(error.status, error.message, error.code);
        console.error("Ops error:", error);
        return legacyInternalError();
    }
}
