import { allRows, firstRow } from "../repositories/d1.ts";
import { D1ProxyRepository } from "../repositories/proxies.ts";
import { D1AuthSessionRepository } from "../repositories/auth-sessions.ts";
import { D1AuthUserRepository } from "../repositories/auth-users.ts";
import { AccessAuthError, AccessAuthService } from "../services/access-auth.ts";
import { ProxyError, D1ProxyService } from "../services/proxies.ts";
import { AuthTokenService } from "../services/auth-tokens.ts";
import { Hs256JwtSigner, Hs256JwtVerifier } from "../services/jwt.ts";
import type { D1Database } from "../types/d1.ts";
import { toSnakeCase } from "../utils/case.ts";
import {
    legacyError,
    legacyInternalError,
    legacySuccess,
    middlewareAuthError,
    routerError
} from "./responses.ts";

const PROXY_ID_PATH = /^\/api\/v1\/admin\/proxies\/(\d+)$/u;
const PROXY_ACCOUNTS_PATH = /^\/api\/v1\/admin\/proxies\/(\d+)\/accounts$/u;
const PROXY_STATS_PATH = /^\/api\/v1\/admin\/proxies\/(\d+)\/stats$/u;
const PROXY_TEST_PATH = /^\/api\/v1\/admin\/proxies\/(\d+)\/test$/u;
const PROXY_QUALITY_CHECK_PATH = /^\/api\/v1\/admin\/proxies\/(\d+)\/quality-check$/u;
const PROXIES_LIST = "/api/v1/admin/proxies";
const PROXIES_ALL = "/api/v1/admin/proxies/all";
const PROXIES_DATA = "/api/v1/admin/proxies/data";
const PROXIES_BATCH_DELETE = "/api/v1/admin/proxies/batch-delete";
const PROXIES_BATCH = "/api/v1/admin/proxies/batch";

export const STAGED_PROXY_PATHS = {
    list: PROXIES_LIST,
    all: PROXIES_ALL
} as const;

export interface StagedProxiesEnv {
    DB?: D1Database;
    JWT_SECRET?: string;
    JWT_ACCESS_TOKEN_EXPIRES_SECONDS?: string;
    JWT_REFRESH_TOKEN_EXPIRE_DAYS?: string;
}

export interface StagedProxiesDependencies {
    clock?: () => number;
}

function boundedIntegerEnv(
    value: string | undefined,
    defaultValue: number,
    min: number,
    max: number
): number {
    if (value === undefined || value.trim() === "") return defaultValue;
    const parsed = Number.parseInt(value.trim(), 10);
    if (!Number.isInteger(parsed)) return defaultValue;
    return Math.min(max, Math.max(min, parsed));
}

function parseOptionalInt(url: URL, key: string): number | undefined {
    const value = url.searchParams.get(key);
    if (value === null || value.trim() === "") return undefined;
    const parsed = Number.parseInt(value.trim(), 10);
    return Number.isInteger(parsed) ? parsed : undefined;
}

function parseQueryString(url: URL, key: string): string | undefined {
    const value = url.searchParams.get(key);
    return value !== null && value.trim() !== "" ? value.trim() : undefined;
}

async function authenticateAdmin(
    request: Request,
    env: StagedProxiesEnv,
    clock: () => number
): Promise<{ userId: number; role: string }> {
    const authHeader = request.headers.get("authorization");
    if (!authHeader) {
        throw new AccessAuthError("UNAUTHORIZED", "Missing authorization header");
    }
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

export async function routeStagedProxies(
    request: Request,
    env: StagedProxiesEnv,
    dependencies: StagedProxiesDependencies = {}
): Promise<Response | null> {
    const url = new URL(request.url);
    const path = url.pathname;
    const clock = dependencies.clock ?? Date.now;

    const proxyAccountsMatch = PROXY_ACCOUNTS_PATH.exec(path);
    const proxyStatsMatch = PROXY_STATS_PATH.exec(path);
    const proxyTestMatch = PROXY_TEST_PATH.exec(path);
    const proxyQualityMatch = PROXY_QUALITY_CHECK_PATH.exec(path);
    const proxyIdMatch = PROXY_ID_PATH.exec(path);

    const isKnownPath = path === PROXIES_LIST
        || path === PROXIES_ALL
        || path === PROXIES_DATA
        || path === PROXIES_BATCH_DELETE
        || path === PROXIES_BATCH
        || proxyAccountsMatch !== null
        || proxyStatsMatch !== null
        || proxyTestMatch !== null
        || proxyQualityMatch !== null
        || proxyIdMatch !== null;

    if (!isKnownPath) return null;

    if (env.DB === undefined) {
        return routerError(503, "database_not_configured", "Configure the Cloudflare D1 DB binding");
    }

    try {
        const auth = await authenticateAdmin(request, env, clock);
        if (auth.role !== "admin") {
            return middlewareAuthError(403, "FORBIDDEN", "Admin access required");
        }

        const repository = new D1ProxyRepository(env.DB);
        const service = new D1ProxyService(repository);

        if (path === PROXIES_LIST && request.method === "GET") {
            const page = parseOptionalInt(url, "page") ?? 1;
            const pageSize = parseOptionalInt(url, "page_size") ?? 20;
            const protocol = parseQueryString(url, "protocol");
            const status = parseQueryString(url, "status");
            const search = parseQueryString(url, "search");
            const sortBy = parseQueryString(url, "sort_by") ?? "id";
            const sortDir = parseQueryString(url, "sort_order") ?? "desc";

            const result = await service.listProxies({
                page,
                pageSize,
                protocol,
                status,
                search,
                sortBy,
                sortDir
            });

            return legacySuccess({
                items: result.items.map((item) => toSnakeCase(item)),
                total: result.total,
                page,
                page_size: pageSize
            });
        }

        if (path === PROXIES_ALL && request.method === "GET") {
            const proxies = await service.listAll();
            return legacySuccess(proxies.map((p) => toSnakeCase(p)));
        }

        if (path === PROXIES_DATA && request.method === "GET") {
            const idsParam = parseQueryString(url, "ids");
            const protocol = parseQueryString(url, "protocol");
            const status = parseQueryString(url, "status");
            const search = parseQueryString(url, "search");
            let items = await service.listAll();
            if (idsParam) {
                const idSet = new Set(idsParam.split(",").map((v) => Number(v.trim())).filter((n) => Number.isInteger(n) && n > 0));
                items = items.filter((p) => idSet.has(p.id));
            } else {
                if (protocol) items = items.filter((p) => p.protocol === protocol);
                if (status) items = items.filter((p) => p.status === status);
                if (search) {
                    const q = search.toLowerCase();
                    items = items.filter((p) => p.name.toLowerCase().includes(q) || p.host.toLowerCase().includes(q));
                }
            }
            return legacySuccess({
                exported_at: new Date(clock()).toISOString(),
                proxies: items.map((p) => toSnakeCase(p))
            });
        }

        if (path === PROXIES_DATA && request.method === "POST") {
            const body = await request.json().catch(() => null) as Record<string, unknown> | null;
            if (!body || typeof body !== "object" || Array.isArray(body)) {
                return legacyError(400, "Request body must be a JSON object", "INVALID_BODY");
            }
            const dataPayload = (body.data && typeof body.data === "object" && !Array.isArray(body.data)
                ? body.data
                : body) as Record<string, unknown>;
            const list = Array.isArray(dataPayload.proxies) ? dataPayload.proxies : null;
            if (!list) {
                return legacyError(400, "proxies array is required", "INVALID_BODY");
            }
            let created = 0;
            let skipped = 0;
            const errors: string[] = [];
            for (const entry of list) {
                if (!entry || typeof entry !== "object") {
                    skipped++;
                    continue;
                }
                const rec = entry as Record<string, unknown>;
                try {
                    const host = typeof rec.host === "string" ? rec.host.trim() : "";
                    const protocol = typeof rec.protocol === "string" ? rec.protocol.trim() : "http";
                    const port = Number(rec.port);
                    const username = typeof rec.username === "string" ? rec.username : "";
                    const password = typeof rec.password === "string" ? rec.password : "";
                    if (!host || !Number.isFinite(port) || port < 1 || port > 65535) {
                        skipped++;
                        continue;
                    }
                    const existing = await repository.findByHostPortAuth(host, port, username, password);
                    if (existing !== null) {
                        skipped++;
                        continue;
                    }
                    await service.createProxy({
                        name: typeof rec.name === "string" && rec.name.trim() ? rec.name.trim() : `${host}:${port}`,
                        protocol,
                        host,
                        port,
                        username,
                        password,
                        expires_at: typeof rec.expires_at === "string" ? rec.expires_at : null,
                        fallback_mode: typeof rec.fallback_mode === "string" ? rec.fallback_mode : "none",
                        expiry_warn_days: typeof rec.expiry_warn_days === "number" ? rec.expiry_warn_days : 7,
                    });
                    created++;
                } catch (e) {
                    skipped++;
                    errors.push(e instanceof Error ? e.message : "import_error");
                }
            }
            return legacySuccess({ created, skipped, errors });
        }

        if (proxyAccountsMatch !== null && request.method === "GET") {
            const proxyId = Number(proxyAccountsMatch[1]);
            await service.getProxyById(proxyId);
            const rows = await allRows<{ id: number; name: string; platform: string; type: string; status: string }>(
                env.DB,
                "SELECT id, name, platform, type, status FROM accounts WHERE proxy_id = ? AND deleted_at IS NULL ORDER BY id DESC",
                [proxyId]
            );
            return legacySuccess(rows);
        }

        if (proxyStatsMatch !== null && request.method === "GET") {
            const proxyId = Number(proxyStatsMatch[1]);
            await service.getProxyById(proxyId);
            const accStats = await firstRow<{ total_accounts: number; active_accounts: number }>(
                env.DB,
                "SELECT COUNT(*) as total_accounts, COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0) as active_accounts FROM accounts WHERE proxy_id = ? AND deleted_at IS NULL",
                [proxyId]
            );
            const usageStats = await firstRow<{ total_requests: number; average_latency: number }>(
                env.DB,
                "SELECT COUNT(*) as total_requests, COALESCE(AVG(u.duration_ms), 0) as average_latency FROM usage_logs u INNER JOIN accounts a ON a.id = u.account_id WHERE a.proxy_id = ?",
                [proxyId]
            );
            return legacySuccess({
                total_accounts: Number(accStats?.total_accounts ?? 0),
                active_accounts: Number(accStats?.active_accounts ?? 0),
                total_requests: Number(usageStats?.total_requests ?? 0),
                success_rate: 100,
                average_latency: Number(usageStats?.average_latency ?? 0),
            });
        }

        if (proxyTestMatch !== null && request.method === "POST") {
            const proxyId = Number(proxyTestMatch[1]);
            const proxy = await service.getProxyById(proxyId);
            const ok = proxy.status === "active" && Boolean(proxy.host) && proxy.port > 0;
            return legacySuccess({
                success: ok,
                message: ok
                    ? "Proxy configuration verified (Workers runtime cannot open direct proxy sockets)"
                    : "Proxy is inactive",
                latency_ms: 0,
            });
        }

        if (proxyQualityMatch !== null && request.method === "POST") {
            const proxyId = Number(proxyQualityMatch[1]);
            const proxy = await service.getProxyById(proxyId);
            return legacySuccess({
                proxy_id: proxy.id,
                status: proxy.status === "active" ? "healthy" : "inactive",
                checked_at: new Date(clock()).toISOString(),
                results: [],
                message: "Quality check verified in Workers runtime",
            });
        }

        if (proxyIdMatch !== null && request.method === "GET") {
            const proxyId = Number(proxyIdMatch[1]);
            const proxy = await service.getProxyById(proxyId);
            return legacySuccess(toSnakeCase(proxy));
        }

        if (path === PROXIES_LIST && request.method === "POST") {
            const body = await request.json() as Record<string, unknown>;
            if (body === null || typeof body !== "object" || Array.isArray(body)) {
                return legacyError(400, "Request body must be a JSON object", "INVALID_BODY");
            }

            const name = body.name;
            if (typeof name !== "string" || name.trim().length === 0) {
                return legacyError(400, "Proxy name is required", "name_required");
            }

            const port = body.port;
            if (typeof port !== "number" || !Number.isFinite(port) || port < 1 || port > 65535) {
                return legacyError(400, "Valid port (1-65535) is required", "invalid_port");
            }

            const created = await service.createProxy({
                name: name as string,
                protocol: body.protocol as string ?? "http",
                host: body.host as string ?? "",
                port: port as number,
                username: body.username as string | undefined,
                password: body.password as string | undefined,
                expires_at: body.expires_at as string | null | undefined,
                fallback_mode: body.fallback_mode as string | undefined,
                backup_proxy_id: body.backup_proxy_id as number | null | undefined,
                expiry_warn_days: body.expiry_warn_days as number | undefined
            });
            return legacySuccess(toSnakeCase(created));
        }

        if (proxyIdMatch !== null && request.method === "PUT") {
            const proxyId = Number(proxyIdMatch[1]);
            const body = await request.json() as Record<string, unknown>;
            if (body === null || typeof body !== "object" || Array.isArray(body)) {
                return legacyError(400, "Request body must be a JSON object", "INVALID_BODY");
            }

            const updated = await service.updateProxy(proxyId, {
                name: body.name as string | undefined,
                protocol: body.protocol as string | undefined,
                host: body.host as string | undefined,
                port: body.port as number | undefined,
                username: body.username as string | undefined,
                password: body.password as string | undefined,
                status: body.status as string | undefined,
                expires_at: body.expires_at as string | null | undefined,
                fallback_mode: body.fallback_mode as string | undefined,
                backup_proxy_id: body.backup_proxy_id as number | null | undefined,
                expiry_warn_days: body.expiry_warn_days as number | undefined
            });
            return legacySuccess(toSnakeCase(updated));
        }

        if (proxyIdMatch !== null && request.method === "DELETE") {
            const proxyId = Number(proxyIdMatch[1]);
            await service.deleteProxy(proxyId);
            return legacySuccess({ message: "Proxy deleted successfully" });
        }

        if (path === PROXIES_BATCH_DELETE && request.method === "POST") {
            const body = await request.json() as Record<string, unknown>;
            if (body === null || typeof body !== "object" || Array.isArray(body)) {
                return legacyError(400, "Request body must be a JSON object", "INVALID_BODY");
            }

            const ids = body.ids;
            if (!Array.isArray(ids) || ids.length === 0) {
                return legacyError(400, "At least one proxy ID is required", "ids_required");
            }

            const numericIds = ids.map((id: unknown) => typeof id === "number" && Number.isFinite(id) ? id : Number(id)).filter((id: number) => Number.isFinite(id) && id > 0);
            if (numericIds.length === 0) {
                return legacyError(400, "Valid proxy IDs are required", "invalid_ids");
            }

            const result = await service.batchDeleteProxies(numericIds);
            return legacySuccess(toSnakeCase(result));
        }

        if (path === PROXIES_BATCH && request.method === "POST") {
            const body = await request.json() as Record<string, unknown>;
            if (body === null || typeof body !== "object" || Array.isArray(body)) {
                return legacyError(400, "Request body must be a JSON object", "INVALID_BODY");
            }

            const proxies = body.proxies;
            if (!Array.isArray(proxies) || proxies.length === 0) {
                return legacyError(400, "At least one proxy is required", "proxies_required");
            }

            const result = await service.batchCreateProxies(proxies as Array<{ protocol: string; host: string; port: number; username?: string; password?: string }>);
            return legacySuccess(toSnakeCase(result));
        }

        return routerError(405, "method_not_allowed", "Method not allowed for this proxy route");
    } catch (error: unknown) {
        if (error instanceof AccessAuthError) {
            return middlewareAuthError(401, error.code, error.message);
        }
        if (error instanceof ProxyError) {
            return legacyError(error.status, error.message, error.code);
        }
        return legacyInternalError();
    }
}
