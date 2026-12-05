import { D1AuthSessionRepository } from "../repositories/auth-sessions.ts";
import { D1AuthUserRepository } from "../repositories/auth-users.ts";
import { firstRow } from "../repositories/d1.ts";
import type { PaymentProviderRecord } from "../repositories/payment-providers.ts";
import { AccessAuthError, AccessAuthService } from "../services/access-auth.ts";
import { AuthTokenService } from "../services/auth-tokens.ts";
import { Hs256JwtSigner, Hs256JwtVerifier } from "../services/jwt.ts";
import { D1PaymentProviderService, PaymentProviderError } from "../services/payment-providers.ts";
import type { D1Database } from "../types/d1.ts";
import { toSnakeCase } from "../utils/case.ts";
import {
    legacyError,
    legacyInternalError,
    legacySuccess,
    middlewareAuthError,
    routerError
} from "./responses.ts";

const PROVIDERS_PATH = "/api/v1/admin/payment/providers";
const PROVIDERS_ID = /^\/api\/v1\/admin\/payment\/providers\/(\d+)$/u;
const CHANNELS_PATH = "/api/v1/admin/payment/channels";
const CHANNELS_ID = /^\/api\/v1\/admin\/payment\/channels\/(\d+)$/u;
const PAYMENT_CHANNELS_SETTING_KEY = "payment_channels";

interface PaymentChannelItem {
    id: number;
    group_id?: number;
    name: string;
    platform: string;
    rate_multiplier: number;
    description: string;
    models: string[];
    features: string[];
    enabled: boolean;
}

export interface StagedPaymentProvidersEnv {
    DB?: D1Database;
    JWT_SECRET?: string;
    JWT_ACCESS_TOKEN_EXPIRES_SECONDS?: string;
    JWT_REFRESH_TOKEN_EXPIRE_DAYS?: string;
}

export interface StagedPaymentProvidersDependencies {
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

function normalizeConfig(value: unknown): string {
    if (typeof value === "string") return value;
    if (value !== null && typeof value === "object") return JSON.stringify(value);
    return "";
}

function normalizeStringOrArray(value: unknown): string {
    if (typeof value === "string") return value;
    if (Array.isArray(value)) return JSON.stringify(value);
    return "";
}

function normalizeFlag(value: unknown): number {
    if (typeof value === "boolean") return value ? 1 : 0;
    if (typeof value === "number") return value ? 1 : 0;
    return 0;
}

function parseSupportedTypes(value: string): string[] {
    const trimmed = value.trim();
    if (!trimmed) return [];
    if (trimmed.startsWith("[")) {
        try {
            const parsed = JSON.parse(trimmed);
            if (Array.isArray(parsed)) {
                return parsed.map((v) => String(v).trim()).filter(Boolean);
            }
        } catch {
            // fall through to CSV split
        }
    }
    return trimmed.split(",").map((s) => s.trim()).filter(Boolean);
}

function transformRecordForResponse(record: PaymentProviderRecord): Record<string, unknown> {
    let parsedConfig: unknown = record.config;
    if (typeof record.config === "string") {
        try {
            parsedConfig = JSON.parse(record.config);
        } catch {
            parsedConfig = record.config;
        }
    }
    const out: Record<string, unknown> = {
        ...record,
        config: parsedConfig,
        supportedTypes: parseSupportedTypes(record.supportedTypes),
        enabled: record.enabled === 1,
        refundEnabled: record.refundEnabled === 1,
        allowUserRefund: record.allowUserRefund === 1,
    };
    return toSnakeCase(out, new Set(["config"])) as Record<string, unknown>;
}

async function readPaymentChannels(db: D1Database): Promise<PaymentChannelItem[]> {
    const row = await firstRow<{ value: string }>(
        db,
        "SELECT value FROM settings WHERE key = ?",
        [PAYMENT_CHANNELS_SETTING_KEY]
    );
    if (!row?.value) return [];
    try {
        const parsed = JSON.parse(row.value);
        if (!Array.isArray(parsed)) return [];
        return parsed.filter((item): item is PaymentChannelItem => item !== null && typeof item === "object");
    } catch {
        return [];
    }
}

async function writePaymentChannels(db: D1Database, channels: PaymentChannelItem[]): Promise<void> {
    const ts = new Date().toISOString();
    await firstRow(
        db,
        `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at RETURNING id`,
        [PAYMENT_CHANNELS_SETTING_KEY, JSON.stringify(channels), ts]
    );
}

async function authenticateAdmin(
    request: Request,
    env: StagedPaymentProvidersEnv,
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

export async function routeStagedPaymentProviders(
    request: Request,
    env: StagedPaymentProvidersEnv,
    dependencies: StagedPaymentProvidersDependencies = {}
): Promise<Response | null> {
    const url = new URL(request.url);
    const path = url.pathname;
    const clock = dependencies.clock ?? Date.now;

    const idMatch = PROVIDERS_ID.exec(path);
    const channelIdMatch = CHANNELS_ID.exec(path);

    const isKnownPath =
        path === PROVIDERS_PATH ||
        idMatch !== null ||
        path === CHANNELS_PATH ||
        channelIdMatch !== null;

    if (!isKnownPath) return null;
    if (env.DB === undefined) return routerError(503, "database_not_configured", "Configure the Cloudflare D1 DB binding");

    try {
        const auth = await authenticateAdmin(request, env, clock);
        if (auth.role !== "admin") return middlewareAuthError(403, "FORBIDDEN", "Admin access required");

        // --- Payment Channels CRUD (stored in settings key 'payment_channels') ---
        if (path === CHANNELS_PATH && request.method === "GET") {
            const channels = await readPaymentChannels(env.DB);
            return legacySuccess(channels.map((ch) => toSnakeCase(ch)));
        }

        if (path === CHANNELS_PATH && request.method === "POST") {
            const body = await request.json() as Record<string, unknown>;
            if (!body || typeof body !== "object" || typeof body.name !== "string" || body.name.trim() === "") {
                return legacyError(400, "Channel name is required", "INVALID_BODY");
            }
            const channels = await readPaymentChannels(env.DB);
            const nextId = channels.reduce((max, item) => Math.max(max, Number(item.id) || 0), 0) + 1;
            const channel: PaymentChannelItem = {
                id: nextId,
                ...(body.group_id !== undefined && body.group_id !== null ? { group_id: Number(body.group_id) } : {}),
                name: body.name.trim(),
                platform: typeof body.platform === "string" ? body.platform.trim() : "",
                rate_multiplier: typeof body.rate_multiplier === "number" ? body.rate_multiplier : 1,
                description: typeof body.description === "string" ? body.description : "",
                models: Array.isArray(body.models) ? body.models.map(String) : [],
                features: Array.isArray(body.features) ? body.features.map(String) : [],
                enabled: body.enabled !== undefined ? Boolean(body.enabled) : true,
            };
            channels.push(channel);
            await writePaymentChannels(env.DB, channels);
            return legacySuccess(toSnakeCase(channel));
        }

        if (channelIdMatch !== null && request.method === "PUT") {
            const id = Number(channelIdMatch[1]);
            const body = await request.json() as Record<string, unknown>;
            if (!body || typeof body !== "object") {
                return legacyError(400, "Request body must be a JSON object", "INVALID_BODY");
            }
            const channels = await readPaymentChannels(env.DB);
            const idx = channels.findIndex((item) => Number(item.id) === id);
            if (idx === -1) return legacyError(404, "Payment channel not found", "CHANNEL_NOT_FOUND");
            const prev = channels[idx];
            const updated: PaymentChannelItem = {
                ...prev,
                ...(body.group_id !== undefined ? { group_id: body.group_id === null ? undefined : Number(body.group_id) } : {}),
                ...(typeof body.name === "string" ? { name: body.name.trim() } : {}),
                ...(typeof body.platform === "string" ? { platform: body.platform.trim() } : {}),
                ...(typeof body.rate_multiplier === "number" ? { rate_multiplier: body.rate_multiplier } : {}),
                ...(typeof body.description === "string" ? { description: body.description } : {}),
                ...(Array.isArray(body.models) ? { models: body.models.map(String) } : {}),
                ...(Array.isArray(body.features) ? { features: body.features.map(String) } : {}),
                ...(body.enabled !== undefined ? { enabled: Boolean(body.enabled) } : {}),
            };
            channels[idx] = updated;
            await writePaymentChannels(env.DB, channels);
            return legacySuccess(toSnakeCase(updated));
        }

        if (channelIdMatch !== null && request.method === "DELETE") {
            const id = Number(channelIdMatch[1]);
            const channels = await readPaymentChannels(env.DB);
            const idx = channels.findIndex((item) => Number(item.id) === id);
            if (idx === -1) return legacyError(404, "Payment channel not found", "CHANNEL_NOT_FOUND");
            channels.splice(idx, 1);
            await writePaymentChannels(env.DB, channels);
            return legacySuccess({ message: "Payment channel deleted successfully" });
        }

        const service = new D1PaymentProviderService(env.DB);

        // GET /api/v1/admin/payment/providers — list
        if (path === PROVIDERS_PATH && request.method === "GET") {
            const providers = await service.list();
            return legacySuccess(providers.map(transformRecordForResponse));
        }

        // POST /api/v1/admin/payment/providers — create
        if (path === PROVIDERS_PATH && request.method === "POST") {
            const body = await request.json() as Record<string, unknown>;
            if (!body || typeof body !== "object") {
                return legacyError(400, "Request body must be a JSON object", "INVALID_BODY");
            }
            const providerKey = body.provider_key;
            const config = body.config;
            if (typeof providerKey !== "string" || providerKey.trim() === "") {
                return legacyError(400, "provider_key and config are required", "INVALID_BODY");
            }
            if (config === undefined || config === null || config === "" || (typeof config !== "string" && typeof config !== "object")) {
                return legacyError(400, "provider_key and config are required", "INVALID_BODY");
            }
            const created = await service.create({
                providerKey: providerKey as string,
                name: body.name as string | undefined,
                config: normalizeConfig(config),
                supportedTypes: normalizeStringOrArray(body.supported_types),
                enabled: normalizeFlag(body.enabled),
                paymentMode: body.payment_mode as string | undefined,
                sortOrder: body.sort_order as number | undefined,
                limits: typeof body.limits === "object" && body.limits !== null ? JSON.stringify(body.limits) : (body.limits as string | undefined),
                refundEnabled: normalizeFlag(body.refund_enabled),
                allowUserRefund: normalizeFlag(body.allow_user_refund),
            });
            return legacySuccess(transformRecordForResponse(created));
        }

        // GET /api/v1/admin/payment/providers/:id — get by id
        if (idMatch !== null && request.method === "GET") {
            const id = Number(idMatch[1]);
            const provider = await service.getById(id);
            return legacySuccess(provider ? transformRecordForResponse(provider) : null);
        }

        // PUT /api/v1/admin/payment/providers/:id — update
        if (idMatch !== null && request.method === "PUT") {
            const id = Number(idMatch[1]);
            const body = await request.json() as Record<string, unknown>;
            if (!body || typeof body !== "object") {
                return legacyError(400, "Request body must be a JSON object", "INVALID_BODY");
            }
            const updated = await service.update(id, {
                providerKey: body.provider_key as string | undefined,
                name: body.name as string | undefined,
                config: body.config !== undefined ? normalizeConfig(body.config) : undefined,
                supportedTypes: body.supported_types !== undefined ? normalizeStringOrArray(body.supported_types) : undefined,
                enabled: body.enabled !== undefined ? normalizeFlag(body.enabled) : undefined,
                paymentMode: body.payment_mode as string | undefined,
                sortOrder: body.sort_order as number | undefined,
                limits: body.limits !== undefined ? (typeof body.limits === "object" && body.limits !== null ? JSON.stringify(body.limits) : (body.limits as string)) : undefined,
                refundEnabled: body.refund_enabled !== undefined ? normalizeFlag(body.refund_enabled) : undefined,
                allowUserRefund: body.allow_user_refund !== undefined ? normalizeFlag(body.allow_user_refund) : undefined,
            });
            return legacySuccess(transformRecordForResponse(updated));
        }

        // DELETE /api/v1/admin/payment/providers/:id — delete
        if (idMatch !== null && request.method === "DELETE") {
            const id = Number(idMatch[1]);
            await service.delete(id);
            return legacySuccess({ message: "Payment provider deleted successfully" });
        }

        return null;
    } catch (error: unknown) {
        if (error instanceof AccessAuthError) return middlewareAuthError(401, error.code, error.message);
        if (error instanceof PaymentProviderError) return legacyError(error.status, error.message, error.code);
        return legacyInternalError();
    }
}
