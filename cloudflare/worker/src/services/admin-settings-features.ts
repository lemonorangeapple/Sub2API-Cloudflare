import type { D1SettingsRepository } from "../repositories/settings.ts";

export class AdminSettingsFeatureError extends Error {
    readonly status: number;
    readonly code: string;

    constructor(status: number, code: string, message: string) {
        super(message);
        this.name = "AdminSettingsFeatureError";
        this.status = status;
        this.code = code;
    }
}

function clamp(value: number, min: number, max: number): number {
    return Math.min(max, Math.max(min, value));
}

function parseJsonSetting(raw: string | undefined): Record<string, unknown> {
    if (!raw) return {};
    try {
        const obj = JSON.parse(raw);
        return (obj && typeof obj === "object" && !Array.isArray(obj)) ? obj : {};
    } catch { return {}; }
}

export class D1AdminSettingsFeatureService {
    readonly #repo: D1SettingsRepository;

    constructor(repo: D1SettingsRepository) {
        this.#repo = repo;
    }

    // ===== Overload Cooldown =====

    async getOverloadCooldown(): Promise<{ enabled: boolean; cooldownMinutes: number }> {
        const raw = (await this.#repo.getMany(["overload_cooldown_settings"]))["overload_cooldown_settings"];
        const obj = parseJsonSetting(raw);
        return {
            enabled: obj.enabled === true,
            cooldownMinutes: clamp(typeof obj.cooldown_minutes === "number" ? obj.cooldown_minutes : 10, 1, 120),
        };
    }

    async setOverloadCooldown(input: { enabled: boolean; cooldownMinutes: number }): Promise<{ enabled: boolean; cooldownMinutes: number }> {
        const enabled = input.enabled;
        const cooldownMinutes = enabled ? clamp(input.cooldownMinutes ?? 10, 1, 120) : 10;
        await this.#repo.upsertMany({ overload_cooldown_settings: JSON.stringify({ enabled, cooldown_minutes: cooldownMinutes }) }, new Date().toISOString());
        return this.getOverloadCooldown();
    }

    // ===== Rate Limit 429 Cooldown =====

    async getRateLimit429Cooldown(): Promise<{ enabled: boolean; cooldownSeconds: number }> {
        const raw = (await this.#repo.getMany(["rate_limit_429_cooldown_settings"]))["rate_limit_429_cooldown_settings"];
        const obj = parseJsonSetting(raw);
        return {
            enabled: obj.enabled === true,
            cooldownSeconds: clamp(typeof obj.cooldown_seconds === "number" ? obj.cooldown_seconds : 5, 1, 7200),
        };
    }

    async setRateLimit429Cooldown(input: { enabled: boolean; cooldownSeconds: number }): Promise<{ enabled: boolean; cooldownSeconds: number }> {
        const enabled = input.enabled;
        const cooldownSeconds = enabled ? clamp(input.cooldownSeconds ?? 5, 1, 7200) : 5;
        await this.#repo.upsertMany({ rate_limit_429_cooldown_settings: JSON.stringify({ enabled, cooldown_seconds: cooldownSeconds }) }, new Date().toISOString());
        return this.getRateLimit429Cooldown();
    }

    // ===== Stream Timeout =====

    async getStreamTimeout(): Promise<{ enabled: boolean; action: string; tempUnschedMinutes: number; thresholdCount: number; thresholdWindowMinutes: number }> {
        const raw = (await this.#repo.getMany(["stream_timeout_settings"]))["stream_timeout_settings"];
        const obj = parseJsonSetting(raw);
        const validActions = ["temp_unsched", "error", "none"];
        const action = typeof obj.action === "string" && validActions.includes(obj.action) ? obj.action : "temp_unsched";
        return {
            enabled: obj.enabled === true,
            action,
            tempUnschedMinutes: clamp(typeof obj.temp_unsched_minutes === "number" ? obj.temp_unsched_minutes : 10, 1, 1440),
            thresholdCount: clamp(typeof obj.threshold_count === "number" ? obj.threshold_count : 3, 1, 100),
            thresholdWindowMinutes: clamp(typeof obj.threshold_window_minutes === "number" ? obj.threshold_window_minutes : 5, 1, 1440),
        };
    }

    async setStreamTimeout(input: { enabled: boolean; action: string; tempUnschedMinutes?: number; thresholdCount?: number; thresholdWindowMinutes?: number }): Promise<Awaited<ReturnType<D1AdminSettingsFeatureService["getStreamTimeout"]>>> {
        const validActions = ["temp_unsched", "error", "none"];
        if (!validActions.includes(input.action)) {
            throw new AdminSettingsFeatureError(400, "STREAM_TIMEOUT_INVALID_ACTION", "action must be temp_unsched, error, or none");
        }
        const settings = {
            enabled: input.enabled,
            action: input.action,
            temp_unsched_minutes: clamp(input.tempUnschedMinutes ?? 10, 1, 1440),
            threshold_count: clamp(input.thresholdCount ?? 3, 1, 100),
            threshold_window_minutes: clamp(input.thresholdWindowMinutes ?? 5, 1, 1440),
        };
        await this.#repo.upsertMany({ stream_timeout_settings: JSON.stringify(settings) }, new Date().toISOString());
        return this.getStreamTimeout();
    }

    // ===== Rectifier =====

    async getRectifier(): Promise<{ enabled: boolean; thinkingSignatureEnabled: boolean; thinkingBudgetEnabled: boolean; apikeySignatureEnabled: boolean; apikeySignaturePatterns: string[] }> {
        const raw = (await this.#repo.getMany(["rectifier_settings"]))["rectifier_settings"];
        const obj = parseJsonSetting(raw);
        return {
            enabled: obj.enabled === true,
            thinkingSignatureEnabled: obj.thinking_signature_enabled === true,
            thinkingBudgetEnabled: obj.thinking_budget_enabled === true,
            apikeySignatureEnabled: obj.apikey_signature_enabled === true,
            apikeySignaturePatterns: Array.isArray(obj.apikey_signature_patterns) ? (obj.apikey_signature_patterns as string[]).filter((s) => typeof s === "string") : [],
        };
    }

    async setRectifier(input: { enabled: boolean; thinkingSignatureEnabled: boolean; thinkingBudgetEnabled: boolean; apikeySignatureEnabled: boolean; apikeySignaturePatterns?: string[] }): Promise<Awaited<ReturnType<D1AdminSettingsFeatureService["getRectifier"]>>> {
        const patterns = (input.apikeySignaturePatterns ?? []).map((p) => p.trim()).filter((p) => p.length > 0 && p.length <= 500).slice(0, 50);
        const settings = {
            enabled: input.enabled,
            thinking_signature_enabled: input.thinkingSignatureEnabled,
            thinking_budget_enabled: input.thinkingBudgetEnabled,
            apikey_signature_enabled: input.apikeySignatureEnabled,
            apikey_signature_patterns: patterns,
        };
        await this.#repo.upsertMany({ rectifier_settings: JSON.stringify(settings) }, new Date().toISOString());
        return this.getRectifier();
    }

    // ===== Beta Policy =====

    async getBetaPolicy(): Promise<{ rules: unknown[] }> {
        const raw = (await this.#repo.getMany(["beta_policy_settings"]))["beta_policy_settings"];
        const obj = parseJsonSetting(raw);
        return { rules: Array.isArray(obj.rules) ? obj.rules : [] };
    }

    async setBetaPolicy(input: { rules: unknown[] }): Promise<{ rules: unknown[] }> {
        const rules = Array.isArray(input.rules) ? input.rules : [];
        await this.#repo.upsertMany({ beta_policy_settings: JSON.stringify({ rules }) }, new Date().toISOString());
        return this.getBetaPolicy();
    }

    // ===== Admin API Key =====

    async getAdminApiKeyStatus(): Promise<{ exists: boolean; maskedKey: string | null }> {
        const raw = (await this.#repo.getMany(["admin_api_key"]))["admin_api_key"];
        if (!raw) return { exists: false, maskedKey: null };
        if (raw.length > 14) {
            return { exists: true, maskedKey: raw.slice(0, 10) + "..." + raw.slice(-4) };
        }
        return { exists: true, maskedKey: raw };
    }

    async regenerateAdminApiKey(): Promise<{ key: string }> {
        const bytes = new Uint8Array(32);
        globalThis.crypto.getRandomValues(bytes);
        const hex = Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
        const key = "admin-" + hex;
        await this.#repo.upsertMany({ admin_api_key: key }, new Date().toISOString());
        return { key };
    }

    async deleteAdminApiKey(): Promise<void> {
        await this.#repo.delete("admin_api_key");
    }

    // ===== Web Search Emulation =====

    async getWebSearchEmulation(): Promise<{ enabled: boolean; providers: unknown[] }> {
        const raw = (await this.#repo.getMany(["web_search_emulation_config"]))["web_search_emulation_config"];
        const obj = parseJsonSetting(raw);
        const providers = Array.isArray(obj.providers) ? (obj.providers as Record<string, unknown>[]).map((p) => ({
            type: p.type ?? "",
            api_key: "",
            api_key_configured: typeof p.api_key === "string" && p.api_key.length > 0,
            quota_limit: p.quota_limit ?? null,
            subscribed_at: p.subscribed_at ?? null,
            quota_used: typeof p.quota_used === "number" ? p.quota_used : 0,
            proxy_id: p.proxy_id ?? null,
            expires_at: p.expires_at ?? null,
        })) : [];
        return { enabled: obj.enabled === true, providers };
    }

    async setWebSearchEmulation(input: { enabled: boolean; providers: unknown[] }): Promise<{ enabled: boolean; providers: unknown[] }> {
        const existingRaw = (await this.#repo.getMany(["web_search_emulation_config"]))["web_search_emulation_config"];
        const existingObj = parseJsonSetting(existingRaw);
        const existingByType = new Map<string, Record<string, unknown>>();
        if (Array.isArray(existingObj.providers)) {
            for (const p of existingObj.providers as Record<string, unknown>[]) {
                if (typeof p?.type === "string" && p.type) existingByType.set(p.type, p);
            }
        }
        const incoming = Array.isArray(input.providers) ? input.providers : [];
        const merged = incoming
            .filter((p): p is Record<string, unknown> => p !== null && typeof p === "object")
            .map((p) => {
                const type = typeof p.type === "string" ? p.type : "";
                const prev = existingByType.get(type);
                const incomingKey = typeof p.api_key === "string" ? p.api_key.trim() : "";
                return {
                    ...p,
                    type,
                    api_key: incomingKey || (typeof prev?.api_key === "string" ? prev.api_key : ""),
                    quota_used: typeof p.quota_used === "number" ? p.quota_used : (typeof prev?.quota_used === "number" ? prev.quota_used : 0),
                };
            });
        const settings = { enabled: input.enabled, providers: merged };
        await this.#repo.upsertMany({ web_search_emulation_config: JSON.stringify(settings) }, new Date().toISOString());
        return this.getWebSearchEmulation();
    }

    async testWebSearchEmulation(
        query: string,
        fetchImpl: typeof fetch = globalThis.fetch
    ): Promise<{ provider: string; query: string; results: Array<{ url: string; title: string; snippet: string; page_age?: string }> }> {
        const trimmed = query.trim();
        if (!trimmed) {
            throw new AdminSettingsFeatureError(400, "WEB_SEARCH_QUERY_REQUIRED", "Search query is required");
        }
        const raw = (await this.#repo.getMany(["web_search_emulation_config"]))["web_search_emulation_config"];
        const obj = parseJsonSetting(raw);
        const providers = Array.isArray(obj.providers) ? (obj.providers as Record<string, unknown>[]) : [];
        const active = providers.find((p) => typeof p.api_key === "string" && p.api_key.trim() !== "");
        if (!active) {
            throw new AdminSettingsFeatureError(400, "WEB_SEARCH_NO_PROVIDER", "No configured web search provider with an API key");
        }
        const providerType = String(active.type ?? "brave").toLowerCase();
        const apiKey = String(active.api_key).trim();

        if (providerType === "tavily") {
            const resp = await fetchImpl("https://api.tavily.com/search", {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify({ api_key: apiKey, query: trimmed, max_results: 5 }),
                signal: AbortSignal.timeout(10000),
            });
            if (!resp.ok) {
                throw new AdminSettingsFeatureError(502, "WEB_SEARCH_TEST_FAILED", `Tavily API returned HTTP ${resp.status}`);
            }
            const data = await resp.json() as { results?: Array<Record<string, unknown>> };
            const results = Array.isArray(data.results) ? data.results.map((r) => ({
                url: String(r.url ?? ""),
                title: String(r.title ?? ""),
                snippet: String(r.content ?? r.snippet ?? ""),
            })) : [];
            return { provider: "tavily", query: trimmed, results };
        }

        const searchUrl = new URL("https://api.search.brave.com/res/v1/web/search");
        searchUrl.searchParams.set("q", trimmed);
        searchUrl.searchParams.set("count", "5");
        const resp = await fetchImpl(searchUrl.toString(), {
            method: "GET",
            headers: {
                accept: "application/json",
                "x-subscription-token": apiKey,
            },
            signal: AbortSignal.timeout(10000),
        });
        if (!resp.ok) {
            throw new AdminSettingsFeatureError(502, "WEB_SEARCH_TEST_FAILED", `Brave Search API returned HTTP ${resp.status}`);
        }
        const data = await resp.json() as { web?: { results?: Array<Record<string, unknown>> } };
        const rawResults = Array.isArray(data.web?.results) ? data.web!.results : [];
        const results = rawResults.map((r) => ({
            url: String(r.url ?? ""),
            title: String(r.title ?? ""),
            snippet: String(r.description ?? r.snippet ?? ""),
            ...(typeof r.page_age === "string" ? { page_age: r.page_age } : {}),
        }));
        return { provider: providerType, query: trimmed, results };
    }

    async resetWebSearchUsage(providerType: string): Promise<{ message: string; provider_type: string }> {
        const raw = (await this.#repo.getMany(["web_search_emulation_config"]))["web_search_emulation_config"];
        const obj = parseJsonSetting(raw);
        const providers = Array.isArray(obj.providers) ? (obj.providers as Record<string, unknown>[]) : [];
        const target = providerType.trim().toLowerCase();
        const updated = providers.map((p) => {
            const pType = String(p.type ?? "").toLowerCase();
            if (!target || target === "all" || pType === target) {
                return { ...p, quota_used: 0 };
            }
            return p;
        });
        await this.#repo.upsertMany(
            { web_search_emulation_config: JSON.stringify({ enabled: obj.enabled === true, providers: updated }) },
            new Date().toISOString()
        );
        return { message: "Web search usage reset", provider_type: providerType || "all" };
    }
}
