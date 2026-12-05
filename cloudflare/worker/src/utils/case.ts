const DEFAULT_OPAQUE_OBJECT_KEYS = new Set<string>([
    "config",
    "credentials",
    "extra",
    "extra_headers",
    "body_override",
    "model_mapping",
    "variables",
    "placeholders",
    "headers",
    "metadata",
    "model_routing",
    "messages_dispatch_model_config"
]);

export const DEFAULT_PRESERVE_MAP_KEYS = new Set<string>([
    "methods",
    "rates",
    "model_mapping",
    "thresholds",
    "group_rates",
    "extra_headers",
    "body_override",
    "config",
    "credentials",
    "extra",
    "variables",
    "placeholders",
    "stats",
    "by_status_code",
    "by_platform",
    "by_group",
    "by_model",
    "headers",
    "metadata",
    "platform_quotas"
]);

/**
 * Convert a camelCase or mixed-acronym identifier to snake_case.
 * Preserves numeric windows like `5h`, `1d`, `7d` as `_5h`, `_1d`, `_7d`,
 * and avoids splitting `OAuth` -> `o_auth` or `P50` -> `p_50`.
 */
export function camelToSnakeKey(key: string): string {
    if (key === "" || !/[A-Z]/u.test(key)) {
        return key;
    }
    const normalized = key
        .replace(/OAuth/gu, "Oauth")
        .replace(/OpenAI/gu, "Openai")
        .replace(/([a-z])(\d+[hdmy])(?=[A-Z_]|$)/gu, "$1_$2")
        .replace(/([A-Z]+)([A-Z][a-z])/gu, "$1_$2")
        .replace(/([a-z0-9])([A-Z])/gu, "$1_$2")
        .toLowerCase()
        .replace(/__+/gu, "_");
    return normalized;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
    return value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof Date);
}

/**
 * Recursively transform object keys to snake_case while preserving dynamic map
 * dictionary keys (provider names, model IDs, headers, config/credentials maps, etc.).
 */
export function toSnakeCase<T = unknown>(
    value: T,
    preserveMapKeys: Set<string> = DEFAULT_PRESERVE_MAP_KEYS
): unknown {
    if (Array.isArray(value)) {
        return value.map((item) => toSnakeCase(item, preserveMapKeys));
    }
    if (!isPlainObject(value)) {
        return value;
    }

    const out: Record<string, unknown> = {};
    for (const [rawKey, rawVal] of Object.entries(value)) {
        if (rawVal === undefined) {
            continue;
        }
        const snakeKey = camelToSnakeKey(rawKey);
        if (DEFAULT_OPAQUE_OBJECT_KEYS.has(snakeKey)) {
            out[snakeKey] = rawVal;
            continue;
        }
        if (preserveMapKeys.has(snakeKey) && isPlainObject(rawVal)) {
            const mapCopy: Record<string, unknown> = {};
            for (const [entryKey, entryVal] of Object.entries(rawVal)) {
                if (entryVal !== undefined) {
                    mapCopy[entryKey] = toSnakeCase(entryVal, preserveMapKeys);
                }
            }
            out[snakeKey] = mapCopy;
            continue;
        }
        out[snakeKey] = toSnakeCase(rawVal, preserveMapKeys);
    }
    return out;
}
