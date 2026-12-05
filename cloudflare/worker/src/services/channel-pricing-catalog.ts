// Model pricing catalog (prices per token in USD).

export interface ModelPricingEntry {
    inputPricePerToken: number;
    outputPricePerToken: number;
    cacheWritePrice: number | null;
    cacheReadPrice: number | null;
    imageOutputPrice: number | null;
}

export interface ModelPricingResult {
    found: boolean;
    inputPrice?: number;
    outputPrice?: number;
    cacheWritePrice?: number | null;
    cacheReadPrice?: number | null;
    imageOutputPrice?: number | null;
}

const platformToProvider: Record<string, string> = {
    anthropic: "anthropic",
    openai: "openai",
    gemini: "google",
    antigravity: "anthropic",
    grok: "xai",
};

const PRICING_CATALOG: Record<string, Record<string, ModelPricingEntry>> = {
    anthropic: {
        "claude-opus-4-6": {
            inputPricePerToken: 1.5e-5, outputPricePerToken: 7.5e-5,
            cacheWritePrice: 1.875e-5, cacheReadPrice: 1.5e-6, imageOutputPrice: null,
        },
        "claude-opus-4-5-20251101": {
            inputPricePerToken: 5e-6, outputPricePerToken: 2.5e-5,
            cacheWritePrice: 6.25e-6, cacheReadPrice: 5e-7, imageOutputPrice: null,
        },
        "claude-opus-4-1-20250805": {
            inputPricePerToken: 1.5e-5, outputPricePerToken: 7.5e-5,
            cacheWritePrice: 1.875e-5, cacheReadPrice: 1.5e-6, imageOutputPrice: null,
        },
        "claude-opus-4-20250514": {
            inputPricePerToken: 1.5e-5, outputPricePerToken: 7.5e-5,
            cacheWritePrice: 1.875e-5, cacheReadPrice: 1.5e-6, imageOutputPrice: null,
        },
        "claude-sonnet-4-6": {
            inputPricePerToken: 3e-6, outputPricePerToken: 1.5e-5,
            cacheWritePrice: 3.75e-6, cacheReadPrice: 3e-7, imageOutputPrice: null,
        },
        "claude-sonnet-4-5-20250929": {
            inputPricePerToken: 3e-6, outputPricePerToken: 1.5e-5,
            cacheWritePrice: 3.75e-6, cacheReadPrice: 3e-7, imageOutputPrice: null,
        },
        "claude-sonnet-4-20250514": {
            inputPricePerToken: 3e-6, outputPricePerToken: 1.5e-5,
            cacheWritePrice: 3.75e-6, cacheReadPrice: 3e-7, imageOutputPrice: null,
        },
        "claude-sonnet-4": {
            inputPricePerToken: 3e-6, outputPricePerToken: 1.5e-5,
            cacheWritePrice: 3.75e-6, cacheReadPrice: 3e-7, imageOutputPrice: null,
        },
        "claude-haiku-4-5-20251001": {
            inputPricePerToken: 1e-6, outputPricePerToken: 5e-6,
            cacheWritePrice: 1.25e-6, cacheReadPrice: 1e-7, imageOutputPrice: null,
        },
        "claude-3-7-sonnet-20250219": {
            inputPricePerToken: 3e-6, outputPricePerToken: 1.5e-5,
            cacheWritePrice: 3.75e-6, cacheReadPrice: 3e-7, imageOutputPrice: null,
        },
        "claude-3-5-sonnet-20241022": {
            inputPricePerToken: 3e-6, outputPricePerToken: 1.5e-5,
            cacheWritePrice: 3.75e-6, cacheReadPrice: 3e-7, imageOutputPrice: 4e-3,
        },
        "claude-3-5-haiku-20241022": {
            inputPricePerToken: 8e-7, outputPricePerToken: 4e-6,
            cacheWritePrice: 1e-6, cacheReadPrice: 8e-8, imageOutputPrice: 4e-3,
        },
        "claude-3-opus-20240229": {
            inputPricePerToken: 1.5e-5, outputPricePerToken: 7.5e-5,
            cacheWritePrice: 1.875e-5, cacheReadPrice: 1.5e-6, imageOutputPrice: 4e-3,
        },
        "claude-3-haiku-20240307": {
            inputPricePerToken: 2.5e-7, outputPricePerToken: 1.25e-6,
            cacheWritePrice: 3.125e-7, cacheReadPrice: 2.5e-8, imageOutputPrice: 4e-3,
        },
    },
    openai: {
        "gpt-5": {
            inputPricePerToken: 1.25e-6, outputPricePerToken: 1e-5,
            cacheWritePrice: null, cacheReadPrice: 1.25e-7, imageOutputPrice: null,
        },
        "gpt-5-mini": {
            inputPricePerToken: 2.5e-7, outputPricePerToken: 2e-6,
            cacheWritePrice: null, cacheReadPrice: 2.5e-8, imageOutputPrice: null,
        },
        "gpt-5-nano": {
            inputPricePerToken: 5e-8, outputPricePerToken: 4e-7,
            cacheWritePrice: null, cacheReadPrice: 5e-9, imageOutputPrice: null,
        },
        "gpt-5-codex": {
            inputPricePerToken: 1.25e-6, outputPricePerToken: 1e-5,
            cacheWritePrice: null, cacheReadPrice: 1.25e-7, imageOutputPrice: null,
        },
        "gpt-4.1": {
            inputPricePerToken: 2e-6, outputPricePerToken: 8e-6,
            cacheWritePrice: null, cacheReadPrice: 5e-7, imageOutputPrice: null,
        },
        "gpt-4.1-mini": {
            inputPricePerToken: 4e-7, outputPricePerToken: 1.6e-6,
            cacheWritePrice: null, cacheReadPrice: 1e-7, imageOutputPrice: null,
        },
        "gpt-4.1-nano": {
            inputPricePerToken: 1e-7, outputPricePerToken: 4e-7,
            cacheWritePrice: null, cacheReadPrice: 2.5e-8, imageOutputPrice: null,
        },
        "gpt-4.5-preview": {
            inputPricePerToken: 7.5e-5, outputPricePerToken: 1.5e-4,
            cacheWritePrice: null, cacheReadPrice: 3.75e-5, imageOutputPrice: null,
        },
        "gpt-4o": {
            inputPricePerToken: 2.5e-6, outputPricePerToken: 1e-5,
            cacheWritePrice: 3.125e-6, cacheReadPrice: 1.25e-6, imageOutputPrice: null,
        },
        "gpt-4o-2024-08-06": {
            inputPricePerToken: 2.5e-6, outputPricePerToken: 1e-5,
            cacheWritePrice: 3.125e-6, cacheReadPrice: 1.25e-6, imageOutputPrice: null,
        },
        "gpt-4o-mini": {
            inputPricePerToken: 1.5e-7, outputPricePerToken: 6e-7,
            cacheWritePrice: 1.875e-7, cacheReadPrice: 7.5e-8, imageOutputPrice: null,
        },
        "gpt-4o-mini-2024-07-18": {
            inputPricePerToken: 1.5e-7, outputPricePerToken: 6e-7,
            cacheWritePrice: 1.875e-7, cacheReadPrice: 7.5e-8, imageOutputPrice: null,
        },
        "gpt-4-turbo": {
            inputPricePerToken: 1e-5, outputPricePerToken: 3e-5,
            cacheWritePrice: null, cacheReadPrice: null, imageOutputPrice: null,
        },
        "gpt-4-turbo-2024-04-09": {
            inputPricePerToken: 1e-5, outputPricePerToken: 3e-5,
            cacheWritePrice: null, cacheReadPrice: null, imageOutputPrice: null,
        },
        "gpt-3.5-turbo-0125": {
            inputPricePerToken: 5e-7, outputPricePerToken: 1.5e-6,
            cacheWritePrice: null, cacheReadPrice: null, imageOutputPrice: null,
        },
        "o3": {
            inputPricePerToken: 2e-6, outputPricePerToken: 8e-6,
            cacheWritePrice: null, cacheReadPrice: 5e-7, imageOutputPrice: null,
        },
        "o3-mini": {
            inputPricePerToken: 1.1e-6, outputPricePerToken: 4.4e-6,
            cacheWritePrice: null, cacheReadPrice: 5.5e-7, imageOutputPrice: null,
        },
        "o4-mini": {
            inputPricePerToken: 1.1e-6, outputPricePerToken: 4.4e-6,
            cacheWritePrice: null, cacheReadPrice: 2.75e-7, imageOutputPrice: null,
        },
        "o1": {
            inputPricePerToken: 1.5e-5, outputPricePerToken: 6e-5,
            cacheWritePrice: null, cacheReadPrice: 7.5e-6, imageOutputPrice: null,
        },
        "text-embedding-3-small": {
            inputPricePerToken: 2e-8, outputPricePerToken: 0,
            cacheWritePrice: null, cacheReadPrice: null, imageOutputPrice: null,
        },
        "text-embedding-3-large": {
            inputPricePerToken: 1.3e-7, outputPricePerToken: 0,
            cacheWritePrice: null, cacheReadPrice: null, imageOutputPrice: null,
        },
        "gpt-image-1": {
            inputPricePerToken: 5e-6, outputPricePerToken: 0,
            cacheWritePrice: null, cacheReadPrice: 1.25e-6, imageOutputPrice: 0.04,
        },
    },
    google: {
        "gemini-3-pro-preview": {
            inputPricePerToken: 2e-6, outputPricePerToken: 1.2e-5,
            cacheWritePrice: null, cacheReadPrice: 5e-7, imageOutputPrice: null,
        },
        "gemini-2.5-pro": {
            inputPricePerToken: 1.25e-6, outputPricePerToken: 1e-5,
            cacheWritePrice: null, cacheReadPrice: 3.125e-7, imageOutputPrice: null,
        },
        "gemini-2.5-flash": {
            inputPricePerToken: 3e-7, outputPricePerToken: 2.5e-6,
            cacheWritePrice: null, cacheReadPrice: 7.5e-8, imageOutputPrice: null,
        },
        "gemini-2.5-flash-lite": {
            inputPricePerToken: 1e-7, outputPricePerToken: 4e-7,
            cacheWritePrice: null, cacheReadPrice: 2.5e-8, imageOutputPrice: null,
        },
        "gemini-2.5-flash-image": {
            inputPricePerToken: 3e-7, outputPricePerToken: 2.5e-6,
            cacheWritePrice: null, cacheReadPrice: null, imageOutputPrice: 0.039,
        },
        "gemini-2.0-flash": {
            inputPricePerToken: 1e-7, outputPricePerToken: 4e-7,
            cacheWritePrice: null, cacheReadPrice: 2.5e-8, imageOutputPrice: null,
        },
        "gemini-2.0-flash-exp": {
            inputPricePerToken: 1e-7, outputPricePerToken: 4e-7,
            cacheWritePrice: null, cacheReadPrice: 2.5e-8, imageOutputPrice: null,
        },
        "gemini-1.5-pro-002": {
            inputPricePerToken: 1.25e-6, outputPricePerToken: 5e-6,
            cacheWritePrice: null, cacheReadPrice: 3.125e-7, imageOutputPrice: null,
        },
        "gemini-1.5-flash-002": {
            inputPricePerToken: 7.5e-8, outputPricePerToken: 3e-7,
            cacheWritePrice: null, cacheReadPrice: 1.875e-8, imageOutputPrice: null,
        },
    },
    xai: {
        "grok-4": {
            inputPricePerToken: 3e-6, outputPricePerToken: 1.5e-5,
            cacheWritePrice: null, cacheReadPrice: 7.5e-7, imageOutputPrice: null,
        },
        "grok-3": {
            inputPricePerToken: 3e-6, outputPricePerToken: 1.5e-5,
            cacheWritePrice: null, cacheReadPrice: 7.5e-7, imageOutputPrice: null,
        },
        "grok-3-mini": {
            inputPricePerToken: 3e-7, outputPricePerToken: 5e-7,
            cacheWritePrice: null, cacheReadPrice: 7.5e-8, imageOutputPrice: null,
        },
        "grok-2-1212": {
            inputPricePerToken: 2e-6, outputPricePerToken: 1e-5,
            cacheWritePrice: null, cacheReadPrice: null, imageOutputPrice: null,
        },
        "grok-beta": {
            inputPricePerToken: 5e-6, outputPricePerToken: 1.5e-5,
            cacheWritePrice: null, cacheReadPrice: null, imageOutputPrice: null,
        },
    },
};

function toResult(p: ModelPricingEntry): ModelPricingResult {
    return {
        found: true,
        inputPrice: p.inputPricePerToken,
        outputPrice: p.outputPricePerToken,
        cacheWritePrice: p.cacheWritePrice,
        cacheReadPrice: p.cacheReadPrice,
        imageOutputPrice: p.imageOutputPrice,
    };
}

function normalizeModelCandidates(model: string): string[] {
    const trimmed = model.trim().toLowerCase();
    if (!trimmed) return [];
    const strippedVendor = trimmed.replace(/^(?:anthropic|openai|google|xai|models)\//u, "");
    const strippedTag = strippedVendor.replace(/:[^:]+$/u, "");
    const strippedDate = strippedTag
        .replace(/-(?:20\d{6}|20\d{2}-\d{2}-\d{2}|latest|preview|exp)$/u, "");
    return [...new Set([trimmed, strippedVendor, strippedTag, strippedDate].filter(Boolean))];
}

export function resolveDefaultModelPricing(model: string): ModelPricingResult {
    const candidates = normalizeModelCandidates(model);
    if (candidates.length === 0) return { found: false };

    for (const candidate of candidates) {
        for (const models of Object.values(PRICING_CATALOG)) {
            if (candidate in models) {
                return toResult(models[candidate]);
            }
        }
    }

    // Prefix match longest-first across known catalog entries
    let bestKey = "";
    let bestEntry: ModelPricingEntry | null = null;
    for (const candidate of candidates) {
        for (const models of Object.values(PRICING_CATALOG)) {
            for (const [catalogKey, entry] of Object.entries(models)) {
                if (candidate.startsWith(catalogKey) && catalogKey.length > bestKey.length) {
                    bestKey = catalogKey;
                    bestEntry = entry;
                }
            }
        }
    }
    if (bestEntry) return toResult(bestEntry);

    return { found: false };
}

export class ChannelPricingCatalogService {
    getModelPricing(model: string): ModelPricingResult {
        return resolveDefaultModelPricing(model);
    }

    listModelNamesByPlatform(platform: string): string[] {
        const provider = platformToProvider[platform];
        if (!provider) return [];
        const models = PRICING_CATALOG[provider];
        if (!models) return [];
        return Object.keys(models);
    }
}
