export interface CookieEnv {
    CORS_ALLOWED_ORIGINS?: string;
}

export interface BuildSetCookieOptions {
    name: string;
    value: string;
    path: string;
    request: Request;
    env?: CookieEnv;
    maxAgeSeconds?: number;
    httpOnly?: boolean;
}

export interface BuildClearCookieOptions {
    name: string;
    path: string;
    request: Request;
    env?: CookieEnv;
    httpOnly?: boolean;
}

export function resolveCookieSecurityAttributes(request: Request, env?: CookieEnv): string[] {
    let secure = false;
    try {
        secure = new URL(request.url).protocol === "https:";
    } catch {
        secure = false;
    }
    const crossSiteConfigured = (env?.CORS_ALLOWED_ORIGINS?.trim() ?? "") !== "";
    if (secure && crossSiteConfigured) {
        return ["SameSite=None", "Secure"];
    }
    return secure ? ["SameSite=Lax", "Secure"] : ["SameSite=Lax"];
}

export function buildSetCookie(options: BuildSetCookieOptions): string {
    const parts = [
        `${options.name}=${encodeURIComponent(options.value)}`,
        `Path=${options.path}`
    ];
    if (options.maxAgeSeconds !== undefined) {
        parts.push(`Max-Age=${options.maxAgeSeconds}`);
    }
    if (options.httpOnly ?? true) {
        parts.push("HttpOnly");
    }
    parts.push(...resolveCookieSecurityAttributes(options.request, options.env));
    return parts.join("; ");
}

export function buildClearCookie(options: BuildClearCookieOptions): string {
    const parts = [
        `${options.name}=`,
        `Path=${options.path}`,
        "Max-Age=0"
    ];
    if (options.httpOnly ?? true) {
        parts.push("HttpOnly");
    }
    parts.push(...resolveCookieSecurityAttributes(options.request, options.env));
    return parts.join("; ");
}
