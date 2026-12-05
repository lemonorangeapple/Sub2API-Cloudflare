import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

import { classifyBackendRoute } from "../src/routes.ts";

const FRONTEND_API_DIR = fileURLToPath(new URL("../../../frontend/src/api", import.meta.url));

async function walkApiFiles(dir) {
    const entries = await readdir(dir, { withFileTypes: true });
    const out = [];
    for (const entry of entries) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
            if (entry.name === "__tests__") continue;
            out.push(...(await walkApiFiles(full)));
        } else if (entry.isFile() && entry.name.endsWith(".ts") && !entry.name.endsWith(".spec.ts")) {
            out.push(full);
        }
    }
    return out;
}

function normalizeFrontendRoutePath(rawPath, clientKind) {
    const stripped = rawPath
        .split("?")[0]
        .replace(/\$\{buildApiUrl\(([^)]+)\)\}/gu, (_m, inner) => inner.replace(/['"`]/gu, ""))
        .replace(/\$\{encodeURIComponent\([^)]+\)\}/gu, "1")
        .replace(/\$\{[^}]+\}/gu, "1")
        .trim();

    if (!stripped) return null;
    if (/^https?:\/\//iu.test(stripped)) return null;

    let normalized = stripped.startsWith("/") ? stripped : `/${stripped}`;
    if (clientKind === "setup" || clientKind === "gateway") {
        return normalized;
    }
    if (normalized === "/api/v1" || normalized.startsWith("/api/v1/") || normalized.startsWith("/setup/")) {
        return normalized;
    }
    if (normalized === "/v1" || normalized.startsWith("/v1/")) {
        return normalized;
    }
    return `/api/v1${normalized}`;
}

test("every statically extracted frontend API route is owned by the Worker classifier", async () => {
    const files = (await walkApiFiles(FRONTEND_API_DIR)).sort();
    assert.ok(files.length > 0, "expected frontend API files");

    const callPattern = /(apiClient|setupClient)\.(get|post|put|patch|delete|request)\s*(?:<[^>]*>)?\s*\(\s*([`'"])([^'"`\n]+)\3|build(Api|Gateway)Url\(\s*([`'"])([^'"`\n]+)\6/gu;
    const routes = [];

    for (const file of files) {
        const source = await readFile(file, "utf8");
        const rel = path.relative(FRONTEND_API_DIR, file);
        const lines = source.split("\n");
        const lineOffsetToNumber = (offset) => source.slice(0, offset).split("\n").length;

        for (const match of source.matchAll(callPattern)) {
            const clientKind = match[1] === "setupClient"
                ? "setup"
                : match[5] === "Gateway"
                    ? "gateway"
                    : "api";
            const method = (match[2] ?? "GET").toUpperCase();
            const rawTarget = match[4] ?? match[7] ?? "";
            const routePath = normalizeFrontendRoutePath(rawTarget, clientKind);
            if (!routePath) continue;
            // Skip root baseURL helper and bare dynamic-prefix template strings
            if (routePath === "/" || routePath === "/api/v1/1") continue;
            routes.push({
                method,
                path: routePath,
                source: rel,
                line: Math.min(lines.length, lineOffsetToNumber(match.index ?? 0)),
            });
        }
    }

    assert.ok(routes.length > 100, `expected > 100 extracted frontend routes, got ${routes.length}`);

    for (const route of routes) {
        assert.notEqual(
            classifyBackendRoute(route.path),
            null,
            `${route.method} ${route.path} (${route.source}:${route.line})`
        );
    }
});
