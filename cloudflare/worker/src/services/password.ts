export interface PasswordVerifier {
    verify(password: string, passwordHash: string): Promise<boolean>;
}

export interface PasswordHasher extends PasswordVerifier {
    hash(password: string): Promise<string>;
}

interface BcryptModule {
    compare(password: string, hash: string): Promise<boolean>;
    hash(password: string, rounds: number): Promise<string>;
}

const DEFAULT_PBKDF2_ITERATIONS = 100_000;
const MAX_PBKDF2_ITERATIONS = 100_000;
const DUMMY_BCRYPT_HASH = "$2b$10$nOUIs5kJ7naTuTFkBy1veuK0kSxUFXfuaOKdOKf9xYT0KKIGSJwFa";
const DUMMY_PBKDF2_SALT = new Uint8Array(16);

export class BcryptPasswordService implements PasswordHasher {
    readonly #rounds: number;

    constructor(rounds = 10) {
        if (!Number.isInteger(rounds) || rounds < 10 || rounds > 16) {
            throw new RangeError("bcrypt rounds must be an integer between 10 and 16");
        }
        this.#rounds = rounds;
    }

    async verify(password: string, passwordHash: string): Promise<boolean> {
        if (passwordHash.startsWith("$pbkdf2-sha256$")) {
            return verifyPbkdf2Sha256(password, passwordHash);
        }
        if (passwordHash === DUMMY_BCRYPT_HASH) {
            // Avoid expensive pure-JS bcrypt work on unknown-user constant-time dummy checks.
            await derivePbkdf2Bits(password, DUMMY_PBKDF2_SALT, DEFAULT_PBKDF2_ITERATIONS, 256);
            return false;
        }
        if (!isSupportedBcryptHash(passwordHash) || utf8Length(password) > 72) {
            return false;
        }
        try {
            const bcrypt = await loadBcrypt();
            return await bcrypt.compare(password, passwordHash);
        } catch {
            return false;
        }
    }

    async hash(password: string): Promise<string> {
        if (password.length < 6) {
            throw new RangeError("password must be at least 6 characters");
        }
        if (utf8Length(password) > 1024) {
            throw new RangeError("password must be at most 1024 UTF-8 bytes");
        }
        void this.#rounds;
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const derived = await derivePbkdf2Bits(password, salt, DEFAULT_PBKDF2_ITERATIONS, 256);
        return `$pbkdf2-sha256$${DEFAULT_PBKDF2_ITERATIONS}$${toBase64Url(salt)}$${toBase64Url(derived)}`;
    }
}

async function derivePbkdf2Bits(
    password: string,
    salt: Uint8Array,
    iterations: number,
    bits: number
): Promise<Uint8Array> {
    const key = await crypto.subtle.importKey(
        "raw",
        new TextEncoder().encode(password),
        "PBKDF2",
        false,
        ["deriveBits"]
    );
    const derivedBuffer = await crypto.subtle.deriveBits(
        {
            name: "PBKDF2",
            hash: "SHA-256",
            salt,
            iterations
        },
        key,
        bits
    );
    return new Uint8Array(derivedBuffer);
}

async function verifyPbkdf2Sha256(password: string, encodedHash: string): Promise<boolean> {
    const parts = encodedHash.split("$");
    // Expected: ["", "pbkdf2-sha256", "<iterations>", "<saltB64Url>", "<hashB64Url>"]
    if (parts.length !== 5 || parts[1] !== "pbkdf2-sha256") {
        return false;
    }
    const iterations = Number(parts[2]);
    if (!Number.isInteger(iterations) || iterations < 10_000 || iterations > MAX_PBKDF2_ITERATIONS) {
        return false;
    }
    const salt = fromBase64Url(parts[3] ?? "");
    const expected = fromBase64Url(parts[4] ?? "");
    if (!salt || !expected || salt.byteLength < 8 || expected.byteLength < 16) {
        return false;
    }
    try {
        const actual = await derivePbkdf2Bits(password, salt, iterations, expected.byteLength * 8);
        return timingSafeEqualBytes(actual, expected);
    } catch {
        return false;
    }
}

function timingSafeEqualBytes(left: Uint8Array, right: Uint8Array): boolean {
    if (left.byteLength !== right.byteLength) {
        return false;
    }
    let diff = 0;
    for (let i = 0; i < left.byteLength; i += 1) {
        diff |= left[i]! ^ right[i]!;
    }
    return diff === 0;
}

function toBase64Url(bytes: Uint8Array): string {
    let binary = "";
    for (let i = 0; i < bytes.byteLength; i += 1) {
        binary += String.fromCharCode(bytes[i]!);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(value: string): Uint8Array | null {
    if (value === "" || !/^[A-Za-z0-9_-]+$/u.test(value)) {
        return null;
    }
    const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (value.length % 4)) % 4);
    try {
        const binary = atob(padded);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i += 1) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes;
    } catch {
        return null;
    }
}

async function loadBcrypt(): Promise<BcryptModule> {
    const loaded = await import("bcryptjs");
    return loaded.default;
}

function isSupportedBcryptHash(value: string): boolean {
    return /^\$2[ab]\$\d{2}\$[./A-Za-z0-9]{53}$/u.test(value);
}

function utf8Length(value: string): number {
    return new TextEncoder().encode(value).byteLength;
}
