<?php
declare(strict_types=1);

namespace MediChain\HealthVault;

use RuntimeException;

/**
 * Minimal, dependency-free .env loader.
 *
 * Secure-coding principle: *Cryptographic Primitive Agility* and secret
 * decoupling. Secrets (DB password, AES key) are NEVER hardcoded in source.
 * They are read at runtime from an external .env file that is excluded from
 * version control via .gitignore. This shrinks the attack surface: leaking
 * the repository no longer leaks the vault key.
 */
final class Env
{
    /** @var array<string,string> */
    private static array $cache = [];

    /**
     * Parse a KEY=VALUE .env file into the in-process cache.
     * Lines starting with '#' and blank lines are ignored. Inline
     * trailing comments after two spaces + '#' are stripped.
     */
    public static function load(string $path): void
    {
        if (!is_readable($path)) {
            throw new RuntimeException("Environment file not readable: {$path}");
        }

        $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }
            if (!str_contains($line, '=')) {
                continue;
            }
            [$key, $value] = explode('=', $line, 2);
            $key   = trim($key);
            // Strip inline comments and surrounding quotes/whitespace.
            $value = preg_replace('/\s+#.*$/', '', $value) ?? $value;
            $value = trim($value);
            $value = trim($value, "\"'");
            self::$cache[$key] = $value;
        }
    }

    /**
     * Fetch a required environment value. Fails loudly (fail-closed) if a
     * mandatory secret is absent rather than silently using an empty key.
     */
    public static function get(string $key, ?string $default = null): string
    {
        if (array_key_exists($key, self::$cache)) {
            return self::$cache[$key];
        }
        $fromProcess = getenv($key);
        if ($fromProcess !== false) {
            return $fromProcess;
        }
        if ($default !== null) {
            return $default;
        }
        throw new RuntimeException("Missing required environment variable: {$key}");
    }
}
