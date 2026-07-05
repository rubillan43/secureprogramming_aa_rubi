<?php
declare(strict_types=1);

namespace MediChain\HealthVault;

/**
 * Secure replacement for the auth.php credential logic.
 *
 * Fixes:
 *   Flaw D  Defective Bound Constraint (byte vs character length)
 *           Legacy code used strlen() which counts BYTES. A UTF-8 multi-byte
 *           payload (e.g. emoji = 4 bytes each) could carry only ~64 visible
 *           characters yet exceed 256 bytes, or conversely pack far more
 *           semantic characters than intended - defeating the guard and
 *           enabling truncation/DoS anomalies. We now measure CHARACTERS with
 *           mb_strlen() and additionally cap raw bytes as defence-in-depth.
 *
 *   Flaw E  Obsolete Cryptographic Primitive (MD5)
 *           MD5 is fast, unsalted here, and collision-broken. It is replaced
 *           with Argon2id (PASSWORD_ARGON2ID): a salted, memory-hard,
 *           time-hard KDF that mathematically disrupts GPU/ASIC scale-out
 *           and offline cracking pipelines.
 */
final class AuthService
{
    /** Maximum accepted key length, measured in CHARACTERS. */
    public const MAX_KEY_CHARS = 256;

    /** Hard upper bound on raw bytes (defence-in-depth against DoS). */
    public const MAX_KEY_BYTES = 4096;

    /**
     * Argon2id cost parameters. Tuned so a single verification is cheap for
     * the server (~tens of ms) but a brute-force farm pays the full
     * memory (64 MiB) x time (4 passes) cost for every single guess.
     *
     * @var array<string,int>
     */
    private const ARGON2_OPTIONS = [
        'memory_cost' => 65536, // 64 MiB  -> memory-hardness
        'time_cost'   => 4,     // 4 passes -> time-hardness
        'threads'     => 2,     // lanes    -> parallelism within one hash
    ];

    /**
     * Semantic, multi-byte-safe length validation.
     * Returns true when the key is within BOTH the character and byte bounds.
     */
    public function isLengthValid(string $key): bool
    {
        $chars = mb_strlen($key, 'UTF-8'); // counts characters, not bytes
        $bytes = strlen($key);             // raw byte allocation
        return $chars >= 1
            && $chars <= self::MAX_KEY_CHARS
            && $bytes <= self::MAX_KEY_BYTES;
    }

    /** Produce an Argon2id hash for storage (never MD5). */
    public function hashKey(string $key): string
    {
        return password_hash($key, PASSWORD_ARGON2ID, self::ARGON2_OPTIONS);
    }

    /**
     * Constant-time credential verification. password_verify() internally
     * uses a timing-safe comparison, closing the timing side-channel that a
     * naive === on the digest would open.
     */
    public function verifyKey(string $key, string $hash): bool
    {
        return password_verify($key, $hash);
    }

    /** Signal that a stored hash should be re-hashed (e.g. legacy MD5 row). */
    public function needsRehash(string $hash): bool
    {
        return password_needs_rehash($hash, PASSWORD_ARGON2ID, self::ARGON2_OPTIONS);
    }
}
