<?php
declare(strict_types=1);

namespace MediChain\HealthVault;

use InvalidArgumentException;
use RuntimeException;

/**
 * Secure replacement for crypto_vault.php.
 *
 * Fixes:
 *   Flaw F  AES-128-ECB          -> AES-256-GCM (AEAD).
 *           ECB encrypts every 16-byte block independently, so identical
 *           plaintext blocks (e.g. the repeated "DIAGNOSIS: Stage-2 Carcinoma"
 *           strings in the seed data) produce identical ciphertext blocks,
 *           leaking structure/density. GCM chains a per-message nonce (IV)
 *           through a counter, so identical plaintexts encrypt to unrelated
 *           ciphertexts, AND it produces an authentication tag that detects
 *           tampering.
 *
 *   Flaw G  Hardcoded key         -> 32-byte key injected from .env.
 *
 * Serialization contract (the "runtime trap" the legacy comment warned about):
 *   package = base64( IV(12 bytes) || CIPHERTEXT(n bytes) || TAG(16 bytes) )
 *   The 12-byte nonce and 16-byte tag are packed on encrypt and precisely
 *   sliced back out on decrypt. A missing/short/tampered field fails closed.
 */
final class CryptoVault
{
    private const CIPHER  = 'aes-256-gcm';
    private const KEY_LEN = 32; // 256-bit key
    private const IV_LEN  = 12; // 96-bit nonce recommended for GCM
    private const TAG_LEN = 16; // 128-bit authentication tag

    /** @param string $key raw 32-byte key */
    public function __construct(private string $key)
    {
        if (strlen($this->key) !== self::KEY_LEN) {
            throw new InvalidArgumentException(
                'Vault key must be exactly 32 raw bytes (256-bit).'
            );
        }
    }

    /** Build a vault from the hex-encoded key stored in .env (VAULT_KEY_HEX). */
    public static function fromEnv(): self
    {
        $hex = Env::get('VAULT_KEY_HEX');
        $raw = @hex2bin($hex);
        if ($raw === false || strlen($raw) !== self::KEY_LEN) {
            throw new RuntimeException(
                'VAULT_KEY_HEX must decode to exactly 32 bytes (64 hex chars).'
            );
        }
        return new self($raw);
    }

    /**
     * Encrypt and serialize.
     *
     * @param string $plaintext raw medical payload
     * @param string $aad       optional Associated Authenticated Data (bound
     *                          into the tag but not encrypted, e.g. a record id)
     * @return string base64( IV || CIPHERTEXT || TAG )
     */
    public function encrypt(string $plaintext, string $aad = ''): string
    {
        // Fresh, cryptographically-random nonce PER message. Never reused.
        $iv  = random_bytes(self::IV_LEN);
        $tag = '';

        $ciphertext = openssl_encrypt(
            $plaintext,
            self::CIPHER,
            $this->key,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            $aad,
            self::TAG_LEN
        );

        if ($ciphertext === false) {
            throw new RuntimeException('Encryption failed.');
        }

        // Pack the transport frame: IV first, tag last, ciphertext between.
        return base64_encode($iv . $ciphertext . $tag);
    }

    /**
     * Deserialize, authenticate, and decrypt.
     *
     * A tampered ciphertext, tampered tag, wrong key, or truncated frame makes
     * openssl_decrypt() return false; we convert that into a single, isolated
     * RuntimeException. The failure is trapped here rather than propagating as
     * an unhandled fatal that could crash the worker (fail-closed, not
     * fail-open).
     */
    public function decrypt(string $package, string $aad = ''): string
    {
        $raw = base64_decode($package, true);
        if ($raw === false) {
            throw new RuntimeException('Vault package is not valid base64.');
        }

        // A well-formed frame must hold at least IV + TAG.
        if (strlen($raw) < self::IV_LEN + self::TAG_LEN) {
            throw new RuntimeException('Vault package is truncated / malformed.');
        }

        // Precise byte-slicing of the three serialized fields.
        $iv         = substr($raw, 0, self::IV_LEN);
        $tag        = substr($raw, -self::TAG_LEN);
        $ciphertext = substr($raw, self::IV_LEN, -self::TAG_LEN);

        $plaintext = openssl_decrypt(
            $ciphertext,
            self::CIPHER,
            $this->key,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            $aad
        );

        if ($plaintext === false) {
            // AEAD integrity check failed: ciphertext/tag/AAD mismatch.
            throw new RuntimeException('AEAD authentication failed: payload tampered or key invalid.');
        }

        return $plaintext;
    }
}
