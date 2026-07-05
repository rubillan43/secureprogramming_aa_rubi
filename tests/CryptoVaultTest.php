<?php
declare(strict_types=1);

namespace MediChain\HealthVault\Tests;

use MediChain\HealthVault\CryptoVault;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use InvalidArgumentException;

/**
 * Cryptographic lifecycle assertions for crypto_vault.php (Question 3).
 *
 * Explicit runtime states verified:
 *   (1) Untampered cryptographic lifecycle        -> encrypt/decrypt round-trip
 *   (2) Tampered ciphertext execution path        -> AEAD exception is thrown
 *   (3) Structural / IV-uniqueness guarantees      -> nonce never repeats
 */
final class CryptoVaultTest extends TestCase
{
    private CryptoVault $vault;

    protected function setUp(): void
    {
        // Deterministic 32-byte test key (raw). NOT a production key.
        $this->vault = new CryptoVault(str_repeat("\x2a", 32));
    }

    /** STATE 1: an untampered payload survives a full encrypt->decrypt cycle. */
    public function testUntamperedRoundTripReturnsOriginalPlaintext(): void
    {
        $plaintext = 'DIAGNOSIS: Stage-2 Carcinoma. STATUS: Critical.';

        $package   = $this->vault->encrypt($plaintext);
        $recovered = $this->vault->decrypt($package);

        $this->assertSame($plaintext, $recovered, 'Round-trip must recover the exact plaintext.');
    }

    /** STATE 2: flipping a ciphertext byte MUST raise an AEAD exception. */
    public function testTamperedCiphertextThrowsAeadException(): void
    {
        $package = $this->vault->encrypt('Controlled substance dosage: 5mg');

        // Decode, flip one byte inside the ciphertext region, re-encode.
        $raw = base64_decode($package, true);
        $this->assertIsString($raw);
        $pos       = intdiv(strlen($raw), 2);          // a byte in the middle
        $raw[$pos] = $raw[$pos] ^ chr(0x01);           // single-bit tamper
        $tampered  = base64_encode($raw);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('AEAD authentication failed');

        $this->vault->decrypt($tampered);
    }

    /** STATE 2b: tampering with the authentication tag also fails closed. */
    public function testTamperedTagThrowsAeadException(): void
    {
        $package = $this->vault->encrypt('Opioid dispensation approval');
        $raw     = base64_decode($package, true);
        $this->assertIsString($raw);

        $last       = strlen($raw) - 1;                // final byte = tag byte
        $raw[$last] = $raw[$last] ^ chr(0xff);
        $this->expectException(RuntimeException::class);
        $this->vault->decrypt(base64_encode($raw));
    }

    /** STATE 3: identical plaintext -> different ciphertext (fresh IV each time). */
    public function testEncryptionIsNonDeterministicAcrossCalls(): void
    {
        $plaintext = 'DIAGNOSIS: Acute Type-2 Diabetes.';
        $a = $this->vault->encrypt($plaintext);
        $b = $this->vault->encrypt($plaintext);

        $this->assertNotSame($a, $b, 'Fresh IV must make ECB-style pattern leakage impossible.');
        // Both must still decrypt back to the same original.
        $this->assertSame($plaintext, $this->vault->decrypt($a));
        $this->assertSame($plaintext, $this->vault->decrypt($b));
    }

    /** AAD binding: wrong associated data must fail authentication. */
    public function testWrongAssociatedDataFailsAuthentication(): void
    {
        $package = $this->vault->encrypt('record-body', 'record-id=1001');
        $this->expectException(RuntimeException::class);
        $this->vault->decrypt($package, 'record-id=9999');
    }

    /** A malformed / truncated frame is rejected, not silently processed. */
    public function testTruncatedPackageIsRejected(): void
    {
        $this->expectException(RuntimeException::class);
        $this->vault->decrypt(base64_encode('short'));
    }

    /** A key of the wrong size must be refused at construction (Flaw G guard). */
    public function testInvalidKeyLengthIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new CryptoVault('too-short-key');
    }
}
