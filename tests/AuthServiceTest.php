<?php
declare(strict_types=1);

namespace MediChain\HealthVault\Tests;

use MediChain\HealthVault\AuthService;
use PHPUnit\Framework\TestCase;

/**
 * Credential-integrity and boundary assertions for auth.php (Question 2 & 3).
 *
 * Explicit runtime states verified:
 *   - Credential hash integrity match (Argon2id verify succeeds for the
 *     correct key and fails for a wrong key).
 *   - Character-length boundary (mb_strlen) vs byte-length (strlen) semantics
 *     for multi-byte payloads (Flaw D).
 */
final class AuthServiceTest extends TestCase
{
    private AuthService $auth;

    protected function setUp(): void
    {
        $this->auth = new AuthService();
    }

    /** Credential hash integrity: correct key verifies, wrong key does not. */
    public function testArgon2idHashVerifiesCorrectKey(): void
    {
        $key  = 'testkey123';
        $hash = $this->auth->hashKey($key);

        $this->assertStringStartsWith('$argon2id$', $hash, 'Must use Argon2id, not MD5.');
        $this->assertTrue($this->auth->verifyKey($key, $hash), 'Correct key must verify.');
        $this->assertFalse($this->auth->verifyKey('wrongkey', $hash), 'Wrong key must be rejected.');
    }

    /** Each hash is uniquely salted -> same input yields different digests. */
    public function testArgon2idHashesAreSalted(): void
    {
        $a = $this->auth->hashKey('doctorsecret');
        $b = $this->auth->hashKey('doctorsecret');
        $this->assertNotSame($a, $b, 'Per-hash random salt must make digests differ.');
    }

    /** A legacy MD5 digest is flagged for re-hashing to Argon2id. */
    public function testLegacyMd5HashNeedsRehash(): void
    {
        $legacyMd5 = md5('testkey123'); // '28b61c92a6b281f621379b3620f3e589'
        $this->assertTrue(
            $this->auth->needsRehash($legacyMd5),
            'Legacy MD5 rows must be detected as needing an Argon2id upgrade.'
        );
    }

    /** Flaw D: a normal ASCII key within bounds is accepted. */
    public function testAsciiKeyWithinBoundsIsValid(): void
    {
        $this->assertTrue($this->auth->isLengthValid(str_repeat('a', 256)));
        $this->assertFalse($this->auth->isLengthValid(str_repeat('a', 257)));
        $this->assertFalse($this->auth->isLengthValid(''), 'Empty key must be rejected.');
    }

    /**
     * Flaw D core: 256 multi-byte CHARACTERS are accepted by the character
     * check even though they occupy far more than 256 BYTES - proving we no
     * longer conflate byte length with semantic length.
     */
    public function testMultibyteCharacterBoundaryUsesCharacterCount(): void
    {
        // 200 emoji: 200 characters but 800 bytes in UTF-8.
        $multibyte = str_repeat("\u{1F512}", 200); // 🔒 x200
        $this->assertSame(200, mb_strlen($multibyte, 'UTF-8'));
        $this->assertSame(800, strlen($multibyte));

        // Accepted: 200 chars <= 256 char limit (the legacy strlen>256 guard
        // would have wrongly rejected/mishandled this 800-byte payload).
        $this->assertTrue($this->auth->isLengthValid($multibyte));

        // 300 emoji = 300 chars -> exceeds the 256-character semantic bound.
        $tooLong = str_repeat("\u{1F512}", 300);
        $this->assertFalse($this->auth->isLengthValid($tooLong));
    }
}
