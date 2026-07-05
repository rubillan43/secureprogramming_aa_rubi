<?php
declare(strict_types=1);

/**
 * crypto_vault.php - Patient Medical Records Symmetric Protection (REFACTORED)
 * ---------------------------------------------------------------------
 * Legacy defects remediated:
 *   Flaw F  AES-128-ECB pattern leakage -> AES-256-GCM AEAD (CryptoVault)
 *   Flaw G  Hardcoded key               -> VAULT_KEY_HEX from external .env
 *
 * The "runtime trap" (manual 12-byte IV + 16-byte tag handling) is fully
 * managed inside CryptoVault, and a tag mismatch is trapped as an isolated
 * exception instead of an unhandled fatal.
 */

require_once __DIR__ . '/Env.php';
require_once __DIR__ . '/CryptoVault.php';

use MediChain\HealthVault\Env;
use MediChain\HealthVault\CryptoVault;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json; charset=UTF-8');

    Env::load(__DIR__ . '/../.env');

    $medical_payload = isset($_POST['payload']) ? (string) $_POST['payload'] : '';

    try {
        $vault     = CryptoVault::fromEnv();
        $encrypted = $vault->encrypt($medical_payload);
        echo json_encode(['status' => 'vaulted', 'data' => $encrypted]);
    } catch (\Throwable $e) {
        // Isolated failure state - no key material or stack trace leaks out.
        http_response_code(500);
        error_log('crypto_vault.php error: ' . $e->getMessage());
        echo json_encode(['status' => 'error', 'message' => 'Encryption service unavailable.']);
    }
}
