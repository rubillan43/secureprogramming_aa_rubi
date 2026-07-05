<?php
declare(strict_types=1);

/**
 * auth.php - Staff Key Authentication System  (REFACTORED)
 * ---------------------------------------------------------------------
 * Legacy defects remediated:
 *   Flaw D  strlen() byte check   -> mb_strlen() character bound + byte cap
 *   Flaw E  MD5 digest compare    -> Argon2id password_hash / password_verify
 *
 * Reusable, testable logic lives in the AuthService class. This front
 * controller only marshals the HTTP request/response.
 */

require_once __DIR__ . '/AuthService.php';

use MediChain\HealthVault\AuthService;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: text/plain; charset=UTF-8');

    $inputKey = isset($_POST['auth_key']) ? (string) $_POST['auth_key'] : '';
    $auth     = new AuthService();

    // Boundary check FIRST, using character-length semantics.
    if (!$auth->isLengthValid($inputKey)) {
        http_response_code(400);
        die('Rejected: authentication key outside accepted length bounds.');
    }

    /*
     * In production the Argon2id hash is fetched from staff_credentials by
     * username. Shown inline here for a self-contained artifact. Generate a
     * stored value once with:
     *   php -r "echo password_hash('testkey123', PASSWORD_ARGON2ID), PHP_EOL;"
     */
    $stored_hash = password_hash('testkey123', PASSWORD_ARGON2ID, [
        'memory_cost' => 65536, 'time_cost' => 4, 'threads' => 2,
    ]);

    if ($auth->verifyKey($inputKey, $stored_hash)) {
        echo 'Access Granted.';
    } else {
        http_response_code(401);
        echo 'Access Denied.';
    }
}
