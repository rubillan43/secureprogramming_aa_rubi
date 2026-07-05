<?php
declare(strict_types=1);

/**
 * search.php - Patient & Medical Record Search Proxy  (REFACTORED)
 * ---------------------------------------------------------------------
 * Legacy defects remediated:
 *   Flaw A  SQL Injection      -> PDO prepared statement (data/command split)
 *   Flaw B  Reflected XSS       -> htmlspecialchars() output encoding
 *   Flaw C  Reflected XSS (else) -> htmlspecialchars() on the "not found" path
 *   (root DB access)            -> least-privilege DB_USER from .env
 *
 * The heavy lifting lives in the unit-testable PatientSearch class; this file
 * is only the thin HTTP front controller.
 */

require_once __DIR__ . '/Env.php';
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/PatientSearch.php';

use MediChain\HealthVault\Env;
use MediChain\HealthVault\Database;
use MediChain\HealthVault\PatientSearch;

Env::load(__DIR__ . '/../.env');

header('Content-Type: text/html; charset=UTF-8');
// Defence-in-depth: instruct the browser not to run inline injected scripts.
header("Content-Security-Policy: default-src 'self'");

// Validate presence and type of the input at the boundary.
$keyword = isset($_GET['keyword']) ? (string) $_GET['keyword'] : '';

try {
    $search  = new PatientSearch(Database::connect());
    $results = $search->searchByName($keyword);

    // The reflected keyword is ENCODED before it re-enters the HTML stream.
    $safeKeyword = PatientSearch::h($keyword);

    if ($results !== []) {
        echo "<div>Results found for keyword: {$safeKeyword}</div><hr>";
        foreach ($results as $row) {
            echo PatientSearch::renderRow($row);
        }
    } else {
        echo "No records found for: {$safeKeyword}";
    }
} catch (\Throwable $e) {
    // Fail closed: never leak SQL/stack details to the client.
    http_response_code(500);
    error_log('search.php error: ' . $e->getMessage());
    echo 'An internal error occurred while processing your request.';
}
