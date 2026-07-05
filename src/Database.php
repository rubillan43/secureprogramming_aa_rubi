<?php
declare(strict_types=1);

namespace MediChain\HealthVault;

use PDO;

/**
 * PDO connection factory.
 *
 * Fixes the root-privilege / raw-mysqli defects of the legacy stack:
 *   - Connects with a *least-privilege* application account (never root).
 *   - Forces real prepared statements (ATTR_EMULATE_PREPARES => false) so the
 *     query text and the parameter data travel to the server on separate
 *     channels. This enforces the "Separation of Data and Command" principle
 *     at the driver level and structurally defeats SQL injection.
 *   - Throws exceptions instead of returning silent error states.
 */
final class Database
{
    public static function connect(): PDO
    {
        $dsn = sprintf(
            'mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4',
            Env::get('DB_HOST', '127.0.0.1'),
            Env::get('DB_PORT', '3306'),
            Env::get('DB_NAME', 'medic_vault_db')
        );

        return new PDO(
            $dsn,
            Env::get('DB_USER'),
            Env::get('DB_PASS'),
            [
                // Never emulate prepares -> true server-side parameter binding.
                PDO::ATTR_EMULATE_PREPARES   => false,
                // Surface database faults as catchable exceptions.
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                // Return associative arrays by default.
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            ]
        );
    }
}
