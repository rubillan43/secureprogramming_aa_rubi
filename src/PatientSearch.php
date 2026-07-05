<?php
declare(strict_types=1);

namespace MediChain\HealthVault;

use PDO;

/**
 * Secure replacement for the search.php data-access + presentation logic.
 *
 * Two independent boundaries are enforced here:
 *
 *   1. DATA / COMMAND boundary (fixes Flaw A - SQL Injection):
 *      The keyword is bound as a parameter through a prepared statement.
 *      The '%...%' wildcards are applied to the *value*, not concatenated
 *      into the SQL text, so the interpreter compiles the query plan once,
 *      before any attacker-controlled bytes are introduced. Injected
 *      metacharacters (', OR 1=1, UNION SELECT ...) are treated as literal
 *      string data and can never alter the parse tree.
 *
 *   2. DATA / MARKUP boundary (fixes Flaws B & C - Reflected XSS):
 *      Every value that crosses into the HTML output stream is passed
 *      through context-aware output encoding (htmlspecialchars with
 *      ENT_QUOTES). Structural characters (< > " ' &) become inert HTML
 *      entities, so a <script> payload renders as text instead of executing.
 */
final class PatientSearch
{
    public function __construct(private PDO $pdo)
    {
    }

    /**
     * Parameterised LIKE search. The keyword never touches the SQL string.
     *
     * @return array<int,array{id:int,name:string,illness_history:string}>
     */
    public function searchByName(string $keyword): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT id, name, illness_history
               FROM patient_records
              WHERE name LIKE :keyword'
        );

        // Wildcards bound to the DATA plane, escaping LIKE-special chars.
        $needle = '%' . self::escapeLike($keyword) . '%';
        $stmt->bindValue(':keyword', $needle, PDO::PARAM_STR);
        $stmt->execute();

        /** @var array<int,array{id:int,name:string,illness_history:string}> */
        return $stmt->fetchAll();
    }

    /**
     * Escape the LIKE wildcards % and _ (and the escape char itself) so a
     * user searching for "50%" cannot turn the predicate into a table scan
     * or a wildcard-injection oracle.
     */
    public static function escapeLike(string $value): string
    {
        return str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $value);
    }

    /**
     * Render a single result row as HTML with correct output encoding.
     * The echoing front controller calls this instead of concatenating raw
     * database/user strings into markup.
     */
    public static function renderRow(array $row): string
    {
        $name    = self::h($row['name']);
        $history = self::h($row['illness_history']);
        return "<div>Patient: {$name} | History: {$history}</div><hr>";
    }

    /** Context-aware HTML-body output encoder. */
    public static function h(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }
}
