-- =====================================================================
-- SECR4483 SECURE PROGRAMMING: ALTERNATIVE ASSESSMENT
-- REMEDIATION MIGRATION (run AFTER schema.sql)
-- Purpose:
--   1. Add an Argon2id column so legacy MD5 rows can be re-hashed and retired.
--   2. Provision a least-privilege application account (never root) for the
--      PHP data-access plane used by search.php.
-- =====================================================================
USE `medic_vault_db`;

-- 1. New modern-hash column (Argon2id output is ~96 chars, 255 is safe).
ALTER TABLE `staff_credentials`
    ADD COLUMN `auth_key_argon2id` VARCHAR(255) NULL AFTER `auth_key_hash`;

-- The legacy MD5 `auth_key_hash` column is now audit-only and MUST be dropped
-- once every account has re-authenticated and populated auth_key_argon2id:
--     ALTER TABLE `staff_credentials` DROP COLUMN `auth_key_hash`;

-- 2. Least-privilege DB account for the application (replaces root usage in
--    the legacy search.php / crypto_vault.php connections).
CREATE USER IF NOT EXISTS 'medic_app'@'localhost'
    IDENTIFIED BY 'change_me_in_prod';

GRANT SELECT, INSERT, UPDATE ON `medic_vault_db`.`patient_records`
    TO 'medic_app'@'localhost';
GRANT SELECT, INSERT, UPDATE ON `medic_vault_db`.`staff_credentials`
    TO 'medic_app'@'localhost';
-- No DROP, no DELETE, no GRANT OPTION, no access to other schemas.
FLUSH PRIVILEGES;
