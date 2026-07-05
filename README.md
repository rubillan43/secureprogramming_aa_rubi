# HealthVault-API — Secure Refactor (SECR4483 / SCSR4483 Alternative Assessment)

Post-incident hardening of the three MediChain breach-vector files —
`search.php`, `auth.php`, `crypto_vault.php` — for the *HealthVault-API Supply Chain
Compromise* case study.

> **Full technical report:** [`docs/SECR4483_AA_Documentation.docx`](docs/SECR4483_AA_Documentation.docx)
> (Chapters 1–4 mapping directly to Questions 1–4).

## Repository Layout

```
.
├── legacy/                 # Original vulnerable files (Flaws A–G) — "before"
│   ├── search.php
│   ├── auth.php
│   ├── crypto_vault.php
│   └── schema.sql
├── src/                    # Refactored, hardened implementation — "after"
│   ├── Env.php             # .env loader (secret decoupling)
│   ├── Database.php        # PDO factory, EMULATE_PREPARES=false, least-privilege
│   ├── PatientSearch.php   # Parameterised query + htmlspecialchars encoding
│   ├── search.php          # Front controller (fixes A, B, C)
│   ├── AuthService.php     # mb_strlen bound + Argon2id (fixes D, E)
│   ├── auth.php            # Front controller
│   ├── CryptoVault.php     # AES-256-GCM AEAD, IV+tag serialization (fixes F, G)
│   └── crypto_vault.php    # Front controller
├── tests/
│   ├── CryptoVaultTest.php # AEAD lifecycle: roundtrip, tamper→exception, IV uniqueness
│   └── AuthServiceTest.php # Argon2id integrity + multi-byte boundary
├── docs/
│   └── SECR4483_AA_Documentation.docx   # Full technical report (Chapters 1–4)
├── schema.sql              # Original DB schema + seed (unchanged)
├── schema_migration.sql    # Adds Argon2id column + least-privilege DB user
├── .env.example            # Config template (no live secrets)
├── .gitignore              # Excludes .env and crypto material
├── composer.json
└── phpunit.xml
```

## Vulnerabilities Remediated

| ID | File | Flaw | Fix |
|----|------|------|-----|
| A | search.php | SQL Injection | PDO prepared statements |
| B/C | search.php | Reflected XSS | `htmlspecialchars(ENT_QUOTES\|ENT_HTML5)` |
| D | auth.php | Byte vs char length bound | `mb_strlen()` + byte cap |
| E | auth.php | MD5 | Argon2id (memory/time-hard) |
| F | crypto_vault.php | AES-128-ECB | AES-256-GCM (AEAD) |
| G | crypto_vault.php | Hardcoded key | `VAULT_KEY_HEX` from `.env` |

## Quick Start

```bash
composer install
cp .env.example .env
php -r "echo 'VAULT_KEY_HEX=', bin2hex(random_bytes(32)), PHP_EOL;" >> .env   # then edit
./vendor/bin/phpunit --testdox
```

Expected result: **`OK (12 tests, 24 assertions)`**.

## Database Setup

```bash
mysql < schema.sql
mysql < schema_migration.sql
```
