# Question 5 — 3-Minute Presentation Script (≤180s)

**Format:** screen recording + webcam Picture-in-Picture, face visible throughout,
single unspliced take. Title:
`SECR4483 SECURE PROGRAMMING ALTERNATIVE ASSESSMENT - <MatricNumber> <Name>`

Put these timestamps in the YouTube description.

---

### [00:00–00:20] Intro & identity
"I'm `<Name>`, matric `<Matric>`. This is the post-incident hardening of the MediChain
HealthVault-API — three breach-vector files: search.php, auth.php, crypto_vault.php."

### (a) Core Flaw Diagnosis & Structural Comparison — [00:20–01:10]
- Show `legacy/search.php`: raw concatenation into the SQL string, and the context-agnostic
  `echo $keyword`. Explain: user bytes are compiled as **grammar**, and reflected into the
  **HTML tokenizer** — data and command share one memory channel.
- Split to `src/PatientSearch.php`: `prepare()` + `bindValue()` with
  `EMULATE_PREPARES=false` (plan compiled before user bytes), and `htmlspecialchars()`
  (delimiters neutralised). Show `legacy/auth.php` `strlen>256` vs `src/AuthService.php`
  `mb_strlen` — byte-truncation state vs isolated semantic bound.

### (b) Cryptographic Pipeline & Serialization — [01:10–02:00]
- Show `legacy/crypto_vault.php` AES-128-ECB + hardcoded key.
- Show `src/CryptoVault.php`: `random_bytes(12)` IV, AES-256-GCM, 16-byte tag.
- Trace the serialization: `base64( IV(12) | CIPHERTEXT | TAG(16) )`; on decrypt,
  `substr` slices IV from the front and TAG from the back, verifies, then decrypts.
- Show `Env::fromEnv()` reading `VAULT_KEY_HEX` from `.env` (git-ignored).

### (c) Live Terminal Execution, Assertions & Logging — [02:00–02:50]
- Run live: `./vendor/bin/phpunit --testdox`.
- Point at `Tampered ciphertext throws aead exception` and `Tampered tag …` — explain the
  runner **traps** the deliberate bit-flip as an asserted AEAD exception (PASS), versus the
  clean `Untampered round trip` cycle. Show the green `OK (12 tests, 24 assertions)`.

### [02:50–03:00] Close
"Every fix is structural — at the interpreter and algorithm level — so it rejects novel
payloads without signature matching. Thank you."
