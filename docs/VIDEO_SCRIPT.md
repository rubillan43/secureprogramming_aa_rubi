# Question 5 — Full Video Script (≤180 seconds)

**Format:** screen recording + webcam Picture-in-Picture, face visible the whole time,
one continuous take (no cutting). Title your video:
`SECR4483 SECURE PROGRAMMING ALTERNATIVE ASSESSMENT - <MatricNumber> <Name>`

Put the 3 timestamps below into your YouTube video description.

**Before recording**, open these 6 files as tabs (GitHub or your editor):
1. `legacy/search.php`
2. `src/PatientSearch.php`
3. `legacy/auth.php`
4. `src/AuthService.php`
5. `legacy/crypto_vault.php`
6. `src/CryptoVault.php`

Also have a Terminal window ready in your project folder to run PHPUnit live.

---

## [0:00–0:10] Intro

**Say:**
> "Hi, I'm [Name], matric [number]. This is my analysis of the MediChain HealthVault
> breach — three vulnerable files: search.php, auth.php, and crypto_vault.php."

---

## [0:10–0:40] Milestone (a) part 1 — search.php

**Show:** `legacy/search.php`, line 9
```php
$sql = "SELECT id, name, illness_history FROM patient_records WHERE name LIKE '%" . $keyword . "%'";
```
**Say:**
> "Line 9 — the keyword is joined directly into the SQL string. If I type a quote and a
> UNION SELECT, the database reads it as a real command, not text. This connection also
> runs as root, so it can reach every table."

**Show:** `legacy/search.php`, line 15
```php
echo "<div>Result found for keyword: " . $keyword . "<br>";
```
**Say:**
> "Line 15 — the keyword is echoed straight into HTML with no encoding. A script tag
> here would run in the browser — that's the reflected XSS."

**Show:** `src/PatientSearch.php`, line 48
```php
$stmt->bindValue(':keyword', $needle, PDO::PARAM_STR);
```
**Say:**
> "My fix — line 48 — binds the keyword as a parameter. The SQL is already planned
> before this value arrives, so it can never become a command."

**Show:** `src/PatientSearch.php`, line 80
```php
return htmlspecialchars($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
```
**Say:**
> "Line 80 encodes anything going into HTML, so a script tag just prints as text."

---

## [0:40–1:10] Milestone (a) part 2 — auth.php

**Show:** `legacy/auth.php`, line 9
```php
if (strlen($inputKey) > 256) {
```
**Say:**
> "Line 9 uses strlen, which counts bytes, not characters. Multi-byte input can slip
> past this check."

**Show:** `legacy/auth.php`, lines 14–15
```php
$stored_hash = "098f6bcd4621d373cade4e832627b4f6"; // MD5
if (md5($inputKey) === $stored_hash) {
```
**Say:**
> "Lines 14 and 15 — passwords are checked with MD5, which is unsalted and crackable
> in seconds."

**Show:** `src/AuthService.php`, line 51
```php
$chars = mb_strlen($key, 'UTF-8'); // counts characters, not bytes
```
**Say:**
> "My fix uses mb_strlen to count real characters."

**Show:** `src/AuthService.php`, line 61
```php
return password_hash($key, PASSWORD_ARGON2ID, self::ARGON2_OPTIONS);
```
**Say:**
> "And Argon2id here — memory-hard hashing that's far too slow to brute-force."

---

## [1:10–2:00] Milestone (b) — crypto_vault.php

**Show:** `legacy/crypto_vault.php`, lines 8 and 10
```php
$secret_key = "MedVaultKey123!"; 
$encrypted = openssl_encrypt($medical_payload, 'aes-128-ecb', $secret_key);
```
**Say:**
> "Line 8 — the key is hardcoded in the source. Line 10 — AES-128-ECB encrypts every
> block the same way, so repeated data leaks patterns and there's no way to detect
> tampering."

**Show:** `src/CryptoVault.php`, `encrypt()` method
```php
$iv  = random_bytes(self::IV_LEN);
...
return base64_encode($iv . $ciphertext . $tag);
```
**Say:**
> "My fix generates a fresh random IV every time and uses AES-256-GCM, which adds an
> authentication tag. I pack the IV, ciphertext, and tag together and Base64-encode it
> for transport."

**Show:** `src/CryptoVault.php`, `decrypt()` method
```php
$iv         = substr($raw, 0, self::IV_LEN);
$tag        = substr($raw, -self::TAG_LEN);
...
if ($plaintext === false) {
    throw new RuntimeException('AEAD authentication failed...');
}
```
**Say:**
> "On decrypt, I slice out the IV and tag, then check the result. If someone tampered
> with the data, this throws a controlled exception instead of crashing or leaking
> garbage data."

---

## [2:00–2:50] Milestone (c) — Live terminal test run

**Switch to Terminal**, run:
```
./vendor/bin/phpunit --testdox
```
**Say while it runs:**
> "Now I'll run the test suite live."

**Once finished, point at the output and say:**
> "Here — 'Tampered ciphertext throws AEAD exception' — this proves that if someone
> tampers with encrypted data, my code catches it safely instead of crashing. All 12
> tests pass."

---

## [2:50–3:00] Close

**Say:**
> "Every fix works at the code level, not by blocking known attack patterns — so it
> stops new attacks too. Thank you."

---

**Total: ~3:00.** Practice switching tabs once beforehand so it's smooth.
