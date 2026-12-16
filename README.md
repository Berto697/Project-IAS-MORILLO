# CampusShield

CampusShield is an offline-first academic portal for students and school staff. It provides role-based academic pages, enrollment and grade workflows, student grade-password checks, encrypted contact fields, and security/audit records.

## Requirements

- XAMPP or an equivalent Apache, PHP, and MySQL/MariaDB stack
- PHP 8.0 or newer with PDO MySQL, OpenSSL, and mbstring enabled
- A writable local storage directory outside the web root

The project does not require Composer packages or external CDNs.

## Local installation

1. Place the project at `C:\xampp\htdocs\CampusShield` or another Apache document root.
2. Start Apache and MySQL/MariaDB.
3. Import [`database/campusshield.sql`](./database/campusshield.sql) using phpMyAdmin or the MySQL command-line client. The script creates the database, schema, application database user, and demo records.
4. Copy [`config/config.example.php`](./config/config.example.php) to `config/config.php`. Set the database connection values, a strong unique database password that matches the database user's password, the correct `BASE_URL`, and a storage path outside the document root.
5. Grant the Apache/PHP process write access to the configured storage directory. Keep this directory private; it holds encryption keys and application logs.
6. From the project directory, initialize encrypted demo contact fields and seed the grade-audit chain:

   ```powershell
   C:\xampp\php\php.exe database\seed_crypto.php
   ```

7. Open `http://localhost/campusshield/`. Sign in with the account's username or email and change the temporary password when prompted. The SQL seed stores password hashes only; use the credential sheet supplied for your installation.

The SQL file includes demo users and records for local testing only. Replace or remove demo accounts and change all temporary credentials before real use. Do not expose a test installation to the public internet.
Re-running the SQL seed resets the demo account credentials and student numbers; do not re-run it against production data.

## Application pages

- `public.php` — public landing page, published notices, privacy notice, and terms
- `login.php` — sign-in and account registration
- `portal.php` — authenticated role-based portal
- `document.php` — protected student grade documents

See the [user guide](./docs/USER_GUIDE.md) for role workflows and the [administrator guide](./docs/ADMIN_GUIDE.md) for installation, maintenance, and security operations.

## Security and operations

- Use a least-privilege database account; do not configure the application to connect as the database root user.
- Keep `config/config.php`, the external storage directory, and database backups private. Never commit credentials or cryptographic keys.
- Back up the database together with the external AES and HMAC keys. A database-only restore cannot decrypt encrypted contact fields or verify the grade-audit chain.
- Deliver one-time credentials securely and require recipients to replace temporary passwords.
- Review the privacy notice and terms with the institution's privacy officer and legal counsel before production use.

## Validation

The repository currently has no automated test suite. A PHP syntax check can be run with:

```powershell
Get-ChildItem -Filter *.php -Recurse | ForEach-Object { C:\xampp\php\php.exe -l $_.FullName }
```

After installation, manually verify sign-in, each role's portal pages, grade-password protection, and the public home/privacy/terms routes.
