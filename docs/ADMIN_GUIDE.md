# CampusShield Administrator Guide

## Initial setup

1. Import `database/campusshield.sql` into the local MySQL/MariaDB server. Re-importing it resets the demo accounts' temporary credentials and student numbers; use it only with a disposable/local demo database.
2. Configure `config/config.php` from `config/config.example.php`. Keep the application database password consistent with the database user created by the SQL setup, and use unique credentials for each installation.
3. Set `BASE_URL` to the installation's URL path and `STORAGE_PATH` to a directory outside the Apache document root.
4. Ensure the PHP process can write to the storage directory. The application creates its AES and HMAC key files there as needed.
5. Run `php database/seed_crypto.php` from the project directory to initialize keys, encrypt demo contact data, and create initial audit-chain entries.
6. Sign in with the locally provisioned administrator account, change its temporary password, remove unused demo accounts, and create named accounts for actual operators.

## Account and role administration

- Create accounts with the minimum role needed for the person's duties.
- Verify pending sign-ups before approving them and assigning a role.
- Deliver temporary login or grade credentials directly to the verified account holder using a secure channel. The portal displays generated credentials once.
- Deactivate accounts promptly when access is no longer required.
- Use the registrar's grade-password reset only after identity verification; it is restricted to student accounts.

## Academic operations

- Set the current school year, semester, and grading period in **Academic Settings**.
- Open or close student faculty evaluations according to school procedures.
- Maintain class assignments and instructor ownership so instructors only see their own classes.
- Review grade audit integrity after operational incidents or before/after a database restore.
- Publish announcements only when their contents are appropriate for the intended audience; published notices may appear on the public landing page.

## Backups and recovery

- Back up the database and the configured external storage directory together.
- Protect backups and key files with access controls and encryption appropriate to institutional records.
- Restore the matching AES and HMAC keys with the database. If the keys are lost or mismatched, encrypted contact values cannot be recovered and existing audit entries cannot be verified.
- Test restoration in a separate local environment before relying on a backup.

## Security checklist

- Keep the installation on a trusted local network unless it has undergone a separate deployment security review.
- Never use the database root account in application configuration.
- Keep `config/config.php`, key files, logs, backups, and uploaded files out of source control and outside public access.
- Replace all demo credentials and use unique passwords for administrators.
- Review unresolved security incidents and verify the grade-audit chain regularly.
- Have the institution's privacy officer review the public privacy notice, retention periods, and contact details before production use.
