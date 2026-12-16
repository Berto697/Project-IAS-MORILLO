<?php
declare(strict_types=1);

/**
 * Cryptographic helpers:
 * - External key management outside htdocs
 * - AES-256-GCM authenticated encryption for PII fields (contact, address)
 * - Chained HMAC-SHA256 for tamper-evident grade audit logs
 */

function ensure_storage_dir(string $sub): string
{
    $dir = rtrim(STORAGE_PATH, '/\\') . DIRECTORY_SEPARATOR . $sub;
    if (!is_dir($dir)) {
        mkdir($dir, 0750, true);
    }
    return $dir;
}

function load_or_create_key(string $filename): string
{
    $keysDir = ensure_storage_dir('keys');
    $path = $keysDir . DIRECTORY_SEPARATOR . $filename;

    if (!file_exists($path)) {
        $rawKey = random_bytes(32);
        file_put_contents($path, bin2hex($rawKey), LOCK_EX);
        @chmod($path, 0600);
        return $rawKey;
    }

    $hex = trim((string)file_get_contents($path));
    $raw = @hex2bin($hex);
    if ($raw === false || strlen($raw) !== 32) {
        throw new RuntimeException('Invalid cryptographic key file: ' . $filename);
    }
    return $raw;
}

function get_aes_key(): string
{
    static $key = null;
    if ($key === null) {
        $key = load_or_create_key('aes.key');
    }
    return $key;
}

function get_hmac_key(): string
{
    static $key = null;
    if ($key === null) {
        $key = load_or_create_key('hmac.key');
    }
    return $key;
}

function encrypt_field(?string $plaintext): ?string
{
    if ($plaintext === null) {
        return null;
    }
    $plaintext = trim($plaintext);
    if ($plaintext === '') {
        return null;
    }

    $iv = random_bytes(12);
    $tag = '';
    $ciphertext = openssl_encrypt(
        $plaintext,
        'aes-256-gcm',
        get_aes_key(),
        OPENSSL_RAW_DATA,
        $iv,
        $tag,
        '',
        16
    );

    if ($ciphertext === false || strlen($tag) !== 16) {
        throw new RuntimeException('AES-256-GCM encryption failed.');
    }

    return 'v1:' . base64_encode($iv . $tag . $ciphertext);
}

function decrypt_field(?string $encoded): string
{
    if ($encoded === null || trim($encoded) === '') {
        return '';
    }
    if (!str_starts_with($encoded, 'v1:')) {
        return '';
    }

    $raw = base64_decode(substr($encoded, 3), true);
    if ($raw === false || strlen($raw) < 28) {
        return '';
    }

    $iv = substr($raw, 0, 12);
    $tag = substr($raw, 12, 16);
    $ciphertext = substr($raw, 28);

    $plaintext = openssl_decrypt(
        $ciphertext,
        'aes-256-gcm',
        get_aes_key(),
        OPENSSL_RAW_DATA,
        $iv,
        $tag
    );

    return $plaintext === false ? '' : $plaintext;
}

function audit_genesis_hmac(): string
{
    return hash_hmac('sha256', 'CAMPUSSHIELD_AUDIT_GENESIS_V1', get_hmac_key());
}

function compute_grade_audit_hmac(
    int $gradeId,
    int $enrollmentId,
    int $studentId,
    int $classId,
    ?string $previousScore,
    string $newScore,
    ?int $changedBy,
    string $reason,
    string $changedAt,
    string $prevHmac
): string {
    $prevNorm = ($previousScore === null || $previousScore === '')
        ? 'NULL'
        : number_format((float)$previousScore, 2, '.', '');
    $newNorm = number_format((float)$newScore, 2, '.', '');
    $actorNorm = $changedBy === null ? 'NULL' : (string)$changedBy;

    $payload = implode('|', [
        (string)$gradeId,
        (string)$enrollmentId,
        (string)$studentId,
        (string)$classId,
        $prevNorm,
        $newNorm,
        $actorNorm,
        $reason,
        $changedAt,
        $prevHmac,
    ]);

    return hash_hmac('sha256', $payload, get_hmac_key());
}
