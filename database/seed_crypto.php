<?php
declare(strict_types=1);

/**
 * CLI-only bootstrap seed helper:
 * - Populates AES-256-GCM encrypted sample phone & address for seeded students
 * - Generates initial chained HMAC entries in grade_audit for seeded grades
 * Safe to run repeatedly (skips students already encrypted and skips if grade_audit already has rows).
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('CLI only');
}

require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../includes/crypto.php';

$pdo = new PDO(
    'mysql:host=' . DB_HOST . ';port=' . DB_PORT . ';dbname=' . DB_NAME . ';charset=utf8mb4',
    DB_USER,
    DB_PASS,
    [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]
);
$pdo->exec("SET time_zone = '+08:00'");

// Ensure keys exist
get_aes_key();
get_hmac_key();

// Encrypt sample contact info for seeded students
$students = $pdo->query('SELECT id, student_number, phone_encrypted, address_encrypted FROM students ORDER BY id')->fetchAll();
$upd = $pdo->prepare('UPDATE students SET phone_encrypted = ?, address_encrypted = ? WHERE id = ?');
foreach ($students as $idx => $s) {
    if ($s['phone_encrypted'] === null || $s['address_encrypted'] === null) {
        $num = str_pad((string)(1000 + $idx), 4, '0', STR_PAD_LEFT);
        $phone = '+63 917 555 ' . $num;
        $addr = 'Blk ' . ($idx + 1) . ' Lot ' . ($idx + 3) . ' Sample Village, San Pedro, Laguna';
        $upd->execute([encrypt_field($phone), encrypt_field($addr), $s['id']]);
    }
}

// Seed initial chained HMAC audit entries if grade_audit is empty
$auditCount = (int)$pdo->query('SELECT COUNT(*) FROM grade_audit')->fetchColumn();
if ($auditCount === 0) {
    $grades = $pdo->query('
        SELECT g.id AS grade_id, g.enrollment_id, e.student_id, e.class_id, g.score, g.updated_by
        FROM grades g
        JOIN enrollments e ON e.id = g.enrollment_id
        WHERE g.score IS NOT NULL
        ORDER BY g.id ASC
    ')->fetchAll();

    $ins = $pdo->prepare('
        INSERT INTO grade_audit
        (grade_id, enrollment_id, student_id, class_id, previous_score, new_score, changed_by, reason, prev_hmac, entry_hmac, changed_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ');

    $prevHmac = audit_genesis_hmac();
    $now = date('Y-m-d H:i:s');
    foreach ($grades as $g) {
        $reason = 'Initial seeded grade record';
        $scoreStr = number_format((float)$g['score'], 2, '.', '');
        $entryHmac = compute_grade_audit_hmac(
            (int)$g['grade_id'],
            (int)$g['enrollment_id'],
            (int)$g['student_id'],
            (int)$g['class_id'],
            null,
            $scoreStr,
            $g['updated_by'] !== null ? (int)$g['updated_by'] : null,
            $reason,
            $now,
            $prevHmac
        );
        $ins->execute([
            $g['grade_id'],
            $g['enrollment_id'],
            $g['student_id'],
            $g['class_id'],
            null,
            $scoreStr,
            $g['updated_by'],
            $reason,
            $prevHmac,
            $entryHmac,
            $now,
        ]);
        $prevHmac = $entryHmac;
    }
}

echo "Crypto seed completed.\n";
