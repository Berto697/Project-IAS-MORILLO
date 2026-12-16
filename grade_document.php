<?php
declare(strict_types=1);

/**
 * Protected Grade & Academic Document Viewer / Downloader
 * - Denies direct GET access to grade documents
 * - Requires POST + CSRF + Grade Password verification on EVERY view or download
 * - Never remembers grade password
 * - Locks temporarily after 5 wrong grade password attempts & logs security incident
 * - Logs every view and download in document_access_log
 * - Generates downloadable files outside htdocs in STORAGE_PATH/grades
 */

require_once __DIR__ . '/includes/bootstrap.php';
require_once __DIR__ . '/includes/security.php';

$user = require_role(['student']);
$pdo = db();
$studentId = (int)$user['student_id'];

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    log_document_access((int)$user['id'], $studentId, 'direct_url_attempt', 'get_denied', false, 'Attempted direct GET access to grade_document.php');
    log_security_incident((int)$user['id'], 'grade_direct_url_denied', 'high', 'Student attempted direct GET URL access to grade document endpoint.');
    http_response_code(403);
    set_flash('error', 'Direct URL access to grade documents is prohibited. Please verify your grade password via the Documents tab.');
    redirect(url('portal.php?page=documents'));
}

verify_csrf();

$docType = (string)($_POST['document_type'] ?? '');
$actionType = (string)($_POST['action_type'] ?? 'view');
$allowedDocs = ['cor_eform', 'term_grades', 'academic_evaluation', 'summary_of_grades'];
$allowedActions = ['view', 'download'];

if (!in_array($docType, $allowedDocs, true) || !in_array($actionType, $allowedActions, true)) {
    log_document_access((int)$user['id'], $studentId, $docType, $actionType, false, 'Invalid document or action type');
    http_response_code(400);
    set_flash('error', 'Invalid document request.');
    redirect(url('portal.php?page=documents'));
}

$requiresGradePassword = in_array($docType, ['term_grades', 'academic_evaluation', 'summary_of_grades'], true);

if ($requiresGradePassword) {
    if ((int)$user['must_change_grade_password'] === 1 || empty($user['grade_password_hash'])) {
        set_flash('warning', 'Please change your default grade password first before viewing or downloading grade documents.');
        redirect(url('portal.php?page=change_password'));
    }

    $lockedUntil = $user['grade_locked_until'] ? strtotime((string)$user['grade_locked_until']) : 0;
    if ($lockedUntil > time()) {
        log_document_access((int)$user['id'], $studentId, $docType, $actionType, false, 'Grade access temporarily locked');
        log_security_incident((int)$user['id'], 'grade_locked_attempt', 'medium', 'Student attempted grade access while grade password was locked.');
        set_flash('error', 'Grade access is temporarily locked due to 5 incorrect attempts. Please try again later.');
        redirect(url('portal.php?page=documents&tab=' . $docType));
    }

    $gradePw = (string)($_POST['grade_password'] ?? '');
    if ($gradePw === '' || !password_verify($gradePw, (string)$user['grade_password_hash'])) {
        $attempts = (int)$user['grade_failed_attempts'] + 1;
        if ($attempts >= MAX_GRADE_ATTEMPTS) {
            $lockTime = date('Y-m-d H:i:s', time() + (GRADE_LOCKOUT_MINUTES * 60));
            $upd = $pdo->prepare('UPDATE users SET grade_failed_attempts = ?, grade_locked_until = ? WHERE id = ?');
            $upd->execute([$attempts, $lockTime, (int)$user['id']]);
            log_security_incident((int)$user['id'], 'grade_password_lockout', 'high', "Grade access locked for " . GRADE_LOCKOUT_MINUTES . " minutes after {$attempts} wrong grade password attempts.");
        } else {
            $upd = $pdo->prepare('UPDATE users SET grade_failed_attempts = ? WHERE id = ?');
            $upd->execute([$attempts, (int)$user['id']]);
        }
        log_document_access((int)$user['id'], $studentId, $docType, $actionType, false, 'Wrong grade password');
        set_flash('error', 'Incorrect grade password. Attempt ' . $attempts . ' of ' . MAX_GRADE_ATTEMPTS . '.');
        redirect(url('portal.php?page=documents&tab=' . $docType));
    }

    // Reset grade failed attempts on valid password
    $pdo->prepare('UPDATE users SET grade_failed_attempts = 0, grade_locked_until = NULL WHERE id = ?')->execute([(int)$user['id']]);
}

// Authorized: fetch student's enrollments & grades
$stmt = $pdo->prepare('
    SELECT sub.code, sub.title, sub.units, c.section_name, c.schedule_text, c.room, c.school_year, c.semester,
           u.full_name AS instructor_name, g.prelim_score, g.midterm_score, g.final_score, g.score, g.remarks
    FROM enrollments e
    JOIN classes c ON c.id = e.class_id
    JOIN subjects sub ON sub.id = c.subject_id
    JOIN users u ON u.id = c.instructor_id
    LEFT JOIN grades g ON g.enrollment_id = e.id
    WHERE e.student_id = ?
    ORDER BY sub.code ASC
');
$stmt->execute([$studentId]);
$records = $stmt->fetchAll();

log_document_access((int)$user['id'], $studentId, $docType, $actionType, true, 'Authorized ' . $actionType . ' of ' . $docType);

$theme = get_appearance_settings();
$titles = [
    'cor_eform' => 'Certificate of Registration (COR / E-Form)',
    'term_grades' => 'Official Term Grades Report',
    'academic_evaluation' => 'Academic Evaluation Sheet',
    'summary_of_grades' => 'Summary of Grades',
];
$docTitle = $titles[$docType];

ob_start();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title><?= e($docTitle) ?> - <?= e($user['student_number']) ?></title>
    <style>
        body { font-family: "Segoe UI", Arial, sans-serif; color:#0F172A; margin:2rem; background:#FFFFFF; }
        .doc-head { border-bottom:2px solid #2563EB; padding-bottom:1rem; margin-bottom:1.5rem; display:flex; justify-content:space-between; }
        table { width:100%; border-collapse:collapse; margin-top:1rem; }
        th, td { border:1px solid #CBD5E1; padding:0.6rem 0.75rem; text-align:left; font-size:0.9rem; }
        th { background:#F1F5F9; }
        .meta { display:grid; grid-template-columns:1fr 1fr; gap:0.4rem 1.5rem; font-size:0.9rem; margin-bottom:1rem; }
        .foot { margin-top:2rem; font-size:0.8rem; color:#475569; border-top:1px solid #E2E8F0; padding-top:0.75rem; }
        @media print { .no-print { display:none; } }
    </style>
</head>
<body>
    <div class="doc-head">
        <div>
            <h2 style="margin:0;"><?= e($theme['school_name']) ?></h2>
            <div style="color:#475569;">San Pedro, Laguna • <?= e($docTitle) ?></div>
        </div>
        <div style="text-align:right;font-size:0.85rem;">
            Generated: <?= e(date('Y-m-d H:i:s T')) ?><br>
            Access Logged (#<?= (int)$user['id'] ?>)
        </div>
    </div>

    <div class="meta">
        <div><strong>Student Name:</strong> <?= e($user['full_name']) ?></div>
        <div><strong>Student No.:</strong> <?= e($user['student_number']) ?></div>
        <div><strong>Program &amp; Year:</strong> <?= e($user['program']) ?> - Year <?= (int)$user['year_level'] ?> (<?= e($user['student_section']) ?>)</div>
        <div><strong>Status:</strong> <?= e($user['enrollment_status']) ?></div>
    </div>

    <table>
        <thead>
            <tr>
                <th>Code</th>
                <th>Subject Title</th>
                <th>Units</th>
                <th>Instructor</th>
                <?php if ($docType === 'cor_eform'): ?>
                    <th>Schedule</th>
                    <th>Room</th>
                <?php else: ?>
                    <th>Prelim</th>
                    <th>Midterm</th>
                    <th>Final</th>
                    <th>Numeric (0-100)</th>
                    <th>PH Equiv.</th>
                    <th>Remarks</th>
                <?php endif; ?>
            </tr>
        </thead>
        <tbody>
            <?php foreach ($records as $r): ?>
                <tr>
                    <td><?= e($r['code']) ?></td>
                    <td><?= e($r['title']) ?></td>
                    <td><?= (int)$r['units'] ?></td>
                    <td><?= e($r['instructor_name']) ?></td>
                    <?php if ($docType === 'cor_eform'): ?>
                        <td><?= e($r['schedule_text']) ?></td>
                        <td><?= e($r['room']) ?></td>
                    <?php else:
                        $scoreVal = $r['score'] !== null ? (float)$r['score'] : null;
                        $eq = $scoreVal !== null ? grade_equivalent($scoreVal) : ['—', 'Pending'];
                    ?>
                        <td><?= $r['prelim_score'] !== null ? e(number_format((float)$r['prelim_score'], 2)) : '—' ?></td>
                        <td><?= $r['midterm_score'] !== null ? e(number_format((float)$r['midterm_score'], 2)) : '—' ?></td>
                        <td><?= $r['final_score'] !== null ? e(number_format((float)$r['final_score'], 2)) : '—' ?></td>
                        <td><strong><?= $scoreVal !== null ? e(number_format($scoreVal, 2)) : '—' ?></strong></td>
                        <td><?= e($eq[0]) ?></td>
                        <td><?= e($r['remarks'] ?? $eq[1]) ?></td>
                    <?php endif; ?>
                </tr>
            <?php endforeach; ?>
        </tbody>
    </table>

    <div class="foot">
        This document is protected under CampusShield and the Data Privacy Act of 2012 (RA 10173).
    </div>
    <?php if ($actionType === 'view'): ?>
    <p class="no-print" style="margin-top:1.5rem;">
        <a href="<?= e(url('portal.php?page=documents&tab=' . $docType)) ?>">Back to Documents</a>
    </p>
    <?php endif; ?>
</body>
</html>
<?php
$html = ob_get_clean();

if ($actionType === 'download') {
    // Save temporarily outside htdocs in STORAGE_PATH/grades, stream securely, then clean up
    $gradesDir = ensure_storage_dir('grades');
    $safeFile = $gradesDir . DIRECTORY_SEPARATOR . $docType . '_' . preg_replace('/[^a-zA-Z0-9_-]/', '', (string)$user['student_number']) . '_' . date('Ymd_His') . '.html';
    file_put_contents($safeFile, $html, LOCK_EX);

    $downloadName = 'CampusShield_' . $docType . '_' . preg_replace('/[^a-zA-Z0-9_-]/', '', (string)$user['student_number']) . '.html';
    header('Content-Type: text/html; charset=UTF-8');
    header('Content-Disposition: attachment; filename="' . $downloadName . '"');
    header('Content-Length: ' . strlen($html));
    readfile($safeFile);
    @unlink($safeFile);
    exit;
}

echo $html;
