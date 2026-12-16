<?php
declare(strict_types=1);

/**
 * Protected Student Document & Grade Access Endpoint
 * - Being logged in is NOT enough to view or download grades.
 * - EVERY view or download of grade documents verifies the grade password on the server.
 * - Never remembers the grade password in session/cookies/storage.
 * - Direct URLs without a valid single-use server token are denied and logged.
 * - 5 wrong grade password attempts lock grade access temporarily & log a security incident.
 */

require_once __DIR__ . '/includes/bootstrap.php';
require_once __DIR__ . '/includes/security.php';
require_once __DIR__ . '/includes/pdf.php';

$user = require_role(['student']);
$uid = (int)$user['id'];
$studentId = (int)($user['student_id'] ?? 0);

if ($studentId <= 0) {
    set_flash('error', 'Student profile record was not found.');
    redirect(url('portal.php?page=documents'));
}

$allowedDocs = [
    'cor_eform' => ['label' => 'Certificate of Registration (COR / E-Form)', 'requires_grade_pw' => false],
    'term_grades' => ['label' => 'Term Grades Report', 'requires_grade_pw' => true],
    'academic_eval' => ['label' => 'Academic Evaluation Report', 'requires_grade_pw' => true],
    'summary_grades' => ['label' => 'Summary of Grades', 'requires_grade_pw' => true],
];

function fetch_student_doc_data(PDO $pdo, int $studentId): array
{
    $stmt = $pdo->prepare('
        SELECT sub.code, sub.title, sub.units, c.section_name, c.schedule_text, c.room,
               c.school_year, c.semester, u.full_name AS instructor_name,
               e.status AS enroll_status,
               g.prelim_score, g.midterm_score, g.final_score, g.score, g.remarks, g.updated_at
        FROM enrollments e
        INNER JOIN classes c ON c.id = e.class_id
        INNER JOIN subjects sub ON sub.id = c.subject_id
        INNER JOIN users u ON u.id = c.instructor_id
        LEFT JOIN grades g ON g.enrollment_id = e.id
        WHERE e.student_id = ?
        ORDER BY sub.code ASC
    ');
    $stmt->execute([$studentId]);
    return $stmt->fetchAll();
}

function build_doc_pdf_lines(array $user, string $docType, array $rows, array $acad): array
{
    $lines = [
        'Student Name : ' . $user['full_name'],
        'Student No.  : ' . ($user['student_number'] ?? $user['id_number']),
        'Program/Sec  : ' . ($user['program'] ?? 'BSIT') . ' - Year ' . ($user['year_level'] ?? '3') . ' (' . ($user['student_section'] ?? 'CCS-3A') . ')',
        'Term         : ' . $acad['current_school_year'] . ' / ' . $acad['current_semester'],
        '------------------------------------------------------------------------------',
    ];

    if ($docType === 'cor_eform') {
        $lines[] = '[H] ENROLLED SUBJECTS (COR / E-FORM)';
        $totalUnits = 0;
        foreach ($rows as $r) {
            $totalUnits += (int)$r['units'];
            $lines[] = sprintf('%-10s | %-34s | %d units | %s', $r['code'], substr((string)$r['title'], 0, 34), (int)$r['units'], $r['schedule_text']);
            $lines[] = sprintf('           Room: %-18s | Instructor: %s', $r['room'], $r['instructor_name']);
        }
        $lines[] = '------------------------------------------------------------------------------';
        $lines[] = 'Total Enrolled Units: ' . $totalUnits . ' | Status: ' . ($user['enrollment_status'] ?? 'Enrolled');
        return $lines;
    }

    if ($docType === 'term_grades') {
        $lines[] = '[H] TERM GRADES REPORT (PRELIM / MIDTERM / FINAL)';
        foreach ($rows as $r) {
            $p = $r['prelim_score'] !== null ? number_format((float)$r['prelim_score'], 2) : 'N/A';
            $m = $r['midterm_score'] !== null ? number_format((float)$r['midterm_score'], 2) : 'N/A';
            $f = $r['final_score'] !== null ? number_format((float)$r['final_score'], 2) : 'N/A';
            $lines[] = sprintf('%-10s | %-30s | Prelim: %s | Midterm: %s | Final: %s', $r['code'], substr((string)$r['title'], 0, 30), $p, $m, $f);
        }
        return $lines;
    }

    $lines[] = '[H] ' . ($docType === 'academic_eval' ? 'ACADEMIC EVALUATION REPORT' : 'SUMMARY OF GRADES');
    $sum = 0.0;
    $cnt = 0;
    foreach ($rows as $r) {
        if ($r['score'] !== null) {
            $num = (float)$r['score'];
            [$eq, $rem] = grade_equivalent($num);
            $sum += $num;
            $cnt++;
            $scoreText = number_format($num, 2) . ' (' . $eq . ')';
        } else {
            $rem = 'Pending';
            $scoreText = 'Pending';
        }
        $lines[] = sprintf('%-10s | %-30s | %du | Grade: %-14s | %s', $r['code'], substr((string)$r['title'], 0, 30), (int)$r['units'], $scoreText, $rem);
    }
    $lines[] = '------------------------------------------------------------------------------';
    if ($cnt > 0) {
        $avg = $sum / $cnt;
        [$avgEq, $avgRem] = grade_equivalent($avg);
        $lines[] = sprintf('General Average: %.2f (Equivalent: %s - %s)', $avg, $avgEq, $avgRem);
    }
    return $lines;
}

// Handle POST: verify grade password on server BEFORE sending or authorizing any grade view/download
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();

    $docType = trim((string)($_POST['document_type'] ?? ''));
    $actionType = trim((string)($_POST['action_type'] ?? 'view'));
    if (!isset($allowedDocs[$docType]) || !in_array($actionType, ['view', 'download'], true)) {
        log_document_access($uid, $studentId, $docType !== '' ? $docType : 'unknown', 'invalid', false, 'Invalid document type or action.');
        set_flash('error', 'Invalid document request.');
        redirect(url('portal.php?page=documents'));
    }

    $docMeta = $allowedDocs[$docType];
    $pdo = db();

    if ($docMeta['requires_grade_pw']) {
        // Must change default grade password first before accessing grade documents
        if ((int)$user['must_change_grade_password'] === 1) {
            log_document_access($uid, $studentId, $docType, $actionType, false, 'Blocked until default grade password is changed.');
            set_flash('warning', 'You must change your default grade password first before viewing or downloading grades.');
            redirect(url('portal.php?page=change_password'));
        }

        $lockedUntil = $user['grade_locked_until'] ? strtotime((string)$user['grade_locked_until']) : 0;
        if ($lockedUntil > time()) {
            log_document_access($uid, $studentId, $docType, $actionType, false, 'Grade access temporarily locked.');
            log_security_incident($uid, 'grade_locked_attempt', 'medium', "Student '{$user['username']}' attempted grade access while grade lock is active.");
            set_flash('error', 'Grade viewing is temporarily locked due to too many wrong attempts. Please try again later.');
            redirect(url('portal.php?page=documents&tab=' . urlencode($docType)));
        }

        $gradePw = (string)($_POST['grade_password'] ?? '');
        if ($gradePw === '' || empty($user['grade_password_hash']) || !password_verify($gradePw, (string)$user['grade_password_hash'])) {
            $attempts = (int)$user['grade_failed_attempts'] + 1;
            if ($attempts >= MAX_GRADE_ATTEMPTS) {
                $lockTime = date('Y-m-d H:i:s', time() + (GRADE_LOCKOUT_MINUTES * 60));
                $upd = $pdo->prepare('UPDATE users SET grade_failed_attempts = ?, grade_locked_until = ? WHERE id = ?');
                $upd->execute([$attempts, $lockTime, $uid]);
                log_security_incident($uid, 'grade_password_lockout', 'high', "Student '{$user['username']}' locked from grade access for " . GRADE_LOCKOUT_MINUTES . " minutes after {$attempts} wrong grade password attempts.");
                $msg = 'Too many wrong grade password attempts. Grade access is temporarily locked for ' . GRADE_LOCKOUT_MINUTES . ' minutes.';
            } else {
                $upd = $pdo->prepare('UPDATE users SET grade_failed_attempts = ? WHERE id = ?');
                $upd->execute([$attempts, $uid]);
                $remaining = MAX_GRADE_ATTEMPTS - $attempts;
                $msg = "Incorrect grade password. {$remaining} attempt(s) remaining before temporary lockout.";
            }
            log_document_access($uid, $studentId, $docType, $actionType, false, 'Wrong grade password.');
            set_flash('error', $msg);
            redirect(url('portal.php?page=documents&tab=' . urlencode($docType)));
        }

        // Valid grade password: reset failed attempt counter (never store the password!)
        $pdo->prepare('UPDATE users SET grade_failed_attempts = 0, grade_locked_until = NULL WHERE id = ?')->execute([$uid]);
    }

    if ($actionType === 'download') {
        $rows = fetch_student_doc_data($pdo, $studentId);
        $acad = get_academic_settings();
        $theme = get_appearance_settings();
        $pdfBytes = build_simple_pdf($docMeta['label'], build_doc_pdf_lines($user, $docType, $rows, $acad), (string)$theme['school_name']);
        log_document_access($uid, $studentId, $docType, 'download', true, 'PDF downloaded after server verification.');

        $filename = 'CampusShield_' . $docType . '_' . preg_replace('/[^A-Za-z0-9_-]/', '', (string)$user['student_number']) . '.pdf';
        header('Content-Type: application/pdf');
        header('Content-Disposition: attachment; filename="' . $filename . '"');
        header('Content-Length: ' . strlen($pdfBytes));
        header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
        echo $pdfBytes;
        exit;
    }

    // View action: PRG via single-use 30-second ephemeral token (consumed immediately on GET)
    $onceToken = bin2hex(random_bytes(24));
    $_SESSION['_doc_view_once'] = [
        'token' => $onceToken,
        'doc' => $docType,
        'uid' => $uid,
        'exp' => time() + 30,
    ];
    redirect(url('document.php?doc=' . urlencode($docType) . '&token=' . urlencode($onceToken)));
}

// GET request: deny direct URL access unless holding valid single-use ephemeral token
$docType = trim((string)($_GET['doc'] ?? ''));
$token = trim((string)($_GET['token'] ?? ''));
$once = $_SESSION['_doc_view_once'] ?? null;
unset($_SESSION['_doc_view_once']); // Consume immediately so Refresh/Back never re-displays grades!

$validToken = is_array($once)
    && isset($once['token'], $once['doc'], $once['uid'], $once['exp'])
    && (int)$once['uid'] === $uid
    && (string)$once['doc'] === $docType
    && time() <= (int)$once['exp']
    && $token !== ''
    && hash_equals((string)$once['token'], $token)
    && isset($allowedDocs[$docType]);

if (!$validToken) {
    log_document_access($uid, $studentId, $docType !== '' ? $docType : 'direct_url', 'view', false, 'Denied direct or expired document URL access.');
    log_security_incident($uid, 'direct_document_url_denied', 'medium', "Student '{$user['username']}' attempted direct/expired URL access to document '{$docType}'.");
    http_response_code(403);
    set_flash('error', 'Direct document URLs are denied. Please enter your grade password from the Documents page.');
    redirect(url('portal.php?page=documents'));
}

$pdo = db();
$rows = fetch_student_doc_data($pdo, $studentId);
$acad = get_academic_settings();
$theme = get_appearance_settings();
$docMeta = $allowedDocs[$docType];
log_document_access($uid, $studentId, $docType, 'view', true, 'Protected document viewed after verification.');
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= e($docMeta['label']) ?> - <?= e(APP_NAME) ?></title>
    <link rel="stylesheet" href="<?= e(url('assets/css/campusshield.css')) ?>">
    <link rel="stylesheet" href="<?= e(url('theme_css.php')) ?>">
</head>
<body>
<div class="cs-content">
    <div class="cs-flex-between cs-mb-md">
        <a class="cs-btn cs-btn-secondary cs-btn-sm" href="<?= e(url('portal.php?page=documents&tab=' . urlencode($docType))) ?>">
            <?= icon('arrow-right') ?> Back to Documents
        </a>
        <span class="cs-badge cs-badge-green"><?= icon('shield') ?> Verified One-Time View (Refresh requires re-verification)</span>
    </div>

    <section class="cs-card">
        <div class="cs-flex-between cs-mb-md">
            <div>
                <div class="cs-text-xs cs-text-muted"><?= e($theme['school_name']) ?></div>
                <h1 class="cs-card-title cs-mt-xs cs-mb-0"><?= icon('file') ?> <?= e($docMeta['label']) ?></h1>
            </div>
            <div class="cs-text-sm cs-text-muted">
                SY <?= e($acad['current_school_year']) ?> • <?= e($acad['current_semester']) ?>
            </div>
        </div>

        <div class="cs-grid-3 cs-mb-md">
            <div class="cs-policy-item">
                <div class="cs-text-xs cs-text-muted">Student Name</div>
                <div class="cs-fw-bold"><?= e($user['full_name']) ?></div>
            </div>
            <div class="cs-policy-item">
                <div class="cs-text-xs cs-text-muted">Student Number</div>
                <div class="cs-fw-bold"><?= e($user['student_number']) ?></div>
            </div>
            <div class="cs-policy-item">
                <div class="cs-text-xs cs-text-muted">Program / Section</div>
                <div class="cs-fw-bold"><?= e($user['program']) ?> • Year <?= e($user['year_level']) ?> (<?= e($user['student_section']) ?>)</div>
            </div>
        </div>

        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead>
                <tr>
                    <th>Code</th>
                    <th>Subject Title</th>
                    <th>Units</th>
                    <?php if ($docType === 'cor_eform'): ?>
                        <th>Schedule</th>
                        <th>Room</th>
                        <th>Instructor</th>
                    <?php elseif ($docType === 'term_grades'): ?>
                        <th>Prelim</th>
                        <th>Midterm</th>
                        <th>Final</th>
                        <th>Remarks</th>
                    <?php else: ?>
                        <th>Score (0–100)</th>
                        <th>Equivalent</th>
                        <th>Remarks</th>
                    <?php endif; ?>
                </tr>
                </thead>
                <tbody>
                <?php foreach ($rows as $r): ?>
                    <tr>
                        <td><span class="cs-badge cs-badge-blue"><?= e($r['code']) ?></span></td>
                        <td><?= e($r['title']) ?></td>
                        <td><?= (int)$r['units'] ?></td>
                        <?php if ($docType === 'cor_eform'): ?>
                            <td><?= e($r['schedule_text']) ?></td>
                            <td><?= e($r['room']) ?></td>
                            <td><?= e($r['instructor_name']) ?></td>
                        <?php elseif ($docType === 'term_grades'): ?>
                            <td><?= $r['prelim_score'] !== null ? e(number_format((float)$r['prelim_score'], 2)) : 'N/A' ?></td>
                            <td><?= $r['midterm_score'] !== null ? e(number_format((float)$r['midterm_score'], 2)) : 'N/A' ?></td>
                            <td><?= $r['final_score'] !== null ? e(number_format((float)$r['final_score'], 2)) : 'N/A' ?></td>
                            <td><span class="cs-badge <?= status_badge_class((string)($r['remarks'] ?? 'Pending')) ?>"><?= e($r['remarks'] ?? 'Pending') ?></span></td>
                        <?php else:
                            if ($r['score'] !== null) {
                                [$eq, $rem] = grade_equivalent((float)$r['score']);
                                $scoreStr = number_format((float)$r['score'], 2);
                            } else {
                                $eq = 'N/A';
                                $rem = 'Pending';
                                $scoreStr = 'N/A';
                            }
                        ?>
                            <td class="cs-fw-bold"><?= e($scoreStr) ?></td>
                            <td><?= e($eq) ?></td>
                            <td><span class="cs-badge <?= status_badge_class($rem) ?>"><?= e($rem) ?></span></td>
                        <?php endif; ?>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
</div>
</body>
</html>
