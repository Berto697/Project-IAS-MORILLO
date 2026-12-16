<?php
declare(strict_types=1);

/**
 * Security, RBAC, Audit Integrity, Grading Scale, and Upload Helpers
 */

function csrf_token(): string
{
    if (empty($_SESSION['_csrf_token'])) {
        $_SESSION['_csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['_csrf_token'];
}

function csrf_field(): string
{
    return '<input type="hidden" name="csrf_token" value="' . e(csrf_token()) . '">';
}

function verify_csrf(): void
{
    $submitted = (string)($_POST['csrf_token'] ?? '');
    $sessionToken = (string)($_SESSION['_csrf_token'] ?? '');
    if ($submitted === '' || $sessionToken === '' || !hash_equals($sessionToken, $submitted)) {
        $uid = !empty($_SESSION['user_id']) ? (int)$_SESSION['user_id'] : null;
        log_security_incident($uid, 'csrf_failure', 'high', 'Invalid or missing CSRF token on POST to ' . ($_SERVER['REQUEST_URI'] ?? 'unknown'));
        http_response_code(403);
        set_flash('error', 'Security verification failed (CSRF token mismatch). Please try again.');
        $referer = $_SERVER['HTTP_REFERER'] ?? '';
        if ($referer !== '' && str_contains($referer, BASE_URL)) {
            redirect($referer);
        }
        redirect(url('login.php'));
    }
}

function validate_password_policy(string $password, array $context = []): ?string
{
    if (mb_strlen($password, 'UTF-8') < MIN_PASSWORD_LENGTH) {
        return 'Password must be at least ' . MIN_PASSWORD_LENGTH . ' characters long.';
    }
    $lower = mb_strtolower($password, 'UTF-8');
    $forbidden = [
        'surname' => trim((string)($context['surname'] ?? '')),
        'ID number' => trim((string)($context['id_number'] ?? '')),
        'student number' => trim((string)($context['student_number'] ?? '')),
        'username' => trim((string)($context['username'] ?? '')),
    ];
    foreach ($forbidden as $label => $val) {
        if ($val !== '' && mb_strlen($val, 'UTF-8') >= 2) {
            if (str_contains($lower, mb_strtolower($val, 'UTF-8'))) {
                return 'Password must not contain your ' . $label . '.';
            }
        }
    }
    return null;
}

function generate_temp_password(int $length = 14): string
{
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*';
    $max = strlen($chars) - 1;
    $out = '';
    for ($i = 0; $i < $length; $i++) {
        $out .= $chars[random_int(0, $max)];
    }
    return $out;
}

function grade_equivalent(float $score): array
{
    if ($score >= 97.5) return ['1.00', 'Passed'];
    if ($score >= 94.5) return ['1.25', 'Passed'];
    if ($score >= 91.5) return ['1.50', 'Passed'];
    if ($score >= 88.5) return ['1.75', 'Passed'];
    if ($score >= 85.5) return ['2.00', 'Passed'];
    if ($score >= 82.5) return ['2.25', 'Passed'];
    if ($score >= 79.5) return ['2.50', 'Passed'];
    if ($score >= 76.5) return ['2.75', 'Passed'];
    if ($score >= 75.0) return ['3.00', 'Passed'];
    return ['5.00', 'Failed'];
}

function log_login_history(?int $userId, string $username, bool $success, ?string $reason = null): void
{
    try {
        $stmt = db()->prepare('
            INSERT INTO login_history (user_id, attempted_username, ip_address, user_agent, was_successful, failure_reason)
            VALUES (?, ?, ?, ?, ?, ?)
        ');
        $stmt->execute([
            $userId,
            substr($username, 0, 40),
            client_ip(),
            substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255),
            $success ? 1 : 0,
            $reason !== null ? substr($reason, 0, 120) : null,
        ]);
    } catch (Throwable $e) {
        app_log_error('log_login_history error: ' . $e->getMessage());
    }
}

function log_security_incident(?int $userId, string $type, string $severity, string $details): void
{
    try {
        $stmt = db()->prepare('
            INSERT INTO security_incidents (user_id, incident_type, severity, details, ip_address)
            VALUES (?, ?, ?, ?, ?)
        ');
        $stmt->execute([
            $userId,
            substr($type, 0, 60),
            in_array($severity, ['low', 'medium', 'high', 'critical'], true) ? $severity : 'medium',
            substr($details, 0, 1000),
            client_ip(),
        ]);
    } catch (Throwable $e) {
        app_log_error('log_security_incident error: ' . $e->getMessage());
    }
}

function log_document_access(?int $userId, ?int $studentId, string $docType, string $action, bool $authorized, string $details = ''): void
{
    try {
        $stmt = db()->prepare('
            INSERT INTO document_access_log (user_id, student_id, document_type, action_type, was_authorized, ip_address, details)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ');
        $stmt->execute([
            $userId,
            $studentId,
            substr($docType, 0, 50),
            substr($action, 0, 30),
            $authorized ? 1 : 0,
            client_ip(),
            $details !== '' ? substr($details, 0, 255) : null,
        ]);
    } catch (Throwable $e) {
        app_log_error('log_document_access error: ' . $e->getMessage());
    }
}

function record_grade_change_with_audit(
    PDO $pdo,
    int $gradeId,
    int $enrollmentId,
    int $studentId,
    int $classId,
    ?string $previousScore,
    string $newScore,
    int $changedBy,
    string $reason
): void {
    $lastStmt = $pdo->query('SELECT entry_hmac FROM grade_audit ORDER BY id DESC LIMIT 1 FOR UPDATE');
    $lastRow = $lastStmt->fetch();
    $prevHmac = $lastRow ? (string)$lastRow['entry_hmac'] : audit_genesis_hmac();
    $now = date('Y-m-d H:i:s');

    $entryHmac = compute_grade_audit_hmac(
        $gradeId,
        $enrollmentId,
        $studentId,
        $classId,
        $previousScore,
        $newScore,
        $changedBy,
        $reason,
        $now,
        $prevHmac
    );

    $ins = $pdo->prepare('
        INSERT INTO grade_audit
        (grade_id, enrollment_id, student_id, class_id, previous_score, new_score, changed_by, reason, prev_hmac, entry_hmac, changed_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ');
    $ins->execute([
        $gradeId,
        $enrollmentId,
        $studentId,
        $classId,
        $previousScore,
        $newScore,
        $changedBy,
        $reason,
        $prevHmac,
        $entryHmac,
        $now,
    ]);
}

function verify_grade_audit_chain(PDO $pdo): array
{
    $rows = $pdo->query('SELECT * FROM grade_audit ORDER BY id ASC')->fetchAll();
    $expectedPrev = audit_genesis_hmac();
    $total = count($rows);

    foreach ($rows as $row) {
        $id = (int)$row['id'];
        if (!hash_equals($expectedPrev, (string)$row['prev_hmac'])) {
            return [
                'ok' => false,
                'total' => $total,
                'broken_id' => $id,
                'message' => "Chain link mismatch at audit entry #{$id} (previous HMAC broken or preceding row deleted/reordered).",
            ];
        }

        $recomputed = compute_grade_audit_hmac(
            (int)$row['grade_id'],
            (int)$row['enrollment_id'],
            (int)$row['student_id'],
            (int)$row['class_id'],
            $row['previous_score'] !== null ? (string)$row['previous_score'] : null,
            (string)$row['new_score'],
            $row['changed_by'] !== null ? (int)$row['changed_by'] : null,
            (string)$row['reason'],
            (string)$row['changed_at'],
            (string)$row['prev_hmac']
        );

        if (!hash_equals($recomputed, (string)$row['entry_hmac'])) {
            return [
                'ok' => false,
                'total' => $total,
                'broken_id' => $id,
                'message' => "Tampering detected at audit entry #{$id}: stored HMAC does not match record contents.",
            ];
        }
        $expectedPrev = (string)$row['entry_hmac'];
    }

    return [
        'ok' => true,
        'total' => $total,
        'broken_id' => null,
        'message' => "All {$total} grade audit log entries verified intact.",
    ];
}

function get_appearance_settings(): array
{
    static $cached = null;
    if ($cached !== null) {
        return $cached;
    }

    $defaults = [
        'school_name' => 'St. Louis Anne Colleges of San Pedro, Laguna',
        'portal_title' => 'CampusShield Academic Portal',
        'vision_text' => 'Placeholder Vision: A premier learning institution in San Pedro, Laguna committed to academic excellence, ethical leadership, and secure digital stewardship.',
        'mission_text' => 'Placeholder Mission: To deliver quality, accessible, and values-centered education while safeguarding institutional integrity and student records.',
        'objectives_text' => 'Placeholder Objectives: Foster critical thinking, uphold data privacy under RA 10173, and equip learners with industry-ready competencies.',
        'welcome_title' => 'Welcome to St. Louis Anne Colleges of San Pedro, Laguna',
        'welcome_subtitle' => 'Your central hub for managing your academic journey',
        'primary_color' => '#2563EB',
        'sidebar_color' => '#1E293B',
        'button_color' => '#1D4ED8',
        'background_color' => '#F4F7FB',
        'school_logo_path' => null,
        'college_logo_path' => null,
        'login_bg_path' => null,
        'banner_bg_path' => null,
    ];

    try {
        $row = db()->query('SELECT * FROM appearance_settings WHERE id = 1')->fetch();
        if ($row) {
            $cached = array_merge($defaults, $row);
            return $cached;
        }
    } catch (Throwable $e) {
        app_log_error('Appearance settings fallback: ' . $e->getMessage());
    }
    $cached = $defaults;
    return $cached;
}

function get_academic_settings(): array
{
    static $cached = null;
    if ($cached !== null) {
        return $cached;
    }
    $defaults = [
        'current_school_year' => '2026-2027',
        'current_semester' => '1st Semester',
        'grading_period' => 'Final',
        'evaluation_open' => 1,
    ];
    try {
        $row = db()->query('SELECT * FROM academic_settings WHERE id = 1')->fetch();
        if ($row) {
            $cached = array_merge($defaults, $row);
            return $cached;
        }
    } catch (Throwable $e) {
        app_log_error('Academic settings fallback: ' . $e->getMessage());
    }
    $cached = $defaults;
    return $cached;
}

function current_user(): ?array
{
    static $loaded = false;
    static $user = null;

    if ($loaded) {
        return $user;
    }
    $loaded = true;

    if (empty($_SESSION['user_id'])) {
        return null;
    }

    $stmt = db()->prepare('
        SELECT u.*, s.id AS student_id, s.student_number, s.program, s.year_level,
               s.section_name AS student_section, s.enrollment_status,
               s.phone_encrypted, s.address_encrypted,
               s.clearance_registrar, s.clearance_library, s.clearance_accounting, s.clearance_ccs
        FROM users u
        LEFT JOIN students s ON s.user_id = u.id
        WHERE u.id = ?
        LIMIT 1
    ');
    $stmt->execute([(int)$_SESSION['user_id']]);
    $row = $stmt->fetch();

    if (!$row || (int)$row['is_active'] !== 1 || (int)$row['is_pending'] === 1) {
        destroy_session_completely();
        return null;
    }

    $user = $row;
    return $user;
}

function require_login(): array
{
    $user = current_user();
    if (!$user) {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            session_start();
        }
        set_flash('error', 'Please sign in to access that page.');
        redirect(url('login.php'));
    }
    return $user;
}

function require_role(array $allowedRoles): array
{
    $user = require_login();
    if (!in_array($user['role'], $allowedRoles, true)) {
        log_security_incident(
            (int)$user['id'],
            'unauthorized_role_access',
            'high',
            'Role ' . $user['role'] . ' attempted to access restricted resource: ' . ($_SERVER['REQUEST_URI'] ?? '')
        );
        http_response_code(403);
        set_flash('error', 'Access denied: you do not have permission to view that page.');
        redirect(url('portal.php?page=welcome'));
    }
    return $user;
}

function role_label(string $role): string
{
    return match ($role) {
        'system_administrator' => 'System Administrator',
        'registrar' => 'Registrar',
        'department_head' => 'Department Head (CCS)',
        'instructor' => 'Instructor',
        'student' => 'Student',
        default => ucfirst($role),
    };
}

function handle_secure_image_upload(array $file, string $prefix): array
{
    if (($file['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_NO_FILE) {
        return ['ok' => false, 'skip' => true, 'error' => null];
    }
    if (($file['error'] ?? UPLOAD_ERR_OK) !== UPLOAD_ERR_OK) {
        return ['ok' => false, 'skip' => false, 'error' => 'Upload failed with error code ' . (int)$file['error'] . '.'];
    }
    if ((int)($file['size'] ?? 0) <= 0 || (int)$file['size'] > MAX_UPLOAD_BYTES) {
        return ['ok' => false, 'skip' => false, 'error' => 'Image must be between 1 byte and 2 MB.'];
    }

    $tmp = (string)$file['tmp_name'];
    if (!is_uploaded_file($tmp)) {
        return ['ok' => false, 'skip' => false, 'error' => 'Invalid uploaded file source.'];
    }

    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $mime = $finfo->file($tmp);
    $allowed = [
        'image/png' => 'png',
        'image/jpeg' => 'jpg',
        'image/webp' => 'webp',
    ];
    if (!isset($allowed[$mime])) {
        return ['ok' => false, 'skip' => false, 'error' => 'Only PNG, JPG, and WEBP images are allowed.'];
    }

    $imgInfo = @getimagesize($tmp);
    if ($imgInfo === false) {
        return ['ok' => false, 'skip' => false, 'error' => 'Uploaded file is not a valid image.'];
    }

    $ext = $allowed[$mime];
    $newName = preg_replace('/[^a-z0-9_-]/i', '', $prefix) . '_' . bin2hex(random_bytes(12)) . '.' . $ext;
    $destDir = __DIR__ . '/../assets/uploads';
    if (!is_dir($destDir)) {
        mkdir($destDir, 0750, true);
    }
    $destPath = $destDir . DIRECTORY_SEPARATOR . $newName;

    if (!move_uploaded_file($tmp, $destPath)) {
        return ['ok' => false, 'skip' => false, 'error' => 'Unable to save uploaded image.'];
    }

    return [
        'ok' => true,
        'skip' => false,
        'path' => 'assets/uploads/' . $newName,
        'error' => null,
    ];
}

function sanitize_hex_color(string $val, string $fallback): string
{
    $val = strtoupper(trim($val));
    return preg_match('/^#[0-9A-F]{6}$/', $val) ? $val : $fallback;
}

function status_badge_class(string $status): string
{
    return match (strtolower(trim($status))) {
        'enrolled', 'cleared', 'passed', 'approved', 'active', 'resolved', 'low', 'done' => 'cs-badge-green',
        'completed', 'info' => 'cs-badge-blue',
        'pending', 'enlisted', 'medium', 'prelim', 'midterm', 'final' => 'cs-badge-amber',
        'hold', 'failed', 'rejected', 'withdrawn', 'cancelled', 'inactive', 'high', 'critical', 'closed' => 'cs-badge-red',
        default => 'cs-badge-slate',
    };
}

function paginate_calc(int $total, int $perPage = 10, string $param = 'p'): array
{
    $totalPages = max(1, (int)ceil($total / max(1, $perPage)));
    $current = max(1, min($totalPages, (int)($_GET[$param] ?? 1)));
    return [
        'total' => $total,
        'per_page' => $perPage,
        'page' => $current,
        'total_pages' => $totalPages,
        'offset' => ($current - 1) * $perPage,
    ];
}

function render_pagination(array $pager, string $baseUrl, string $param = 'p'): void
{
    if ($pager['total_pages'] <= 1) {
        return;
    }
    $sep = str_contains($baseUrl, '?') ? '&' : '?';
    echo '<nav class="cs-pagination" aria-label="Pagination">';
    for ($i = 1; $i <= $pager['total_pages']; $i++) {
        $cls = $i === $pager['page'] ? 'cs-btn cs-btn-sm' : 'cs-btn cs-btn-secondary cs-btn-sm';
        echo '<a class="' . $cls . '" href="' . e($baseUrl . $sep . $param . '=' . $i) . '">' . $i . '</a>';
    }
    echo '</nav>';
}
