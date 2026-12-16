<?php
declare(strict_types=1);

/**
 * System Administrator Portal Pages:
 * - admin_dashboard
 * - admin_users (search/filter/pagination, pending approvals, create user, temp passwords shown once, reset requests, activate/deactivate)
 * - admin_security (Verify grade audit HMAC chain, security incidents, login history, document access log)
 * - admin_academic (SY, semester, grading period, evaluation open/close)
 * - admin_appearance (drag-and-drop images, color pickers, texts, reset to default)
 * - admin_backup (SQL backup export + restore instructions)
 */

function set_one_time_secret_flash(string $label, string $secret): void
{
    $_SESSION['_one_time_secret'] = [
        'label' => $label,
        'secret' => $secret,
    ];
}

function render_one_time_secret_box(): void
{
    if (empty($_SESSION['_one_time_secret']) || !is_array($_SESSION['_one_time_secret'])) {
        return;
    }
    $box = $_SESSION['_one_time_secret'];
    unset($_SESSION['_one_time_secret']); // Shown strictly ONCE
    ?>
    <div class="cs-alert cs-alert-warning" data-clear-on-back="true" role="alert">
        <?= icon('key') ?>
        <div>
            <strong>One-Time Temporary Credential (Shown Once Only):</strong><br>
            <span><?= e((string)$box['label']) ?>:</span>
            <code class="cs-mono cs-fw-bold"><?= e((string)$box['secret']) ?></code><br>
            <span class="cs-text-xs">Copy and deliver this securely offline. It will disappear on reload or navigation.</span>
        </div>
    </div>
    <?php
}

function handle_admin_users_post(array $user): void
{
    require_role(['system_administrator']);
    $pdo = db();
    $adminId = (int)$user['id'];
    $action = trim((string)($_POST['admin_user_action'] ?? ''));
    $validRoles = ['system_administrator', 'registrar', 'department_head', 'instructor', 'student'];

    if ($action === 'create_user') {
        $username = trim((string)($_POST['username'] ?? ''));
        $email = trim((string)($_POST['email'] ?? ''));
        $idNumber = trim((string)($_POST['id_number'] ?? ''));
        $firstName = trim((string)($_POST['first_name'] ?? ''));
        $surname = trim((string)($_POST['surname'] ?? ''));
        $role = trim((string)($_POST['role'] ?? 'student'));
        $department = trim((string)($_POST['department'] ?? 'CCS'));

        if ($username === '' || $email === '' || $idNumber === '' || $firstName === '' || $surname === '' || !in_array($role, $validRoles, true)) {
            set_flash('error', 'Please complete all required fields and choose a valid role.');
            redirect(url('portal.php?page=admin_users'));
        }
        if (!preg_match('/^[a-zA-Z0-9._-]{4,35}$/', $username) || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            set_flash('error', 'Invalid username format or email address.');
            redirect(url('portal.php?page=admin_users'));
        }

        $dup = $pdo->prepare('SELECT id FROM users WHERE username = ? OR email = ? OR id_number = ? LIMIT 1');
        $dup->execute([$username, $email, $idNumber]);
        if ($dup->fetch()) {
            set_flash('error', 'Username, email, or ID number already exists.');
            redirect(url('portal.php?page=admin_users'));
        }

        $tempPw = generate_temp_password(14);
        $tempGradePw = $role === 'student' ? generate_temp_password(14) : null;
        $pwHash = password_hash($tempPw, PASSWORD_DEFAULT);
        $gradeHash = $tempGradePw !== null ? password_hash($tempGradePw, PASSWORD_DEFAULT) : null;
        $fullName = $firstName . ' ' . $surname;

        $pdo->beginTransaction();
        try {
            $ins = $pdo->prepare('
                INSERT INTO users
                (username, email, id_number, surname, first_name, full_name, password_hash, grade_password_hash, role, department, is_active, is_pending, must_change_password, must_change_grade_password)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, 1, ?)
            ');
            $ins->execute([
                $username, $email, $idNumber, $surname, $firstName, $fullName,
                $pwHash, $gradeHash, $role, substr($department !== '' ? $department : 'CCS', 0, 80),
                $role === 'student' ? 1 : 0,
            ]);
            $newUid = (int)$pdo->lastInsertId();

            if ($role === 'student') {
                $stuIns = $pdo->prepare('INSERT INTO students (user_id, student_number, program, year_level, section_name, enrollment_status) VALUES (?, ?, "BSIT", 3, "CCS-3A", "Enlisted")');
                $stuIns->execute([$newUid, $idNumber]);
            }
            $pdo->commit();
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $e;
        }

        $secretMsg = "Login Password for {$username}: {$tempPw}" . ($tempGradePw !== null ? " | Grade Password: {$tempGradePw}" : '');
        set_one_time_secret_flash('New Account Temporary Credentials', $secretMsg);
        log_security_incident($adminId, 'admin_created_user', 'low', "Admin created user '{$username}' with role '{$role}'.");
        set_flash('success', "Account '{$username}' created.");
        redirect(url('portal.php?page=admin_users'));
    }

    if ($action === 'approve_pending') {
        $targetId = (int)($_POST['target_user_id'] ?? 0);
        $assignedRole = trim((string)($_POST['assigned_role'] ?? 'student'));
        if (!in_array($assignedRole, $validRoles, true)) {
            set_flash('error', 'Invalid role selected.');
            redirect(url('portal.php?page=admin_users'));
        }

        $stmt = $pdo->prepare('SELECT * FROM users WHERE id = ? AND is_pending = 1 LIMIT 1');
        $stmt->execute([$targetId]);
        $target = $stmt->fetch();
        if (!$target) {
            set_flash('error', 'Pending sign-up request not found.');
            redirect(url('portal.php?page=admin_users'));
        }

        $tempGradePw = null;
        $pdo->beginTransaction();
        try {
            if ($assignedRole === 'student') {
                $chkStu = $pdo->prepare('SELECT id FROM students WHERE user_id = ? LIMIT 1');
                $chkStu->execute([$targetId]);
                if (!$chkStu->fetch()) {
                    $pdo->prepare('INSERT INTO students (user_id, student_number, program, year_level, section_name, enrollment_status) VALUES (?, ?, "BSIT", 1, "CCS-1A", "Pending")')
                        ->execute([$targetId, (string)$target['id_number']]);
                }
                if (empty($target['grade_password_hash'])) {
                    $tempGradePw = generate_temp_password(14);
                    $gHash = password_hash($tempGradePw, PASSWORD_DEFAULT);
                    $pdo->prepare('UPDATE users SET role = ?, is_active = 1, is_pending = 0, grade_password_hash = ?, must_change_grade_password = 1 WHERE id = ?')
                        ->execute([$assignedRole, $gHash, $targetId]);
                } else {
                    $pdo->prepare('UPDATE users SET role = ?, is_active = 1, is_pending = 0 WHERE id = ?')
                        ->execute([$assignedRole, $targetId]);
                }
            } else {
                $pdo->prepare('UPDATE users SET role = ?, is_active = 1, is_pending = 0, must_change_grade_password = 0 WHERE id = ?')
                    ->execute([$assignedRole, $targetId]);
            }
            $pdo->commit();
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $e;
        }

        if ($tempGradePw !== null) {
            set_one_time_secret_flash("Initial Grade Password for {$target['username']}", $tempGradePw);
        }
        log_security_incident($adminId, 'signup_approved', 'low', "Approved pending account '{$target['username']}' as '{$assignedRole}'.");
        set_flash('success', "Approved '{$target['username']}' as " . role_label($assignedRole) . '.');
        redirect(url('portal.php?page=admin_users'));
    }

    if ($action === 'reject_pending') {
        $targetId = (int)($_POST['target_user_id'] ?? 0);
        $pdo->prepare('UPDATE users SET is_active = 0, is_pending = 0 WHERE id = ? AND is_pending = 1')->execute([$targetId]);
        log_security_incident($adminId, 'signup_rejected', 'low', "Rejected pending sign-up user_id={$targetId}.");
        set_flash('info', 'Pending sign-up marked inactive/rejected.');
        redirect(url('portal.php?page=admin_users'));
    }

    if ($action === 'toggle_active') {
        $targetId = (int)($_POST['target_user_id'] ?? 0);
        if ($targetId === $adminId) {
            set_flash('error', 'You cannot deactivate your own active administrator account.');
            redirect(url('portal.php?page=admin_users'));
        }
        $stmt = $pdo->prepare('SELECT id, username, is_active FROM users WHERE id = ? LIMIT 1');
        $stmt->execute([$targetId]);
        $t = $stmt->fetch();
        if ($t) {
            $newState = ((int)$t['is_active'] === 1) ? 0 : 1;
            $pdo->prepare('UPDATE users SET is_active = ?, is_pending = 0 WHERE id = ?')->execute([$newState, $targetId]);
            log_security_incident($adminId, $newState === 1 ? 'account_activated' : 'account_deactivated', 'medium', "Changed active status of '{$t['username']}' to {$newState}.");
            set_flash('success', "Account '{$t['username']}' " . ($newState === 1 ? 'activated.' : 'deactivated.'));
        }
        redirect(url('portal.php?page=admin_users'));
    }

    if ($action === 'change_role') {
        $targetId = (int)($_POST['target_user_id'] ?? 0);
        $newRole = trim((string)($_POST['new_role'] ?? ''));
        if ($targetId === $adminId && $newRole !== 'system_administrator') {
            set_flash('error', 'You cannot remove your own System Administrator role.');
            redirect(url('portal.php?page=admin_users'));
        }
        if (!in_array($newRole, $validRoles, true)) {
            set_flash('error', 'Invalid role specified.');
            redirect(url('portal.php?page=admin_users'));
        }
        $pdo->prepare('UPDATE users SET role = ? WHERE id = ?')->execute([$newRole, $targetId]);
        log_security_incident($adminId, 'role_changed', 'medium', "Updated role for user_id={$targetId} to '{$newRole}'.");
        set_flash('success', 'User role updated.');
        redirect(url('portal.php?page=admin_users'));
    }

    if ($action === 'unlock_user') {
        $targetId = (int)($_POST['target_user_id'] ?? 0);
        $pdo->prepare('UPDATE users SET failed_login_attempts = 0, locked_until = NULL, grade_failed_attempts = 0, grade_locked_until = NULL WHERE id = ?')->execute([$targetId]);
        log_security_incident($adminId, 'account_unlocked', 'low', "Cleared login and grade lockouts for user_id={$targetId}.");
        set_flash('success', 'Account lockouts cleared.');
        redirect(url('portal.php?page=admin_users'));
    }

    if ($action === 'issue_temp_password') {
        $targetId = (int)($_POST['target_user_id'] ?? 0);
        $reqId = (int)($_POST['reset_request_id'] ?? 0);
        $stmt = $pdo->prepare('SELECT id, username FROM users WHERE id = ? LIMIT 1');
        $stmt->execute([$targetId]);
        $t = $stmt->fetch();
        if (!$t) {
            set_flash('error', 'User not found.');
            redirect(url('portal.php?page=admin_users'));
        }
        $tempPw = generate_temp_password(14);
        $hash = password_hash($tempPw, PASSWORD_DEFAULT);
        $pdo->prepare('UPDATE users SET password_hash = ?, must_change_password = 1, failed_login_attempts = 0, locked_until = NULL WHERE id = ?')
            ->execute([$hash, $targetId]);
        if ($reqId > 0) {
            $pdo->prepare('UPDATE password_reset_requests SET status = "approved", handled_by = ?, handled_at = NOW() WHERE id = ?')
                ->execute([$adminId, $reqId]);
        }
        set_one_time_secret_flash("One-Time Temporary Login Password for {$t['username']}", $tempPw);
        log_security_incident($adminId, 'temp_password_issued', 'medium', "Issued one-time temporary login password for '{$t['username']}'.");
        set_flash('success', "One-time temporary password issued for '{$t['username']}'.");
        redirect(url('portal.php?page=admin_users'));
    }

    if ($action === 'reject_reset_request') {
        $reqId = (int)($_POST['reset_request_id'] ?? 0);
        $pdo->prepare('UPDATE password_reset_requests SET status = "rejected", handled_by = ?, handled_at = NOW() WHERE id = ?')
            ->execute([$adminId, $reqId]);
        log_security_incident($adminId, 'password_reset_rejected', 'low', "Rejected password reset request #{$reqId}.");
        set_flash('info', 'Password reset request rejected.');
        redirect(url('portal.php?page=admin_users'));
    }
}

function handle_admin_security_post(array $user): void
{
    require_role(['system_administrator']);
    $pdo = db();
    $adminId = (int)$user['id'];
    $action = (string)($_POST['sec_action'] ?? '');

    if ($action === 'verify_audit') {
        $res = verify_grade_audit_chain($pdo);
        if ($res['ok']) {
            log_security_incident($adminId, 'audit_verified_ok', 'low', (string)$res['message']);
            set_flash('success', (string)$res['message']);
        } else {
            log_security_incident($adminId, 'audit_tampering_detected', 'critical', (string)$res['message']);
            set_flash('error', (string)$res['message']);
        }
        redirect(url('portal.php?page=admin_security'));
    }

    if ($action === 'resolve_incident') {
        $incId = (int)($_POST['incident_id'] ?? 0);
        $pdo->prepare('UPDATE security_incidents SET is_resolved = 1, resolved_by = ?, resolved_at = NOW() WHERE id = ?')
            ->execute([$adminId, $incId]);
        set_flash('success', "Security incident #{$incId} marked resolved.");
        redirect(url('portal.php?page=admin_security'));
    }
}

function handle_admin_academic_post(array $user): void
{
    require_role(['system_administrator']);
    $sy = trim((string)($_POST['current_school_year'] ?? '2026-2027'));
    $sem = trim((string)($_POST['current_semester'] ?? '1st Semester'));
    $period = trim((string)($_POST['grading_period'] ?? 'Final'));
    $evalOpen = !empty($_POST['evaluation_open']) ? 1 : 0;

    if (!preg_match('/^[0-9]{4}-[0-9]{4}$/', $sy) || !in_array($sem, ['1st Semester', '2nd Semester', 'Summer'], true) || !in_array($period, ['Prelim', 'Midterm', 'Final', 'Closed'], true)) {
        set_flash('error', 'Please enter a valid school year (YYYY-YYYY), semester, and grading period.');
        redirect(url('portal.php?page=admin_academic'));
    }

    db()->prepare('UPDATE academic_settings SET current_school_year = ?, current_semester = ?, grading_period = ?, evaluation_open = ?, updated_by = ? WHERE id = 1')
        ->execute([$sy, $sem, $period, $evalOpen, (int)$user['id']]);
    log_security_incident((int)$user['id'], 'academic_settings_updated', 'low', "Updated term settings: {$sy} / {$sem} / {$period} / eval_open={$evalOpen}.");
    set_flash('success', 'Academic settings saved.');
    redirect(url('portal.php?page=admin_academic'));
}

function handle_admin_appearance_post(array $user): void
{
    require_role(['system_administrator']);
    $pdo = db();
    $adminId = (int)$user['id'];
    $action = (string)($_POST['app_action'] ?? 'save');

    try {
        if ($action === 'reset_default') {
            $pdo->prepare('
                UPDATE appearance_settings
                SET school_name = ?, portal_title = ?, vision_text = ?, mission_text = ?, objectives_text = ?,
                    welcome_title = ?, welcome_subtitle = ?,
                    primary_color = "#2563EB", sidebar_color = "#1E293B", button_color = "#1D4ED8", background_color = "#F4F7FB",
                    school_logo_path = NULL, college_logo_path = NULL, login_bg_path = NULL, banner_bg_path = NULL,
                    updated_by = ?
                WHERE id = 1
            ')->execute([
                'St. Louis Anne Colleges of San Pedro, Laguna',
                'CampusShield Academic Portal',
                'Placeholder Vision: A premier learning institution in San Pedro, Laguna committed to academic excellence, ethical leadership, and secure digital stewardship.',
                'Placeholder Mission: To deliver quality, accessible, and values-centered education while safeguarding institutional integrity and student records.',
                'Placeholder Objectives: Foster critical thinking, uphold data privacy under RA 10173, and equip learners with industry-ready competencies.',
                'Welcome to St. Louis Anne Colleges of San Pedro, Laguna',
                'Your central hub for managing your academic journey',
                $adminId,
            ]);
            log_security_incident($adminId, 'appearance_reset', 'low', 'Administrator reset portal appearance to defaults.');
            set_flash('success', 'Appearance settings reset to default.');
            redirect(url('portal.php?page=admin_appearance'));
        }

        $current = get_appearance_settings();
        $schoolName = trim((string)($_POST['school_name'] ?? '')) ?: (string)$current['school_name'];
        $portalTitle = trim((string)($_POST['portal_title'] ?? '')) ?: (string)$current['portal_title'];
        $vision = trim((string)($_POST['vision_text'] ?? '')) ?: (string)$current['vision_text'];
        $mission = trim((string)($_POST['mission_text'] ?? '')) ?: (string)$current['mission_text'];
        $objectives = trim((string)($_POST['objectives_text'] ?? '')) ?: (string)$current['objectives_text'];
        $welcomeTitle = trim((string)($_POST['welcome_title'] ?? '')) ?: (string)$current['welcome_title'];
        $welcomeSub = trim((string)($_POST['welcome_subtitle'] ?? '')) ?: (string)$current['welcome_subtitle'];

        $primary = sanitize_hex_color((string)($_POST['primary_color'] ?? ''), (string)$current['primary_color']);
        $sidebar = sanitize_hex_color((string)($_POST['sidebar_color'] ?? ''), (string)$current['sidebar_color']);
        $button = sanitize_hex_color((string)($_POST['button_color'] ?? ''), (string)$current['button_color']);
        $bg = sanitize_hex_color((string)($_POST['background_color'] ?? ''), (string)$current['background_color']);

        $imageFields = [
            'school_logo' => 'school_logo_path',
            'college_logo' => 'college_logo_path',
            'login_bg' => 'login_bg_path',
            'banner_bg' => 'banner_bg_path',
        ];
        $imagePaths = [];
        foreach ($imageFields as $inputName => $col) {
            $imagePaths[$col] = $current[$col] ?? null;
            if (!empty($_FILES[$inputName]) && ($_FILES[$inputName]['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
                $res = handle_secure_image_upload($_FILES[$inputName], $inputName);
                if (!$res['ok'] && !$res['skip']) {
                    set_flash('error', ucfirst(str_replace('_', ' ', $inputName)) . ': ' . (string)$res['error']);
                    redirect(url('portal.php?page=admin_appearance'));
                }
                if ($res['ok']) {
                    $imagePaths[$col] = $res['path'];
                }
            }
        }

        $pdo->prepare('
            UPDATE appearance_settings
            SET school_name = ?, portal_title = ?, vision_text = ?, mission_text = ?, objectives_text = ?,
                welcome_title = ?, welcome_subtitle = ?,
                primary_color = ?, sidebar_color = ?, button_color = ?, background_color = ?,
                school_logo_path = ?, college_logo_path = ?, login_bg_path = ?, banner_bg_path = ?, updated_by = ?
            WHERE id = 1
        ')->execute([
            substr($schoolName, 0, 200),
            substr($portalTitle, 0, 150),
            $vision, $mission, $objectives,
            substr($welcomeTitle, 0, 200),
            substr($welcomeSub, 0, 255),
            $primary, $sidebar, $button, $bg,
            $imagePaths['school_logo_path'],
            $imagePaths['college_logo_path'],
            $imagePaths['login_bg_path'],
            $imagePaths['banner_bg_path'],
            $adminId,
        ]);

        log_security_incident($adminId, 'appearance_updated', 'low', 'Administrator updated portal appearance settings.');
        set_flash('success', 'Appearance settings saved.');
    } catch (Throwable $e) {
        app_log_error('Appearance update error: ' . $e->getMessage());
        set_flash('error', 'Unable to save appearance settings. Ensure database/appearance_settings.sql has been imported.');
    }
    redirect(url('portal.php?page=admin_appearance'));
}

function handle_admin_backup_post(array $user): void
{
    require_role(['system_administrator']);
    $pdo = db();
    $adminId = (int)$user['id'];

    if ((string)($_POST['backup_action'] ?? '') !== 'export_sql') {
        redirect(url('portal.php?page=admin_backup'));
    }

    $tables = $pdo->query('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN);
    $dump = "-- CampusShield Database Backup\n";
    $dump .= "-- Exported: " . date('Y-m-d H:i:s T') . "\n";
    $dump .= "-- Database: " . DB_NAME . "\n\n";
    $dump .= "SET FOREIGN_KEY_CHECKS=0;\nSET NAMES utf8mb4;\n\n";

    foreach ($tables as $table) {
        $safeTable = '`' . str_replace('`', '``', (string)$table) . '`';
        $createRow = $pdo->query("SHOW CREATE TABLE {$safeTable}")->fetch(PDO::FETCH_NUM);
        if ($createRow && isset($createRow[1])) {
            $dump .= "DROP TABLE IF EXISTS {$safeTable};\n" . $createRow[1] . ";\n\n";
        }
        $rows = $pdo->query("SELECT * FROM {$safeTable}")->fetchAll(PDO::FETCH_ASSOC);
        if (!empty($rows)) {
            $cols = array_map(static fn(string $c): string => '`' . str_replace('`', '``', $c) . '`', array_keys($rows[0]));
            $colSql = implode(', ', $cols);
            foreach ($rows as $row) {
                $vals = [];
                foreach ($row as $v) {
                    $vals[] = $v === null ? 'NULL' : $pdo->quote((string)$v);
                }
                $dump .= "INSERT INTO {$safeTable} ({$colSql}) VALUES (" . implode(', ', $vals) . ");\n";
            }
            $dump .= "\n";
        }
    }
    $dump .= "SET FOREIGN_KEY_CHECKS=1;\n";

    $filename = 'campusshield_backup_' . date('Ymd_His') . '.sql';
    $backupDir = ensure_storage_dir('backups');
    @file_put_contents($backupDir . DIRECTORY_SEPARATOR . $filename, $dump, LOCK_EX);

    log_security_incident($adminId, 'database_backup_exported', 'low', "Exported database backup '{$filename}'.");

    header('Content-Type: application/sql; charset=UTF-8');
    header('Content-Disposition: attachment; filename="' . $filename . '"');
    header('Content-Length: ' . strlen($dump));
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    echo $dump;
    exit;
}

function render_admin_dashboard_page(array $user): void
{
    require_role(['system_administrator']);
    $pdo = db();
    $stats = [
        'active_users' => (int)$pdo->query('SELECT COUNT(*) FROM users WHERE is_active = 1')->fetchColumn(),
        'pending_users' => (int)$pdo->query('SELECT COUNT(*) FROM users WHERE is_pending = 1')->fetchColumn(),
        'pending_resets' => (int)$pdo->query('SELECT COUNT(*) FROM password_reset_requests WHERE status = "pending"')->fetchColumn(),
        'open_incidents' => (int)$pdo->query('SELECT COUNT(*) FROM security_incidents WHERE is_resolved = 0')->fetchColumn(),
    ];
    $auditRes = verify_grade_audit_chain($pdo);
    $incidents = $pdo->query('SELECT si.*, u.username FROM security_incidents si LEFT JOIN users u ON u.id = si.user_id ORDER BY si.created_at DESC LIMIT 8')->fetchAll();

    render_banner('System Administrator Dashboard', 'Security posture, account governance, and audit integrity overview.', 'dashboard');
    ?>
    <div class="cs-grid-4 cs-mb-md">
        <div class="cs-card"><div class="cs-stat-label">Active Accounts</div><div class="cs-stat-val"><?= $stats['active_users'] ?></div></div>
        <div class="cs-card"><div class="cs-stat-label">Pending Sign-Ups</div><div class="cs-stat-val"><?= $stats['pending_users'] ?></div></div>
        <div class="cs-card"><div class="cs-stat-label">Password Resets</div><div class="cs-stat-val"><?= $stats['pending_resets'] ?></div></div>
        <div class="cs-card"><div class="cs-stat-label">Open Incidents</div><div class="cs-stat-val"><?= $stats['open_incidents'] ?></div></div>
    </div>

    <div class="cs-alert <?= $auditRes['ok'] ? 'cs-alert-success' : 'cs-alert-error' ?> cs-mb-md">
        <?= icon('shield') ?>
        <span><strong>Grade Audit Chain:</strong> <?= e($auditRes['message']) ?></span>
    </div>

    <section class="cs-card">
        <div class="cs-flex-between cs-mb-sm">
            <h2 class="cs-card-title cs-mb-0"><?= icon('alert') ?> Recent Security Events</h2>
            <a class="cs-btn cs-btn-secondary cs-btn-sm" href="<?= e(url('portal.php?page=admin_security')) ?>">Open Security & Audit</a>
        </div>
        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead><tr><th>Time</th><th>Type</th><th>Severity</th><th>User</th><th>Details</th></tr></thead>
                <tbody>
                <?php foreach ($incidents as $inc): ?>
                    <tr>
                        <td><?= e($inc['created_at']) ?></td>
                        <td><code><?= e($inc['incident_type']) ?></code></td>
                        <td><span class="cs-badge <?= status_badge_class((string)$inc['severity']) ?>"><?= e($inc['severity']) ?></span></td>
                        <td><?= e($inc['username'] ?? 'Guest/System') ?></td>
                        <td><?= e($inc['details']) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
}

function render_admin_users_page(array $user): void
{
    require_role(['system_administrator']);
    $pdo = db();
    render_banner('User Management', 'Approve sign-ups, manage roles, activate/deactivate accounts, and handle offline password resets.', 'users');
    render_one_time_secret_box();

    $pendingUsers = $pdo->query('SELECT * FROM users WHERE is_pending = 1 ORDER BY created_at DESC')->fetchAll();
    $pendingResets = $pdo->query('SELECT r.*, u.username AS matched_username, u.full_name FROM password_reset_requests r LEFT JOIN users u ON u.id = r.user_id WHERE r.status = "pending" ORDER BY r.created_at DESC')->fetchAll();
    ?>
    <div class="cs-grid-2 cs-mb-md">
        <!-- Create User -->
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('plus') ?> Create User Account</h2>
            <p class="cs-text-muted cs-text-sm">Generates a random one-time temporary password (shown once) and forces password change on first login.</p>
            <form method="post" action="<?= e(url('portal.php?page=admin_users')) ?>" autocomplete="off" data-always-empty="true">
                <?= csrf_field() ?>
                <input type="hidden" name="admin_user_action" value="create_user">
                <div class="cs-grid-2">
                    <div class="cs-field"><label for="cu_first">First Name</label><input class="cs-input" type="text" id="cu_first" name="first_name" required autocomplete="off"></div>
                    <div class="cs-field"><label for="cu_surname">Surname</label><input class="cs-input" type="text" id="cu_surname" name="surname" required autocomplete="off"></div>
                </div>
                <div class="cs-grid-2">
                    <div class="cs-field"><label for="cu_user">Username</label><input class="cs-input" type="text" id="cu_user" name="username" required autocomplete="off"></div>
                    <div class="cs-field"><label for="cu_id">ID / Student No.</label><input class="cs-input" type="text" id="cu_id" name="id_number" required autocomplete="off"></div>
                </div>
                <div class="cs-grid-2">
                    <div class="cs-field"><label for="cu_email">Email</label><input class="cs-input" type="email" id="cu_email" name="email" required autocomplete="off"></div>
                    <div class="cs-field"><label for="cu_dept">Department</label><input class="cs-input" type="text" id="cu_dept" name="department" required autocomplete="off" placeholder="CCS"></div>
                </div>
                <div class="cs-field">
                    <label for="cu_role">Assign Role</label>
                    <select class="cs-select" id="cu_role" name="role" required>
                        <option value="student">Student</option>
                        <option value="instructor">Instructor</option>
                        <option value="department_head">Department Head (CCS)</option>
                        <option value="registrar">Registrar</option>
                        <option value="system_administrator">System Administrator</option>
                    </select>
                </div>
                <button type="submit" class="cs-btn cs-btn-sm"><?= icon('check') ?> Create Account</button>
            </form>
        </section>

        <!-- Pending Approvals & Password Reset Requests -->
        <div class="cs-flex-gap cs-w-full">
            <section class="cs-card cs-w-full">
                <h2 class="cs-card-title"><?= icon('user') ?> Pending Sign-Up Approvals (<?= count($pendingUsers) ?>)</h2>
                <?php if (empty($pendingUsers)): ?>
                    <p class="cs-text-muted cs-mb-0">No pending registration requests.</p>
                <?php else: ?>
                    <?php foreach ($pendingUsers as $pu): ?>
                        <div class="cs-policy-item cs-mb-sm">
                            <div class="cs-fw-bold"><?= e($pu['full_name']) ?> (<?= e($pu['username']) ?>)</div>
                            <div class="cs-text-xs cs-text-muted cs-mb-sm">ID: <?= e($pu['id_number']) ?> • <?= e($pu['email']) ?></div>
                            <div class="cs-flex-gap">
                                <form method="post" action="<?= e(url('portal.php?page=admin_users')) ?>" class="cs-flex-gap">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="admin_user_action" value="approve_pending">
                                    <input type="hidden" name="target_user_id" value="<?= (int)$pu['id'] ?>">
                                    <select class="cs-select" name="assigned_role">
                                        <option value="student">Student</option>
                                        <option value="instructor">Instructor</option>
                                        <option value="department_head">Department Head</option>
                                        <option value="registrar">Registrar</option>
                                        <option value="system_administrator">System Administrator</option>
                                    </select>
                                    <button type="submit" class="cs-btn cs-btn-sm"><?= icon('check') ?> Approve</button>
                                </form>
                                <form method="post" action="<?= e(url('portal.php?page=admin_users')) ?>" data-confirm="Reject this sign-up request?">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="admin_user_action" value="reject_pending">
                                    <input type="hidden" name="target_user_id" value="<?= (int)$pu['id'] ?>">
                                    <button type="submit" class="cs-btn cs-btn-danger cs-btn-sm">Reject</button>
                                </form>
                            </div>
                        </div>
                    <?php endforeach; ?>
                <?php endif; ?>
            </section>

            <section class="cs-card cs-w-full">
                <h2 class="cs-card-title"><?= icon('key') ?> Password Reset Requests (<?= count($pendingResets) ?>)</h2>
                <?php if (empty($pendingResets)): ?>
                    <p class="cs-text-muted cs-mb-0">No pending password reset requests.</p>
                <?php else: ?>
                    <?php foreach ($pendingResets as $pr): ?>
                        <div class="cs-policy-item cs-mb-sm">
                            <div class="cs-fw-bold">Requested: <?= e($pr['requested_username']) ?> <?= $pr['matched_username'] ? '(' . e($pr['full_name']) . ')' : '(No matching user)' ?></div>
                            <div class="cs-text-xs cs-text-muted cs-mb-sm">Note: <?= e($pr['contact_note']) ?> • IP: <?= e($pr['ip_address']) ?></div>
                            <div class="cs-flex-gap">
                                <?php if (!empty($pr['user_id'])): ?>
                                    <form method="post" action="<?= e(url('portal.php?page=admin_users')) ?>" data-confirm="Verify identity offline first. Issue one-time temporary password?">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="admin_user_action" value="issue_temp_password">
                                        <input type="hidden" name="target_user_id" value="<?= (int)$pr['user_id'] ?>">
                                        <input type="hidden" name="reset_request_id" value="<?= (int)$pr['id'] ?>">
                                        <button type="submit" class="cs-btn cs-btn-sm"><?= icon('key') ?> Issue Temp Password</button>
                                    </form>
                                <?php endif; ?>
                                <form method="post" action="<?= e(url('portal.php?page=admin_users')) ?>">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="admin_user_action" value="reject_reset_request">
                                    <input type="hidden" name="reset_request_id" value="<?= (int)$pr['id'] ?>">
                                    <button type="submit" class="cs-btn cs-btn-secondary cs-btn-sm">Reject</button>
                                </form>
                            </div>
                        </div>
                    <?php endforeach; ?>
                <?php endif; ?>
            </section>
        </div>
    </div>

    <?php
    $q = trim((string)($_GET['q'] ?? ''));
    $roleFilter = trim((string)($_GET['role'] ?? ''));
    $statusFilter = trim((string)($_GET['status'] ?? ''));
    $where = ['1=1'];
    $params = [];
    if ($q !== '') {
        $where[] = '(username LIKE ? OR full_name LIKE ? OR email LIKE ? OR id_number LIKE ?)';
        $like = '%' . $q . '%';
        array_push($params, $like, $like, $like, $like);
    }
    if ($roleFilter !== '') {
        $where[] = 'role = ?';
        $params[] = $roleFilter;
    }
    if ($statusFilter === 'active') $where[] = 'is_active = 1 AND is_pending = 0';
    elseif ($statusFilter === 'inactive') $where[] = 'is_active = 0 AND is_pending = 0';
    elseif ($statusFilter === 'pending') $where[] = 'is_pending = 1';
    elseif ($statusFilter === 'locked') $where[] = '(locked_until > NOW() OR grade_locked_until > NOW())';

    $whereSql = implode(' AND ', $where);
    $countStmt = $pdo->prepare("SELECT COUNT(*) FROM users WHERE {$whereSql}");
    $countStmt->execute($params);
    $pager = paginate_calc((int)$countStmt->fetchColumn(), 10);

    $listStmt = $pdo->prepare("SELECT * FROM users WHERE {$whereSql} ORDER BY id ASC LIMIT {$pager['per_page']} OFFSET {$pager['offset']}");
    $listStmt->execute($params);
    $users = $listStmt->fetchAll();
    ?>
    <section class="cs-card">
        <div class="cs-flex-between cs-mb-sm">
            <h2 class="cs-card-title cs-mb-0"><?= icon('users') ?> All Accounts (<?= $pager['total'] ?>)</h2>
            <form method="get" action="<?= e(url('portal.php')) ?>" class="cs-flex-gap" autocomplete="off">
                <input type="hidden" name="page" value="admin_users">
                <input class="cs-input" type="text" name="q" value="<?= e($q) ?>" placeholder="Search name, ID, username...">
                <select class="cs-select" name="role">
                    <option value="">All Roles</option>
                    <?php foreach (['system_administrator','registrar','department_head','instructor','student'] as $r): ?>
                        <option value="<?= e($r) ?>" <?= $roleFilter === $r ? 'selected' : '' ?>><?= e(role_label($r)) ?></option>
                    <?php endforeach; ?>
                </select>
                <select class="cs-select" name="status">
                    <option value="">All Status</option>
                    <option value="active" <?= $statusFilter === 'active' ? 'selected' : '' ?>>Active</option>
                    <option value="inactive" <?= $statusFilter === 'inactive' ? 'selected' : '' ?>>Inactive</option>
                    <option value="pending" <?= $statusFilter === 'pending' ? 'selected' : '' ?>>Pending</option>
                    <option value="locked" <?= $statusFilter === 'locked' ? 'selected' : '' ?>>Locked</option>
                </select>
                <button type="submit" class="cs-btn cs-btn-sm"><?= icon('search') ?> Filter</button>
            </form>
        </div>

        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead><tr><th>ID No.</th><th>User</th><th>Role</th><th>Status</th><th>Actions</th></tr></thead>
                <tbody>
                <?php if (empty($users)): ?>
                    <tr><td colspan="5" class="cs-empty-state">No users found.</td></tr>
                <?php else: ?>
                    <?php foreach ($users as $u):
                        $isLocked = (!empty($u['locked_until']) && strtotime((string)$u['locked_until']) > time())
                            || (!empty($u['grade_locked_until']) && strtotime((string)$u['grade_locked_until']) > time());
                        $statusLbl = (int)$u['is_pending'] === 1 ? 'Pending' : ((int)$u['is_active'] === 1 ? 'Active' : 'Inactive');
                    ?>
                        <tr>
                            <td><?= e($u['id_number']) ?></td>
                            <td>
                                <strong><?= e($u['full_name']) ?></strong><br>
                                <span class="cs-text-xs cs-text-muted"><?= e($u['username']) ?> • <?= e($u['email']) ?></span>
                            </td>
                            <td>
                                <form method="post" action="<?= e(url('portal.php?page=admin_users')) ?>" class="cs-flex-gap">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="admin_user_action" value="change_role">
                                    <input type="hidden" name="target_user_id" value="<?= (int)$u['id'] ?>">
                                    <select class="cs-select" name="new_role">
                                        <?php foreach (['system_administrator','registrar','department_head','instructor','student'] as $r): ?>
                                            <option value="<?= e($r) ?>" <?= $u['role'] === $r ? 'selected' : '' ?>><?= e(role_label($r)) ?></option>
                                        <?php endforeach; ?>
                                    </select>
                                    <button type="submit" class="cs-btn cs-btn-secondary cs-btn-sm">Save</button>
                                </form>
                            </td>
                            <td>
                                <span class="cs-badge <?= status_badge_class($statusLbl) ?>"><?= e($statusLbl) ?></span>
                                <?php if ($isLocked): ?><span class="cs-badge cs-badge-red">Locked</span><?php endif; ?>
                            </td>
                            <td>
                                <div class="cs-flex-gap">
                                    <form method="post" action="<?= e(url('portal.php?page=admin_users')) ?>" data-confirm="Confirm changing active status for <?= e($u['username']) ?>?">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="admin_user_action" value="toggle_active">
                                        <input type="hidden" name="target_user_id" value="<?= (int)$u['id'] ?>">
                                        <button type="submit" class="cs-btn cs-btn-secondary cs-btn-sm"><?= (int)$u['is_active'] === 1 ? 'Deactivate' : 'Activate' ?></button>
                                    </form>
                                    <form method="post" action="<?= e(url('portal.php?page=admin_users')) ?>" data-confirm="Issue a new one-time temporary login password for <?= e($u['username']) ?>?">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="admin_user_action" value="issue_temp_password">
                                        <input type="hidden" name="target_user_id" value="<?= (int)$u['id'] ?>">
                                        <button type="submit" class="cs-btn cs-btn-sm"><?= icon('key') ?> Temp PW</button>
                                    </form>
                                    <?php if ($isLocked): ?>
                                        <form method="post" action="<?= e(url('portal.php?page=admin_users')) ?>">
                                            <?= csrf_field() ?>
                                            <input type="hidden" name="admin_user_action" value="unlock_user">
                                            <input type="hidden" name="target_user_id" value="<?= (int)$u['id'] ?>">
                                            <button type="submit" class="cs-btn cs-btn-secondary cs-btn-sm">Unlock</button>
                                        </form>
                                    <?php endif; ?>
                                </div>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
        <?php render_pagination($pager, url('portal.php?page=admin_users&q=' . urlencode($q) . '&role=' . urlencode($roleFilter) . '&status=' . urlencode($statusFilter))); ?>
    </section>
    <?php
}

function render_admin_security_page(array $user): void
{
    require_role(['system_administrator']);
    $pdo = db();
    render_banner('Security & Audit Logs', 'Verify tamper-evident HMAC grade audit chain, review incidents, login history, and document access logs.', 'shield');

    $auditPager = paginate_calc((int)$pdo->query('SELECT COUNT(*) FROM grade_audit')->fetchColumn(), 8, 'ap');
    $audits = $pdo->query("SELECT ga.*, u.username AS actor, s.student_number, sub.code FROM grade_audit ga LEFT JOIN users u ON u.id = ga.changed_by LEFT JOIN students s ON s.id = ga.student_id LEFT JOIN classes c ON c.id = ga.class_id LEFT JOIN subjects sub ON sub.id = c.subject_id ORDER BY ga.id DESC LIMIT {$auditPager['per_page']} OFFSET {$auditPager['offset']}")->fetchAll();

    $incPager = paginate_calc((int)$pdo->query('SELECT COUNT(*) FROM security_incidents')->fetchColumn(), 8, 'ip');
    $incidents = $pdo->query("SELECT si.*, u.username FROM security_incidents si LEFT JOIN users u ON u.id = si.user_id ORDER BY si.id DESC LIMIT {$incPager['per_page']} OFFSET {$incPager['offset']}")->fetchAll();

    $lhPager = paginate_calc((int)$pdo->query('SELECT COUNT(*) FROM login_history')->fetchColumn(), 8, 'lp');
    $logins = $pdo->query("SELECT * FROM login_history ORDER BY id DESC LIMIT {$lhPager['per_page']} OFFSET {$lhPager['offset']}")->fetchAll();

    $dalPager = paginate_calc((int)$pdo->query('SELECT COUNT(*) FROM document_access_log')->fetchColumn(), 8, 'dp');
    $docLogs = $pdo->query("SELECT dal.*, u.username FROM document_access_log dal LEFT JOIN users u ON u.id = dal.user_id ORDER BY dal.id DESC LIMIT {$dalPager['per_page']} OFFSET {$dalPager['offset']}")->fetchAll();
    ?>
    <section class="cs-card cs-mb-md">
        <div class="cs-flex-between cs-mb-sm">
            <h2 class="cs-card-title cs-mb-0"><?= icon('shield') ?> Tamper-Evident Grade Audit Log (Chained HMAC-SHA256)</h2>
            <form method="post" action="<?= e(url('portal.php?page=admin_security')) ?>">
                <?= csrf_field() ?>
                <input type="hidden" name="sec_action" value="verify_audit">
                <button type="submit" class="cs-btn cs-btn-sm"><?= icon('check') ?> Verify Log</button>
            </form>
        </div>
        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead><tr><th>#</th><th>Subject</th><th>Student</th><th>Prev</th><th>New</th><th>Changed By</th><th>Reason</th><th>Entry HMAC</th><th>Time</th></tr></thead>
                <tbody>
                <?php if (empty($audits)): ?>
                    <tr><td colspan="9" class="cs-empty-state">No grade audit entries recorded yet.</td></tr>
                <?php else: foreach ($audits as $a): ?>
                    <tr>
                        <td><?= (int)$a['id'] ?></td>
                        <td><?= e($a['code'] ?? '-') ?></td>
                        <td><?= e($a['student_number'] ?? (string)$a['student_id']) ?></td>
                        <td><?= $a['previous_score'] !== null ? e($a['previous_score']) : 'NULL' ?></td>
                        <td class="cs-fw-bold"><?= e($a['new_score']) ?></td>
                        <td><?= e($a['actor'] ?? '-') ?></td>
                        <td><?= e($a['reason']) ?></td>
                        <td><code class="cs-mono cs-text-xs"><?= e(substr((string)$a['entry_hmac'], 0, 14)) ?>...</code></td>
                        <td><?= e($a['changed_at']) ?></td>
                    </tr>
                <?php endforeach; endif; ?>
                </tbody>
            </table>
        </div>
        <?php render_pagination($auditPager, url('portal.php?page=admin_security'), 'ap'); ?>
    </section>

    <section class="cs-card cs-mb-md">
        <h2 class="cs-card-title"><?= icon('alert') ?> Security Incidents</h2>
        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead><tr><th>ID</th><th>Severity</th><th>Type</th><th>User</th><th>IP</th><th>Details</th><th>Status</th><th>Action</th></tr></thead>
                <tbody>
                <?php foreach ($incidents as $inc): ?>
                    <tr>
                        <td>#<?= (int)$inc['id'] ?></td>
                        <td><span class="cs-badge <?= status_badge_class((string)$inc['severity']) ?>"><?= e($inc['severity']) ?></span></td>
                        <td><code><?= e($inc['incident_type']) ?></code></td>
                        <td><?= e($inc['username'] ?? '-') ?></td>
                        <td><?= e($inc['ip_address']) ?></td>
                        <td><?= e($inc['details']) ?></td>
                        <td><span class="cs-badge <?= (int)$inc['is_resolved'] === 1 ? 'cs-badge-green' : 'cs-badge-amber' ?>"><?= (int)$inc['is_resolved'] === 1 ? 'Resolved' : 'Open' ?></span></td>
                        <td>
                            <?php if ((int)$inc['is_resolved'] === 0): ?>
                                <form method="post" action="<?= e(url('portal.php?page=admin_security')) ?>">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="sec_action" value="resolve_incident">
                                    <input type="hidden" name="incident_id" value="<?= (int)$inc['id'] ?>">
                                    <button type="submit" class="cs-btn cs-btn-secondary cs-btn-sm">Resolve</button>
                                </form>
                            <?php else: ?>
                                <span class="cs-text-xs cs-text-muted">Done</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php render_pagination($incPager, url('portal.php?page=admin_security'), 'ip'); ?>
    </section>

    <div class="cs-grid-2">
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('clock') ?> Login History (Insert-Only)</h2>
            <div class="cs-table-wrap">
                <table class="cs-table">
                    <thead><tr><th>Username</th><th>Result</th><th>Reason</th><th>IP</th><th>Time</th></tr></thead>
                    <tbody>
                    <?php foreach ($logins as $l): ?>
                        <tr>
                            <td><?= e($l['attempted_username']) ?></td>
                            <td><span class="cs-badge <?= (int)$l['was_successful'] === 1 ? 'cs-badge-green' : 'cs-badge-red' ?>"><?= (int)$l['was_successful'] === 1 ? 'Success' : 'Failed' ?></span></td>
                            <td><?= e($l['failure_reason'] ?? '-') ?></td>
                            <td><?= e($l['ip_address']) ?></td>
                            <td class="cs-text-xs"><?= e($l['created_at']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
            <?php render_pagination($lhPager, url('portal.php?page=admin_security'), 'lp'); ?>
        </section>

        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('file') ?> Document & Grade Access Log (Insert-Only)</h2>
            <div class="cs-table-wrap">
                <table class="cs-table">
                    <thead><tr><th>User</th><th>Document</th><th>Action</th><th>Auth</th><th>Time</th></tr></thead>
                    <tbody>
                    <?php if (empty($docLogs)): ?>
                        <tr><td colspan="5" class="cs-empty-state">No document accesses yet.</td></tr>
                    <?php else: foreach ($docLogs as $d): ?>
                        <tr>
                            <td><?= e($d['username'] ?? '-') ?></td>
                            <td><?= e($d['document_type']) ?></td>
                            <td><?= e($d['action_type']) ?></td>
                            <td><span class="cs-badge <?= (int)$d['was_authorized'] === 1 ? 'cs-badge-green' : 'cs-badge-red' ?>"><?= (int)$d['was_authorized'] === 1 ? 'Allowed' : 'Denied' ?></span></td>
                            <td class="cs-text-xs"><?= e($d['created_at']) ?></td>
                        </tr>
                    <?php endforeach; endif; ?>
                    </tbody>
                </table>
            </div>
            <?php render_pagination($dalPager, url('portal.php?page=admin_security'), 'dp'); ?>
        </section>
    </div>
    <?php
}

function render_admin_academic_page(array $user): void
{
    require_role(['system_administrator']);
    $acad = get_academic_settings();
    render_banner('Academic Settings', 'Configure active school year, semester, grading period, and evaluation window.', 'calendar');
    ?>
    <section class="cs-card">
        <p class="cs-text-muted cs-mb-sm">Current active settings: <strong>SY <?= e($acad['current_school_year']) ?> • <?= e($acad['current_semester']) ?> • Grading Period: <?= e($acad['grading_period']) ?> • Evaluation: <?= (int)$acad['evaluation_open'] === 1 ? 'Open' : 'Closed' ?></strong></p>
        <form method="post" action="<?= e(url('portal.php?page=admin_academic')) ?>" autocomplete="off">
            <?= csrf_field() ?>
            <div class="cs-grid-3">
                <div class="cs-field">
                    <label for="acad_sy">Current School Year</label>
                    <input class="cs-input" type="text" id="acad_sy" name="current_school_year" value="<?= e($acad['current_school_year']) ?>" required autocomplete="off">
                </div>
                <div class="cs-field">
                    <label for="acad_sem">Current Semester</label>
                    <select class="cs-select" id="acad_sem" name="current_semester">
                        <?php foreach (['1st Semester', '2nd Semester', 'Summer'] as $s): ?>
                            <option value="<?= e($s) ?>" <?= $acad['current_semester'] === $s ? 'selected' : '' ?>><?= e($s) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="cs-field">
                    <label for="acad_period">Grading Period</label>
                    <select class="cs-select" id="acad_period" name="grading_period">
                        <?php foreach (['Prelim', 'Midterm', 'Final', 'Closed'] as $p): ?>
                            <option value="<?= e($p) ?>" <?= $acad['grading_period'] === $p ? 'selected' : '' ?>><?= e($p) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
            </div>
            <div class="cs-field">
                <label><input type="checkbox" name="evaluation_open" value="1" <?= (int)$acad['evaluation_open'] === 1 ? 'checked' : '' ?>> Faculty Evaluation Open for Students</label>
            </div>
            <button type="submit" class="cs-btn"><?= icon('check') ?> Save Academic Settings</button>
        </form>
    </section>
    <?php
}

function render_admin_appearance_page(array $user): void
{
    require_role(['system_administrator']);
    $theme = get_appearance_settings();
    render_banner('Appearance Settings', 'Customize logos, background images, theme colors, and school texts with zero code edits.', 'palette');
    ?>
    <form method="post" action="<?= e(url('portal.php?page=admin_appearance')) ?>" enctype="multipart/form-data" autocomplete="off">
        <?= csrf_field() ?>
        <input type="hidden" name="app_action" value="save">

        <div class="cs-grid-2 cs-mb-md">
            <section class="cs-card">
                <h2 class="cs-card-title"><?= icon('upload') ?> Logos & Background Images (PNG/JPG/WEBP ≤ 2 MB)</h2>
                <?php
                $zones = [
                    'school_logo' => ['label' => 'School Logo', 'current' => $theme['school_logo_path']],
                    'college_logo' => ['label' => 'College / CCS Logo', 'current' => $theme['college_logo_path']],
                    'login_bg' => ['label' => 'Login Background Image', 'current' => $theme['login_bg_path']],
                    'banner_bg' => ['label' => 'Portal Banner Background', 'current' => $theme['banner_bg_path']],
                ];
                foreach ($zones as $name => $z): ?>
                    <div class="cs-field">
                        <label><?= e($z['label']) ?></label>
                        <div class="cs-dropzone" data-dropzone>
                            <div class="cs-text-sm"><?= icon('upload') ?> Drag & drop image here or click to choose</div>
                            <input class="cs-hidden" type="file" name="<?= e($name) ?>" accept=".png,.jpg,.jpeg,.webp">
                            <img class="cs-preview-img <?= empty($z['current']) ? 'cs-hidden' : '' ?>" data-preview-img
                                 src="<?= !empty($z['current']) ? e(url((string)$z['current'])) : '' ?>" alt="<?= e($z['label']) ?>">
                        </div>
                    </div>
                <?php endforeach; ?>
            </section>

            <section class="cs-card">
                <h2 class="cs-card-title"><?= icon('palette') ?> Theme Colors & School Texts</h2>
                <div class="cs-grid-2">
                    <div class="cs-field"><label for="col_primary">Primary Color</label><input class="cs-input" type="color" id="col_primary" name="primary_color" value="<?= e($theme['primary_color']) ?>"></div>
                    <div class="cs-field"><label for="col_sidebar">Sidebar Color</label><input class="cs-input" type="color" id="col_sidebar" name="sidebar_color" value="<?= e($theme['sidebar_color']) ?>"></div>
                    <div class="cs-field"><label for="col_button">Button Color</label><input class="cs-input" type="color" id="col_button" name="button_color" value="<?= e($theme['button_color']) ?>"></div>
                    <div class="cs-field"><label for="col_bg">Background Color</label><input class="cs-input" type="color" id="col_bg" name="background_color" value="<?= e($theme['background_color']) ?>"></div>
                </div>
                <div class="cs-field"><label for="app_school_name">School Name</label><input class="cs-input" type="text" id="app_school_name" name="school_name" value="<?= e($theme['school_name']) ?>" required></div>
                <div class="cs-field"><label for="app_portal_title">Portal Title</label><input class="cs-input" type="text" id="app_portal_title" name="portal_title" value="<?= e($theme['portal_title']) ?>" required></div>
                <div class="cs-field"><label for="app_welcome_title">Welcome Banner Title</label><input class="cs-input" type="text" id="app_welcome_title" name="welcome_title" value="<?= e($theme['welcome_title']) ?>" required></div>
                <div class="cs-field"><label for="app_welcome_sub">Welcome Banner Subtitle</label><input class="cs-input" type="text" id="app_welcome_sub" name="welcome_subtitle" value="<?= e($theme['welcome_subtitle']) ?>" required></div>
                <div class="cs-field"><label for="app_vision">Vision</label><textarea class="cs-textarea" id="app_vision" name="vision_text" rows="2" required><?= e($theme['vision_text']) ?></textarea></div>
                <div class="cs-field"><label for="app_mission">Mission</label><textarea class="cs-textarea" id="app_mission" name="mission_text" rows="2" required><?= e($theme['mission_text']) ?></textarea></div>
                <div class="cs-field"><label for="app_objectives">Objectives</label><textarea class="cs-textarea" id="app_objectives" name="objectives_text" rows="2" required><?= e($theme['objectives_text']) ?></textarea></div>
            </section>
        </div>

        <div class="cs-flex-gap">
            <button type="submit" class="cs-btn"><?= icon('check') ?> Save Appearance Settings</button>
        </div>
    </form>

    <form method="post" action="<?= e(url('portal.php?page=admin_appearance')) ?>" class="cs-mt-sm" data-confirm="Reset all colors, texts, and uploaded images back to default?">
        <?= csrf_field() ?>
        <input type="hidden" name="app_action" value="reset_default">
        <button type="submit" class="cs-btn cs-btn-secondary"><?= icon('refresh') ?> Reset to Default</button>
    </form>
    <?php
}

function render_admin_backup_page(array $user): void
{
    require_role(['system_administrator']);
    render_banner('Reports & Database Backup', 'Export an offline SQL backup and review restore instructions.', 'database');
    ?>
    <div class="cs-grid-2">
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('download') ?> Export Database Backup</h2>
            <p class="cs-text-sm">Exports all tables and rows from <code><?= e(DB_NAME) ?></code> into a timestamped <code>.sql</code> file and stores an offline copy inside <code>C:/xampp/campusshield_storage/backups/</code>.</p>
            <form method="post" action="<?= e(url('portal.php?page=admin_backup')) ?>" data-no-loading="true">
                <?= csrf_field() ?>
                <input type="hidden" name="backup_action" value="export_sql">
                <button type="submit" class="cs-btn"><?= icon('download') ?> Export SQL Backup</button>
            </form>
        </section>

        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('info') ?> How to Restore a Backup</h2>
            <ol class="cs-text-sm">
                <li>Open <strong>XAMPP Control Panel</strong> and ensure <strong>MySQL</strong> is running.</li>
                <li>Option A (phpMyAdmin): Open <code>http://localhost/phpmyadmin/</code>, select the <code>campusshield</code> database, go to <strong>Import</strong>, choose the exported <code>.sql</code> file, and click <strong>Import</strong>.</li>
                <li>Option B (CLI): Run <code>C:\xampp\mysql\bin\mysql.exe -u root campusshield &lt; campusshield_backup_YYYYMMDD_HHMMSS.sql</code>.</li>
                <li>After restoring, open <strong>Security & Audit</strong> and click <strong>Verify Log</strong> to confirm the grade audit HMAC chain is intact.</li>
            </ol>
        </section>
    </div>
    <?php
}
