<?php
declare(strict_types=1);

/**
 * System Administrator Portal Pages:
 * - Dashboard
 * - User Management (search/filter/pagination, pending signups, reset requests, create user, activate/deactivate)
 * - Security & Audit Logs (login history, incidents, document access, chained HMAC grade audit + Verify Log)
 * - Academic Settings (SY, semester, grading period, evaluation toggle)
 * - Appearance Settings (drag-and-drop PNG/JPG/WEBP <=2MB, colors, texts, reset to default)
 * - Reports & Backup (SQL backup export outside htdocs + download)
 */

function handle_admin_post(array $user, string $page): bool
{
    if ($user['role'] !== 'system_administrator') {
        return false;
    }
    $pdo = db();
    $action = (string)($_POST['action'] ?? '');

    if ($page === 'admin_users') {
        if ($action === 'create_user') {
            $username = trim((string)($_POST['username'] ?? ''));
            $email = trim((string)($_POST['email'] ?? ''));
            $idNumber = trim((string)($_POST['id_number'] ?? ''));
            $firstName = trim((string)($_POST['first_name'] ?? ''));
            $surname = trim((string)($_POST['surname'] ?? ''));
            $role = (string)($_POST['role'] ?? 'student');
            $department = trim((string)($_POST['department'] ?? 'CCS'));

            $allowedRoles = ['system_administrator', 'registrar', 'department_head', 'instructor', 'student'];
            if (!in_array($role, $allowedRoles, true) || $username === '' || $email === '' || $idNumber === '' || $firstName === '' || $surname === '') {
                set_flash('error', 'All user creation fields and a valid role are required.');
                redirect(url('portal.php?page=admin_users'));
            }
            if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
                set_flash('error', 'Invalid email address.');
                redirect(url('portal.php?page=admin_users'));
            }
            $chk = $pdo->prepare('SELECT id FROM users WHERE username = ? OR email = ? OR id_number = ? LIMIT 1');
            $chk->execute([$username, $email, $idNumber]);
            if ($chk->fetch()) {
                set_flash('error', 'Username, email, or ID number already exists.');
                redirect(url('portal.php?page=admin_users'));
            }

            $tempPw = generate_temp_password(14);
            $tempGradePw = $role === 'student' ? generate_temp_password(14) : null;
            $fullName = $firstName . ' ' . $surname;

            $pdo->beginTransaction();
            try {
                $ins = $pdo->prepare('
                    INSERT INTO users
                    (username, email, id_number, surname, first_name, full_name, password_hash, grade_password_hash, role, department, is_active, is_pending, must_change_password, must_change_grade_password)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, 1, ?)
                ');
                $ins->execute([
                    $username,
                    $email,
                    $idNumber,
                    $surname,
                    $firstName,
                    $fullName,
                    password_hash($tempPw, PASSWORD_DEFAULT),
                    $tempGradePw !== null ? password_hash($tempGradePw, PASSWORD_DEFAULT) : null,
                    $role,
                    $department,
                    $role === 'student' ? 1 : 0,
                ]);
                $newUid = (int)$pdo->lastInsertId();

                if ($role === 'student') {
                    $pdo->prepare('INSERT INTO students (user_id, student_number, program, year_level, section_name, enrollment_status) VALUES (?, ?, "BSIT", 1, "CCS-1A", "Enlisted")')
                        ->execute([$newUid, $idNumber]);
                }
                $pdo->commit();
            } catch (Throwable $e) {
                $pdo->rollBack();
                throw $e;
            }

            log_security_incident((int)$user['id'], 'admin_created_user', 'low', "Admin created user '{$username}' with role '{$role}'.");
            $_SESSION['_one_time_secret'] = [
                'label' => "Temporary credentials for {$username} ({$role}) — shown ONCE only:",
                'login_pw' => $tempPw,
                'grade_pw' => $tempGradePw,
            ];
            set_flash('success', "Account '{$username}' created. Copy the one-time temporary password shown below.");
            redirect(url('portal.php?page=admin_users'));
        }

        if ($action === 'approve_signup') {
            $targetId = (int)($_POST['target_user_id'] ?? 0);
            $role = (string)($_POST['assign_role'] ?? 'student');
            $allowedRoles = ['system_administrator', 'registrar', 'department_head', 'instructor', 'student'];
            if (!in_array($role, $allowedRoles, true)) {
                set_flash('error', 'Invalid role selection.');
                redirect(url('portal.php?page=admin_users'));
            }
            $uStmt = $pdo->prepare('SELECT * FROM users WHERE id = ? AND is_pending = 1 LIMIT 1');
            $uStmt->execute([$targetId]);
            $target = $uStmt->fetch();
            if (!$target) {
                set_flash('error', 'Pending registration request not found.');
                redirect(url('portal.php?page=admin_users'));
            }

            $tempGradePw = $role === 'student' ? generate_temp_password(14) : null;
            $pdo->beginTransaction();
            try {
                $pdo->prepare('UPDATE users SET role = ?, is_active = 1, is_pending = 0, grade_password_hash = COALESCE(grade_password_hash, ?), must_change_grade_password = ? WHERE id = ?')
                    ->execute([$role, $tempGradePw !== null ? password_hash($tempGradePw, PASSWORD_DEFAULT) : null, $role === 'student' ? 1 : 0, $targetId]);
                if ($role === 'student') {
                    $chkSt = $pdo->prepare('SELECT id FROM students WHERE user_id = ? LIMIT 1');
                    $chkSt->execute([$targetId]);
                    if (!$chkSt->fetch()) {
                        $pdo->prepare('INSERT INTO students (user_id, student_number, program, year_level, section_name, enrollment_status) VALUES (?, ?, "BSIT", 1, "CCS-1A", "Enlisted")')
                            ->execute([$targetId, $target['id_number']]);
                    }
                }
                $pdo->commit();
            } catch (Throwable $e) {
                $pdo->rollBack();
                throw $e;
            }

            log_security_incident((int)$user['id'], 'signup_approved', 'low', "Admin approved '{$target['username']}' as {$role}.");
            if ($tempGradePw !== null) {
                $_SESSION['_one_time_secret'] = [
                    'label' => "Initial one-time grade password for approved student {$target['username']} (shown ONCE):",
                    'login_pw' => '(Uses password set during sign-up)',
                    'grade_pw' => $tempGradePw,
                ];
            }
            set_flash('success', "Approved and activated '{$target['username']}' as " . role_label($role) . '.');
            redirect(url('portal.php?page=admin_users'));
        }

        if ($action === 'toggle_active') {
            $targetId = (int)($_POST['target_user_id'] ?? 0);
            if ($targetId === (int)$user['id']) {
                set_flash('error', 'You cannot deactivate your own currently logged-in administrator account.');
                redirect(url('portal.php?page=admin_users'));
            }
            $uStmt = $pdo->prepare('SELECT id, username, is_active FROM users WHERE id = ? LIMIT 1');
            $uStmt->execute([$targetId]);
            $target = $uStmt->fetch();
            if ($target) {
                $newState = (int)$target['is_active'] === 1 ? 0 : 1;
                $pdo->prepare('UPDATE users SET is_active = ? WHERE id = ?')->execute([$newState, $targetId]);
                log_security_incident((int)$user['id'], $newState ? 'account_activated' : 'account_deactivated', 'medium', "Admin changed active status of '{$target['username']}' to {$newState}.");
                set_flash('success', "Account '{$target['username']}' " . ($newState ? 'activated' : 'deactivated') . '.');
            }
            redirect(url('portal.php?page=admin_users'));
        }

        if ($action === 'change_role') {
            $targetId = (int)($_POST['target_user_id'] ?? 0);
            $newRole = (string)($_POST['new_role'] ?? '');
            $allowedRoles = ['system_administrator', 'registrar', 'department_head', 'instructor', 'student'];
            if ($targetId === (int)$user['id']) {
                set_flash('error', 'Cannot change your own role while signed in.');
                redirect(url('portal.php?page=admin_users'));
            }
            if (in_array($newRole, $allowedRoles, true)) {
                $pdo->prepare('UPDATE users SET role = ? WHERE id = ?')->execute([$newRole, $targetId]);
                log_security_incident((int)$user['id'], 'role_changed', 'medium', "Admin changed role of user #{$targetId} to {$newRole}.");
                set_flash('success', 'User role updated.');
            }
            redirect(url('portal.php?page=admin_users'));
        }

        if ($action === 'approve_reset') {
            $reqId = (int)($_POST['request_id'] ?? 0);
            $rStmt = $pdo->prepare('SELECT * FROM password_reset_requests WHERE id = ? AND status = "pending" LIMIT 1');
            $rStmt->execute([$reqId]);
            $req = $rStmt->fetch();
            if (!$req || !$req['user_id']) {
                $pdo->prepare('UPDATE password_reset_requests SET status = "rejected", handled_by = ?, handled_at = NOW() WHERE id = ?')
                    ->execute([(int)$user['id'], $reqId]);
                set_flash('warning', 'Reset request rejected (no matching user account).');
                redirect(url('portal.php?page=admin_users'));
            }
            $tempPw = generate_temp_password(14);
            $pdo->beginTransaction();
            try {
                $pdo->prepare('UPDATE users SET password_hash = ?, must_change_password = 1, failed_login_attempts = 0, locked_until = NULL WHERE id = ?')
                    ->execute([password_hash($tempPw, PASSWORD_DEFAULT), (int)$req['user_id']]);
                $pdo->prepare('UPDATE password_reset_requests SET status = "approved", handled_by = ?, handled_at = NOW() WHERE id = ?')
                    ->execute([(int)$user['id'], $reqId]);
                $pdo->commit();
            } catch (Throwable $e) {
                $pdo->rollBack();
                throw $e;
            }
            log_security_incident((int)$user['id'], 'password_reset_issued', 'medium', "Admin issued one-time temporary password for user #{$req['user_id']}.");
            $_SESSION['_one_time_secret'] = [
                'label' => "One-time temporary password for reset request '{$req['requested_username']}' (shown ONCE):",
                'login_pw' => $tempPw,
                'grade_pw' => null,
            ];
            set_flash('success', 'Temporary password issued. Share it securely with the verified user.');
            redirect(url('portal.php?page=admin_users'));
        }

        if ($action === 'reject_reset') {
            $reqId = (int)($_POST['request_id'] ?? 0);
            $pdo->prepare('UPDATE password_reset_requests SET status = "rejected", handled_by = ?, handled_at = NOW() WHERE id = ?')
                ->execute([(int)$user['id'], $reqId]);
            set_flash('success', 'Password reset request marked rejected.');
            redirect(url('portal.php?page=admin_users'));
        }
    }

    if ($page === 'admin_security') {
        if ($action === 'verify_audit_log') {
            $res = verify_grade_audit_chain($pdo);
            if ($res['ok']) {
                set_flash('success', $res['message']);
            } else {
                log_security_incident((int)$user['id'], 'grade_audit_tamper_detected', 'critical', $res['message']);
                set_flash('error', 'INTEGRITY ALERT: ' . $res['message']);
            }
            redirect(url('portal.php?page=admin_security&tab=grade_audit'));
        }
        if ($action === 'resolve_incident') {
            $incId = (int)($_POST['incident_id'] ?? 0);
            $pdo->prepare('UPDATE security_incidents SET is_resolved = 1, resolved_by = ?, resolved_at = NOW() WHERE id = ?')
                ->execute([(int)$user['id'], $incId]);
            set_flash('success', 'Security incident #' . $incId . ' marked resolved.');
            redirect(url('portal.php?page=admin_security&tab=incidents'));
        }
    }

    if ($page === 'admin_academic' && $action === 'save_academic') {
        $sy = trim((string)($_POST['current_school_year'] ?? '2026-2027'));
        $sem = trim((string)($_POST['current_semester'] ?? '1st Semester'));
        $period = (string)($_POST['grading_period'] ?? 'Final');
        $evalOpen = isset($_POST['evaluation_open']) ? 1 : 0;
        if (!in_array($period, ['Prelim', 'Midterm', 'Final', 'Closed'], true)) {
            $period = 'Final';
        }
        $pdo->prepare('UPDATE academic_settings SET current_school_year = ?, current_semester = ?, grading_period = ?, evaluation_open = ?, updated_by = ? WHERE id = 1')
            ->execute([substr($sy, 0, 20), substr($sem, 0, 30), $period, $evalOpen, (int)$user['id']]);
        log_security_incident((int)$user['id'], 'academic_settings_updated', 'low', "Updated SY={$sy}, Sem={$sem}, Period={$period}, EvalOpen={$evalOpen}.");
        set_flash('success', 'Academic period settings updated.');
        redirect(url('portal.php?page=admin_academic'));
    }

    if ($page === 'admin_appearance') {
        if ($action === 'reset_appearance') {
            $pdo->prepare('
                UPDATE appearance_settings SET
                school_name = "St. Louis Anne Colleges of San Pedro, Laguna",
                portal_title = "CampusShield Academic Portal",
                vision_text = "Placeholder Vision: A premier learning institution in San Pedro, Laguna committed to academic excellence, ethical leadership, and secure digital stewardship.",
                mission_text = "Placeholder Mission: To deliver quality, accessible, and values-centered education while safeguarding institutional integrity and student records.",
                objectives_text = "Placeholder Objectives: Foster critical thinking, uphold data privacy under RA 10173, and equip learners with industry-ready competencies.",
                welcome_title = "Welcome to St. Louis Anne Colleges of San Pedro, Laguna",
                welcome_subtitle = "Your central hub for managing your academic journey",
                primary_color = "#2563EB",
                sidebar_color = "#1E293B",
                button_color = "#1D4ED8",
                background_color = "#F4F7FB",
                school_logo_path = NULL,
                college_logo_path = NULL,
                login_bg_path = NULL,
                banner_bg_path = NULL,
                updated_by = ?
                WHERE id = 1
            ')->execute([(int)$user['id']]);
            log_security_incident((int)$user['id'], 'appearance_reset', 'low', 'Administrator reset portal appearance settings to defaults.');
            set_flash('success', 'Appearance settings reset to default soft theme.');
            redirect(url('portal.php?page=admin_appearance'));
        }

        if ($action === 'save_appearance') {
            $cur = get_appearance_settings();
            $fields = [
                'school_logo' => 'school_logo_path',
                'college_logo' => 'college_logo_path',
                'login_bg' => 'login_bg_path',
                'banner_bg' => 'banner_bg_path',
            ];
            $paths = [
                'school_logo_path' => $cur['school_logo_path'],
                'college_logo_path' => $cur['college_logo_path'],
                'login_bg_path' => $cur['login_bg_path'],
                'banner_bg_path' => $cur['banner_bg_path'],
            ];
            foreach ($fields as $inputName => $colName) {
                if (!empty($_FILES[$inputName])) {
                    $up = handle_secure_image_upload($_FILES[$inputName], $inputName);
                    if ($up['ok']) {
                        $paths[$colName] = $up['path'];
                    } elseif (!$up['skip']) {
                        set_flash('error', $inputName . ': ' . $up['error']);
                        redirect(url('portal.php?page=admin_appearance'));
                    }
                }
            }

            $schoolName = trim((string)($_POST['school_name'] ?? '')) ?: $cur['school_name'];
            $portalTitle = trim((string)($_POST['portal_title'] ?? '')) ?: $cur['portal_title'];
            $vision = trim((string)($_POST['vision_text'] ?? '')) ?: $cur['vision_text'];
            $mission = trim((string)($_POST['mission_text'] ?? '')) ?: $cur['mission_text'];
            $objectives = trim((string)($_POST['objectives_text'] ?? '')) ?: $cur['objectives_text'];
            $welcomeTitle = trim((string)($_POST['welcome_title'] ?? '')) ?: $cur['welcome_title'];
            $welcomeSub = trim((string)($_POST['welcome_subtitle'] ?? '')) ?: $cur['welcome_subtitle'];

            $primary = sanitize_hex_color((string)($_POST['primary_color'] ?? ''), '#2563EB');
            $sidebar = sanitize_hex_color((string)($_POST['sidebar_color'] ?? ''), '#1E293B');
            $button = sanitize_hex_color((string)($_POST['button_color'] ?? ''), '#1D4ED8');
            $bg = sanitize_hex_color((string)($_POST['background_color'] ?? ''), '#F4F7FB');

            $pdo->prepare('
                UPDATE appearance_settings SET
                school_name = ?, portal_title = ?, vision_text = ?, mission_text = ?, objectives_text = ?,
                welcome_title = ?, welcome_subtitle = ?,
                primary_color = ?, sidebar_color = ?, button_color = ?, background_color = ?,
                school_logo_path = ?, college_logo_path = ?, login_bg_path = ?, banner_bg_path = ?,
                updated_by = ?
                WHERE id = 1
            ')->execute([
                substr($schoolName, 0, 200), substr($portalTitle, 0, 150),
                $vision, $mission, $objectives,
                substr($welcomeTitle, 0, 200), substr($welcomeSub, 0, 255),
                $primary, $sidebar, $button, $bg,
                $paths['school_logo_path'], $paths['college_logo_path'], $paths['login_bg_path'], $paths['banner_bg_path'],
                (int)$user['id'],
            ]);
            log_security_incident((int)$user['id'], 'appearance_updated', 'low', 'Administrator updated portal appearance/branding settings.');
            set_flash('success', 'Appearance settings updated.');
            redirect(url('portal.php?page=admin_appearance'));
        }
    }

    if ($page === 'admin_backup' && $action === 'export_backup') {
        $tables = [
            'users', 'students', 'enrollment_history', 'subjects', 'classes',
            'enrollments', 'grades', 'grade_audit', 'login_history', 'document_access_log',
            'evaluation_submissions', 'evaluation_answers', 'security_incidents',
            'password_reset_requests', 'academic_settings', 'announcements', 'appearance_settings',
        ];
        $dump = "-- CampusShield SQL Backup\n-- Generated: " . date('Y-m-d H:i:s T') . "\n-- User: {$user['username']}\nSET FOREIGN_KEY_CHECKS = 0;\n\n";
        foreach ($tables as $tbl) {
            $createRow = $pdo->query("SHOW CREATE TABLE `{$tbl}`")->fetch();
            if ($createRow && isset($createRow['Create Table'])) {
                $dump .= "DROP TABLE IF EXISTS `{$tbl}`;\n" . $createRow['Create Table'] . ";\n\n";
            }
            $rows = $pdo->query("SELECT * FROM `{$tbl}`")->fetchAll();
            if (!empty($rows)) {
                $cols = array_map(fn($c) => "`{$c}`", array_keys($rows[0]));
                foreach ($rows as $row) {
                    $vals = [];
                    foreach ($row as $val) {
                        $vals[] = $val === null ? 'NULL' : $pdo->quote((string)$val);
                    }
                    $dump .= "INSERT INTO `{$tbl}` (" . implode(', ', $cols) . ") VALUES (" . implode(', ', $vals) . ");\n";
                }
                $dump .= "\n";
            }
        }
        $dump .= "SET FOREIGN_KEY_CHECKS = 1;\n";

        $backupDir = ensure_storage_dir('backups');
        $filename = 'campusshield_backup_' . date('Ymd_His') . '.sql';
        file_put_contents($backupDir . DIRECTORY_SEPARATOR . $filename, $dump, LOCK_EX);
        log_security_incident((int)$user['id'], 'database_backup_exported', 'low', "Admin exported database backup '{$filename}'.");

        header('Content-Type: application/sql; charset=UTF-8');
        header('Content-Disposition: attachment; filename="' . $filename . '"');
        header('Content-Length: ' . strlen($dump));
        echo $dump;
        exit;
    }

    return false;
}

function render_admin_dashboard(array $user): void
{
    $pdo = db();
    $totalUsers = (int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
    $pendingSignups = (int)$pdo->query('SELECT COUNT(*) FROM users WHERE is_pending = 1')->fetchColumn();
    $pendingResets = (int)$pdo->query('SELECT COUNT(*) FROM password_reset_requests WHERE status = "pending"')->fetchColumn();
    $openIncidents = (int)$pdo->query('SELECT COUNT(*) FROM security_incidents WHERE is_resolved = 0')->fetchColumn();

    render_banner('System Administrator Dashboard', 'Monitor account approvals, reset requests, security incidents, and audit integrity.', 'dashboard');
    ?>
    <div class="cs-grid-4" style="margin-bottom:1.25rem;">
        <div class="cs-card">
            <h3 class="cs-card-title"><?= icon('users') ?> Total Accounts</h3>
            <div style="font-size:2rem;font-weight:800;color:var(--cs-primary);"><?= $totalUsers ?></div>
        </div>
        <div class="cs-card">
            <h3 class="cs-card-title"><?= icon('user') ?> Pending Sign-ups</h3>
            <div style="font-size:2rem;font-weight:800;color:var(--cs-warning);"><?= $pendingSignups ?></div>
        </div>
        <div class="cs-card">
            <h3 class="cs-card-title"><?= icon('key') ?> Reset Requests</h3>
            <div style="font-size:2rem;font-weight:800;color:var(--cs-primary);"><?= $pendingResets ?></div>
        </div>
        <div class="cs-card">
            <h3 class="cs-card-title"><?= icon('alert') ?> Open Incidents</h3>
            <div style="font-size:2rem;font-weight:800;color:var(--cs-danger);"><?= $openIncidents ?></div>
        </div>
    </div>

    <div class="cs-grid-2">
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('shield') ?> Quick Security Actions</h2>
            <div style="display:flex;gap:0.7rem;flex-wrap:wrap;">
                <a class="cs-btn cs-btn-sm" href="<?= e(url('portal.php?page=admin_users')) ?>"><?= icon('users') ?> Manage Users &amp; Approvals</a>
                <a class="cs-btn cs-btn-sm cs-btn-secondary" href="<?= e(url('portal.php?page=admin_security&tab=grade_audit')) ?>"><?= icon('check') ?> Verify Audit Log</a>
                <a class="cs-btn cs-btn-sm cs-btn-secondary" href="<?= e(url('portal.php?page=admin_backup')) ?>"><?= icon('database') ?> Export DB Backup</a>
            </div>
        </section>
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('palette') ?> Portal Customization</h2>
            <p style="font-size:0.88rem;color:var(--cs-muted);margin-top:0;">Customize logos, banners, colors, and Welcome/Vision/Mission texts without editing code.</p>
            <a class="cs-btn cs-btn-sm" href="<?= e(url('portal.php?page=admin_appearance')) ?>"><?= icon('palette') ?> Open Appearance Settings</a>
        </section>
    </div>
    <?php
}

function render_admin_users(array $user): void
{
    $pdo = db();
    $oneTime = $_SESSION['_one_time_secret'] ?? null;
    unset($_SESSION['_one_time_secret']);

    $search = trim((string)($_GET['q'] ?? ''));
    $roleFilter = (string)($_GET['role'] ?? '');
    $pageNum = max(1, (int)($_GET['p'] ?? 1));
    $perPage = 8;
    $offset = ($pageNum - 1) * $perPage;

    $where = ' WHERE 1=1 ';
    $params = [];
    if ($search !== '') {
        $where .= ' AND (username LIKE ? OR full_name LIKE ? OR id_number LIKE ? OR email LIKE ?)';
        $like = '%' . $search . '%';
        array_push($params, $like, $like, $like, $like);
    }
    if ($roleFilter !== '') {
        $where .= ' AND role = ?';
        $params[] = $roleFilter;
    }

    $cntStmt = $pdo->prepare('SELECT COUNT(*) FROM users' . $where);
    $cntStmt->execute($params);
    $totalRows = (int)$cntStmt->fetchColumn();
    $totalPages = max(1, (int)ceil($totalRows / $perPage));

    $listStmt = $pdo->prepare('SELECT * FROM users' . $where . ' ORDER BY id ASC LIMIT ' . $perPage . ' OFFSET ' . $offset);
    $listStmt->execute($params);
    $usersList = $listStmt->fetchAll();

    $pendingSignups = $pdo->query('SELECT * FROM users WHERE is_pending = 1 ORDER BY created_at DESC')->fetchAll();
    $resetReqs = $pdo->query('SELECT * FROM password_reset_requests WHERE status = "pending" ORDER BY created_at DESC')->fetchAll();

    render_banner('User Management & Access Requests', 'Create accounts, approve pending sign-ups, process password resets, and activate/deactivate users.', 'users');

    if ($oneTime): ?>
        <div class="cs-alert cs-alert-warning" role="alert">
            <?= icon('key') ?>
            <div>
                <strong><?= e($oneTime['label']) ?></strong><br>
                Login Temporary Password: <code style="font-size:1rem;font-weight:700;"><?= e($oneTime['login_pw']) ?></code>
                <?php if (!empty($oneTime['grade_pw'])): ?>
                    <br>Grade Temporary Password: <code style="font-size:1rem;font-weight:700;"><?= e($oneTime['grade_pw']) ?></code>
                <?php endif; ?>
            </div>
        </div>
    <?php endif; ?>

    <!-- Pending Signups & Reset Requests -->
    <div class="cs-grid-2" style="margin-bottom:1.25rem;">
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('user') ?> Pending Sign-Up Approvals (<?= count($pendingSignups) ?>)</h2>
            <?php if (empty($pendingSignups)): ?>
                <p style="color:var(--cs-muted);margin:0;font-size:0.88rem;">No pending registration requests.</p>
            <?php else: ?>
                <div class="cs-table-wrap">
                    <table class="cs-table">
                        <thead><tr><th>User</th><th>ID No.</th><th>Assign Role &amp; Approve</th></tr></thead>
                        <tbody>
                            <?php foreach ($pendingSignups as $ps): ?>
                                <tr>
                                    <td><strong><?= e($ps['full_name']) ?></strong><br><span style="font-size:0.78rem;color:var(--cs-muted);"><?= e($ps['username']) ?></span></td>
                                    <td><?= e($ps['id_number']) ?></td>
                                    <td>
                                        <form method="post" action="<?= e(url('portal.php?page=admin_users')) ?>" style="display:flex;gap:6px;" autocomplete="off">
                                            <?= csrf_field() ?>
                                            <input type="hidden" name="action" value="approve_signup">
                                            <input type="hidden" name="target_user_id" value="<?= (int)$ps['id'] ?>">
                                            <select class="cs-select" name="assign_role" style="padding:0.35rem;">
                                                <option value="student">Student</option>
                                                <option value="instructor">Instructor</option>
                                                <option value="registrar">Registrar</option>
                                                <option value="department_head">Department Head</option>
                                                <option value="system_administrator">System Administrator</option>
                                            </select>
                                            <button type="submit" class="cs-btn cs-btn-sm"><?= icon('check') ?> Approve</button>
                                        </form>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </section>

        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('key') ?> Pending Password Reset Requests (<?= count($resetReqs) ?>)</h2>
            <?php if (empty($resetReqs)): ?>
                <p style="color:var(--cs-muted);margin:0;font-size:0.88rem;">No pending password reset requests.</p>
            <?php else: ?>
                <div class="cs-table-wrap">
                    <table class="cs-table">
                        <thead><tr><th>Requested</th><th>Verification Note</th><th>Action</th></tr></thead>
                        <tbody>
                            <?php foreach ($resetReqs as $rr): ?>
                                <tr>
                                    <td><strong><?= e($rr['requested_username']) ?></strong><br><span style="font-size:0.76rem;color:var(--cs-muted);"><?= e($rr['created_at']) ?></span></td>
                                    <td style="font-size:0.84rem;"><?= e($rr['contact_note']) ?></td>
                                    <td style="display:flex;gap:6px;">
                                        <form method="post" action="<?= e(url('portal.php?page=admin_users')) ?>" data-confirm="Issue a one-time temporary password for this verified request?">
                                            <?= csrf_field() ?>
                                            <input type="hidden" name="action" value="approve_reset">
                                            <input type="hidden" name="request_id" value="<?= (int)$rr['id'] ?>">
                                            <button type="submit" class="cs-btn cs-btn-sm"><?= icon('key') ?> Issue Temp Pass</button>
                                        </form>
                                        <form method="post" action="<?= e(url('portal.php?page=admin_users')) ?>">
                                            <?= csrf_field() ?>
                                            <input type="hidden" name="action" value="reject_reset">
                                            <input type="hidden" name="request_id" value="<?= (int)$rr['id'] ?>">
                                            <button type="submit" class="cs-btn cs-btn-sm cs-btn-secondary">Reject</button>
                                        </form>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </section>
    </div>

    <!-- User Directory + Create Account -->
    <section class="cs-card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:1rem;flex-wrap:wrap;margin-bottom:1rem;">
            <form method="get" action="<?= e(url('portal.php')) ?>" style="display:flex;gap:0.5rem;flex-wrap:wrap;" data-no-auto-reset="true">
                <input type="hidden" name="page" value="admin_users">
                <input class="cs-input" type="text" name="q" value="<?= e($search) ?>" placeholder="Search name, username, ID..." style="width:220px;" autocomplete="off">
                <select class="cs-select" name="role" style="width:185px;">
                    <option value="">All Roles</option>
                    <?php foreach (['system_administrator','registrar','department_head','instructor','student'] as $r): ?>
                        <option value="<?= e($r) ?>" <?= $roleFilter === $r ? 'selected' : '' ?>><?= e(role_label($r)) ?></option>
                    <?php endforeach; ?>
                </select>
                <button type="submit" class="cs-btn cs-btn-secondary cs-btn-sm"><?= icon('search') ?> Filter</button>
            </form>
            <button type="button" class="cs-btn cs-btn-sm" data-open-modal="cs-create-user-modal"><?= icon('plus') ?> Create User</button>
        </div>

        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead>
                    <tr>
                        <th>ID No.</th>
                        <th>Full Name &amp; Username</th>
                        <th>Role</th>
                        <th>Status</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($usersList as $u): ?>
                        <tr>
                            <td><?= e($u['id_number']) ?></td>
                            <td>
                                <strong><?= e($u['full_name']) ?></strong><br>
                                <span style="font-size:0.78rem;color:var(--cs-muted);"><?= e($u['username']) ?> • <?= e($u['email']) ?></span>
                            </td>
                            <td>
                                <?php if ((int)$u['id'] !== (int)$user['id']): ?>
                                <form method="post" action="<?= e(url('portal.php?page=admin_users')) ?>" style="display:flex;gap:4px;">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="action" value="change_role">
                                    <input type="hidden" name="target_user_id" value="<?= (int)$u['id'] ?>">
                                    <select class="cs-select" name="new_role" style="padding:0.3rem;font-size:0.82rem;width:auto;">
                                        <?php foreach (['system_administrator','registrar','department_head','instructor','student'] as $r): ?>
                                            <option value="<?= e($r) ?>" <?= $u['role'] === $r ? 'selected' : '' ?>><?= e(role_label($r)) ?></option>
                                        <?php endforeach; ?>
                                    </select>
                                    <button type="submit" class="cs-btn cs-btn-sm cs-btn-secondary">Set</button>
                                </form>
                                <?php else: ?>
                                    <span class="cs-badge cs-badge-blue"><?= e(role_label($u['role'])) ?></span>
                                <?php endif; ?>
                            </td>
                            <td>
                                <?php if ((int)$u['is_pending'] === 1): ?>
                                    <span class="cs-badge cs-badge-amber">Pending</span>
                                <?php elseif ((int)$u['is_active'] === 1): ?>
                                    <span class="cs-badge cs-badge-green">Active</span>
                                <?php else: ?>
                                    <span class="cs-badge cs-badge-red">Inactive</span>
                                <?php endif; ?>
                            </td>
                            <td>
                                <?php if ((int)$u['id'] !== (int)$user['id'] && (int)$u['is_pending'] === 0): ?>
                                    <form method="post" action="<?= e(url('portal.php?page=admin_users')) ?>" data-confirm="Are you sure you want to <?= (int)$u['is_active'] === 1 ? 'deactivate' : 'activate' ?> <?= e($u['username']) ?>?">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="action" value="toggle_active">
                                        <input type="hidden" name="target_user_id" value="<?= (int)$u['id'] ?>">
                                        <button type="submit" class="cs-btn cs-btn-sm <?= (int)$u['is_active'] === 1 ? 'cs-btn-danger' : 'cs-btn-secondary' ?>">
                                            <?= (int)$u['is_active'] === 1 ? 'Deactivate' : 'Activate' ?>
                                        </button>
                                    </form>
                                <?php else: ?>
                                    <span style="font-size:0.8rem;color:var(--cs-muted);">—</span>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>

        <div class="cs-pagination">
            <?php for ($i = 1; $i <= $totalPages; $i++): ?>
                <a class="cs-btn cs-btn-sm <?= $i === $pageNum ? '' : 'cs-btn-secondary' ?>"
                   href="<?= e(url('portal.php?page=admin_users&q=' . urlencode($search) . '&role=' . urlencode($roleFilter) . '&p=' . $i)) ?>">
                   <?= $i ?>
                </a>
            <?php endfor; ?>
        </div>
    </section>

    <div class="cs-modal-backdrop" id="cs-create-user-modal" role="dialog" aria-modal="true">
        <div class="cs-modal">
            <h3 class="cs-card-title"><?= icon('plus') ?> Create User (Generates One-Time Temp Password)</h3>
            <form method="post" action="<?= e(url('portal.php?page=admin_users')) ?>" autocomplete="off">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="create_user">
                <div class="cs-grid-2">
                    <div class="cs-field"><label>First Name</label><input class="cs-input" type="text" name="first_name" required autocomplete="off"></div>
                    <div class="cs-field"><label>Surname</label><input class="cs-input" type="text" name="surname" required autocomplete="off"></div>
                </div>
                <div class="cs-grid-2">
                    <div class="cs-field"><label>Username</label><input class="cs-input" type="text" name="username" required autocomplete="off"></div>
                    <div class="cs-field"><label>ID / Student No.</label><input class="cs-input" type="text" name="id_number" required autocomplete="off"></div>
                </div>
                <div class="cs-field"><label>Email</label><input class="cs-input" type="email" name="email" required autocomplete="off"></div>
                <div class="cs-grid-2">
                    <div class="cs-field">
                        <label>Role</label>
                        <select class="cs-select" name="role" required>
                            <option value="student">Student</option>
                            <option value="instructor">Instructor</option>
                            <option value="registrar">Registrar</option>
                            <option value="department_head">Department Head</option>
                            <option value="system_administrator">System Administrator</option>
                        </select>
                    </div>
                    <div class="cs-field"><label>Department</label><input class="cs-input" type="text" name="department" value="CCS" required autocomplete="off"></div>
                </div>
                <div style="display:flex;gap:0.6rem;">
                    <button type="submit" class="cs-btn"><?= icon('check') ?> Create &amp; Show Temp Password</button>
                    <button type="button" class="cs-btn cs-btn-secondary" data-close-modal>Cancel</button>
                </div>
            </form>
        </div>
    </div>
    <?php
}

function render_admin_security(array $user): void
{
    $pdo = db();
    $tab = (string)($_GET['tab'] ?? 'incidents');
    $tabs = [
        'incidents' => ['label' => 'Security Incidents', 'icon' => 'alert'],
        'login_history' => ['label' => 'Login History', 'icon' => 'clock'],
        'doc_logs' => ['label' => 'Document Access Log', 'icon' => 'file'],
        'grade_audit' => ['label' => 'Grade Audit (HMAC)', 'icon' => 'shield'],
    ];
    if (!isset($tabs[$tab])) $tab = 'incidents';

    render_banner('Security & Tamper-Evident Audit Logs', 'Inspect login attempts, incidents, document access, and verify grade audit HMAC chain.', 'shield');
    ?>
    <nav class="cs-tabs">
        <?php foreach ($tabs as $k => $info): ?>
            <a class="cs-tab-link <?= $tab === $k ? 'is-active' : '' ?>" href="<?= e(url('portal.php?page=admin_security&tab=' . $k)) ?>">
                <?= icon($info['icon']) ?> <?= e($info['label']) ?>
            </a>
        <?php endforeach; ?>
    </nav>

    <section class="cs-card">
        <?php if ($tab === 'incidents'):
            $rows = $pdo->query('SELECT si.*, u.username FROM security_incidents si LEFT JOIN users u ON u.id = si.user_id ORDER BY si.id DESC LIMIT 60')->fetchAll();
        ?>
            <h2 class="cs-card-title"><?= icon('alert') ?> Security Incidents</h2>
            <div class="cs-table-wrap">
                <table class="cs-table">
                    <thead><tr><th>Time</th><th>Severity</th><th>Type</th><th>User</th><th>Details</th><th>Status</th></tr></thead>
                    <tbody>
                        <?php foreach ($rows as $r):
                            $sevBadge = match ($r['severity']) {
                                'critical', 'high' => 'cs-badge-red',
                                'medium' => 'cs-badge-amber',
                                default => 'cs-badge-slate',
                            };
                        ?>
                            <tr>
                                <td style="font-size:0.8rem;"><?= e($r['created_at']) ?></td>
                                <td><span class="cs-badge <?= e($sevBadge) ?>"><?= e(strtoupper($r['severity'])) ?></span></td>
                                <td><code><?= e($r['incident_type']) ?></code></td>
                                <td><?= e($r['username'] ?? 'Guest') ?></td>
                                <td style="font-size:0.85rem;"><?= e($r['details']) ?></td>
                                <td>
                                    <?php if ((int)$r['is_resolved'] === 1): ?>
                                        <span class="cs-badge cs-badge-green">Resolved</span>
                                    <?php else: ?>
                                        <form method="post" action="<?= e(url('portal.php?page=admin_security&tab=incidents')) ?>">
                                            <?= csrf_field() ?>
                                            <input type="hidden" name="action" value="resolve_incident">
                                            <input type="hidden" name="incident_id" value="<?= (int)$r['id'] ?>">
                                            <button type="submit" class="cs-btn cs-btn-sm cs-btn-secondary">Resolve</button>
                                        </form>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>

        <?php elseif ($tab === 'login_history'):
            $rows = $pdo->query('SELECT * FROM login_history ORDER BY id DESC LIMIT 60')->fetchAll();
        ?>
            <h2 class="cs-card-title"><?= icon('clock') ?> Login History (Insert-Only)</h2>
            <div class="cs-table-wrap">
                <table class="cs-table">
                    <thead><tr><th>Time</th><th>Username</th><th>IP Address</th><th>Outcome</th><th>Note</th></tr></thead>
                    <tbody>
                        <?php foreach ($rows as $r): ?>
                            <tr>
                                <td style="font-size:0.8rem;"><?= e($r['created_at']) ?></td>
                                <td><strong><?= e($r['attempted_username']) ?></strong></td>
                                <td><?= e($r['ip_address']) ?></td>
                                <td><span class="cs-badge <?= (int)$r['was_successful'] ? 'cs-badge-green' : 'cs-badge-red' ?>"><?= (int)$r['was_successful'] ? 'Success' : 'Failed' ?></span></td>
                                <td style="font-size:0.84rem;"><?= e($r['failure_reason'] ?? '—') ?></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>

        <?php elseif ($tab === 'doc_logs'):
            $rows = $pdo->query('SELECT dal.*, u.username FROM document_access_log dal LEFT JOIN users u ON u.id = dal.user_id ORDER BY dal.id DESC LIMIT 60')->fetchAll();
        ?>
            <h2 class="cs-card-title"><?= icon('file') ?> Document &amp; Grade Access Log (Insert-Only)</h2>
            <div class="cs-table-wrap">
                <table class="cs-table">
                    <thead><tr><th>Time</th><th>User</th><th>Document</th><th>Action</th><th>Authorized</th><th>Details</th></tr></thead>
                    <tbody>
                        <?php foreach ($rows as $r): ?>
                            <tr>
                                <td style="font-size:0.8rem;"><?= e($r['created_at']) ?></td>
                                <td><?= e($r['username'] ?? '—') ?></td>
                                <td><?= e($r['document_type']) ?></td>
                                <td><?= e($r['action_type']) ?></td>
                                <td><span class="cs-badge <?= (int)$r['was_authorized'] ? 'cs-badge-green' : 'cs-badge-red' ?>"><?= (int)$r['was_authorized'] ? 'Yes' : 'Denied' ?></span></td>
                                <td style="font-size:0.84rem;"><?= e($r['details'] ?? '—') ?></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>

        <?php else:
            $rows = $pdo->query('
                SELECT ga.*, u.full_name AS actor_name, s.student_number, sub.code AS subject_code
                FROM grade_audit ga
                LEFT JOIN users u ON u.id = ga.changed_by
                LEFT JOIN students s ON s.id = ga.student_id
                LEFT JOIN classes c ON c.id = ga.class_id
                LEFT JOIN subjects sub ON sub.id = c.subject_id
                ORDER BY ga.id DESC LIMIT 60
            ')->fetchAll();
        ?>
            <div style="display:flex;justify-content:space-between;align-items:center;gap:1rem;flex-wrap:wrap;margin-bottom:1rem;">
                <h2 class="cs-card-title" style="margin:0;"><?= icon('shield') ?> Tamper-Evident Grade Audit Log (Chained HMAC)</h2>
                <form method="post" action="<?= e(url('portal.php?page=admin_security&tab=grade_audit')) ?>">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="verify_audit_log">
                    <button type="submit" class="cs-btn"><?= icon('check') ?> Verify log</button>
                </form>
            </div>
            <div class="cs-table-wrap">
                <table class="cs-table">
                    <thead><tr><th>#</th><th>Time</th><th>Subject / Student</th><th>Prev &rarr; New</th><th>By</th><th>Reason</th><th>HMAC (prefix)</th></tr></thead>
                    <tbody>
                        <?php foreach ($rows as $r): ?>
                            <tr>
                                <td><?= (int)$r['id'] ?></td>
                                <td style="font-size:0.8rem;"><?= e($r['changed_at']) ?></td>
                                <td><?= e($r['subject_code'] ?? '') ?> • <?= e($r['student_number'] ?? '') ?></td>
                                <td><?= $r['previous_score'] !== null ? e($r['previous_score']) : 'NULL' ?> &rarr; <strong><?= e($r['new_score']) ?></strong></td>
                                <td><?= e($r['actor_name'] ?? 'System') ?></td>
                                <td style="font-size:0.84rem;"><?= e($r['reason']) ?></td>
                                <td><code><?= e(substr((string)$r['entry_hmac'], 0, 14)) ?>...</code></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </section>
    <?php
}

function render_admin_academic(array $user): void
{
    $acad = get_academic_settings();
    render_banner('Academic Settings', 'Configure active school year, semester, grading period, and faculty evaluation availability.', 'calendar');
    ?>
    <section class="cs-card" style="max-width:560px;">
        <h2 class="cs-card-title"><?= icon('settings') ?> Current Academic Term</h2>
        <form method="post" action="<?= e(url('portal.php?page=admin_academic')) ?>" autocomplete="off">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="save_academic">
            <div class="cs-field">
                <label>Current School Year (currently: <?= e($acad['current_school_year']) ?>)</label>
                <input class="cs-input" type="text" name="current_school_year" required placeholder="<?= e($acad['current_school_year']) ?>" autocomplete="off">
            </div>
            <div class="cs-field">
                <label>Current Semester (currently: <?= e($acad['current_semester']) ?>)</label>
                <select class="cs-select" name="current_semester">
                    <option value="1st Semester" <?= $acad['current_semester'] === '1st Semester' ? 'selected' : '' ?>>1st Semester</option>
                    <option value="2nd Semester" <?= $acad['current_semester'] === '2nd Semester' ? 'selected' : '' ?>>2nd Semester</option>
                    <option value="Summer" <?= $acad['current_semester'] === 'Summer' ? 'selected' : '' ?>>Summer</option>
                </select>
            </div>
            <div class="cs-field">
                <label>Grading Period (currently: <?= e($acad['grading_period']) ?>)</label>
                <select class="cs-select" name="grading_period">
                    <?php foreach (['Prelim','Midterm','Final','Closed'] as $gp): ?>
                        <option value="<?= e($gp) ?>" <?= $acad['grading_period'] === $gp ? 'selected' : '' ?>><?= e($gp) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="cs-field">
                <label style="display:flex;align-items:center;gap:8px;cursor:pointer;">
                    <input type="checkbox" name="evaluation_open" value="1" <?= (int)$acad['evaluation_open'] === 1 ? 'checked' : '' ?>>
                    Faculty Evaluation Open
                </label>
            </div>
            <button type="submit" class="cs-btn"><?= icon('check') ?> Save Academic Settings</button>
        </form>
    </section>
    <?php
}

function render_admin_appearance(array $user): void
{
    $theme = get_appearance_settings();
    render_banner('Appearance Settings', 'Customize logos, banners, colors, and portal text without editing code (PNG/JPG/WEBP up to 2 MB).', 'palette');
    ?>
    <section class="cs-card">
        <form method="post" action="<?= e(url('portal.php?page=admin_appearance')) ?>" enctype="multipart/form-data" autocomplete="off" data-no-auto-reset="true">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="save_appearance">

            <h2 class="cs-card-title"><?= icon('upload') ?> Brand Logos &amp; Backgrounds</h2>
            <div class="cs-grid-4" style="margin-bottom:1.4rem;">
                <?php
                $uploads = [
                    'school_logo' => ['label' => 'School Logo', 'cur' => $theme['school_logo_path']],
                    'college_logo' => ['label' => 'College Logo', 'cur' => $theme['college_logo_path']],
                    'login_bg' => ['label' => 'Login Background', 'cur' => $theme['login_bg_path']],
                    'banner_bg' => ['label' => 'Banner Image', 'cur' => $theme['banner_bg_path']],
                ];
                foreach ($uploads as $name => $info): ?>
                    <div class="cs-dropzone" data-dropzone>
                        <strong><?= e($info['label']) ?></strong>
                        <p style="font-size:0.78rem;color:var(--cs-muted);margin:0.35rem 0;">Drag &amp; drop or click (PNG/JPG/WEBP ≤2MB)</p>
                        <input type="file" name="<?= e($name) ?>" accept="image/png,image/jpeg,image/webp" class="cs-hidden">
                        <?php if (!empty($info['cur']) && file_exists(__DIR__ . '/../' . $info['cur'])): ?>
                            <img class="cs-preview-img" data-preview-img src="<?= e(url($info['cur'])) ?>" alt="<?= e($info['label']) ?>">
                        <?php else: ?>
                            <img class="cs-preview-img cs-hidden" data-preview-img src="" alt="Preview">
                        <?php endif; ?>
                    </div>
                <?php endforeach; ?>
            </div>

            <h2 class="cs-card-title"><?= icon('palette') ?> Theme Colors</h2>
            <div class="cs-grid-4" style="margin-bottom:1.4rem;">
                <div class="cs-field"><label>Primary Color</label><input class="cs-input" type="color" name="primary_color" value="<?= e($theme['primary_color']) ?>"></div>
                <div class="cs-field"><label>Sidebar Color</label><input class="cs-input" type="color" name="sidebar_color" value="<?= e($theme['sidebar_color']) ?>"></div>
                <div class="cs-field"><label>Button Color</label><input class="cs-input" type="color" name="button_color" value="<?= e($theme['button_color']) ?>"></div>
                <div class="cs-field"><label>Background Color</label><input class="cs-input" type="color" name="background_color" value="<?= e($theme['background_color']) ?>"></div>
            </div>

            <h2 class="cs-card-title"><?= icon('edit') ?> School &amp; Portal Texts</h2>
            <div class="cs-grid-2">
                <div class="cs-field"><label>School Name</label><input class="cs-input" type="text" name="school_name" value="<?= e($theme['school_name']) ?>" required></div>
                <div class="cs-field"><label>Portal Title</label><input class="cs-input" type="text" name="portal_title" value="<?= e($theme['portal_title']) ?>" required></div>
                <div class="cs-field"><label>Welcome Banner Title</label><input class="cs-input" type="text" name="welcome_title" value="<?= e($theme['welcome_title']) ?>" required></div>
                <div class="cs-field"><label>Welcome Banner Subtitle</label><input class="cs-input" type="text" name="welcome_subtitle" value="<?= e($theme['welcome_subtitle']) ?>" required></div>
            </div>
            <div class="cs-grid-3">
                <div class="cs-field"><label>Vision</label><textarea class="cs-textarea" name="vision_text" rows="3" required><?= e($theme['vision_text']) ?></textarea></div>
                <div class="cs-field"><label>Mission</label><textarea class="cs-textarea" name="mission_text" rows="3" required><?= e($theme['mission_text']) ?></textarea></div>
                <div class="cs-field"><label>Objectives</label><textarea class="cs-textarea" name="objectives_text" rows="3" required><?= e($theme['objectives_text']) ?></textarea></div>
            </div>

            <div style="display:flex;gap:0.75rem;flex-wrap:wrap;margin-top:0.5rem;">
                <button type="submit" class="cs-btn"><?= icon('check') ?> Save Appearance Settings</button>
            </div>
        </form>

        <form method="post" action="<?= e(url('portal.php?page=admin_appearance')) ?>" style="margin-top:0.9rem;" data-confirm="Reset all colors, texts, and images to the default theme?">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="reset_appearance">
            <button type="submit" class="cs-btn cs-btn-secondary"><?= icon('refresh') ?> Reset to default</button>
        </form>
    </section>
    <?php
}

function render_admin_backup(array $user): void
{
    $pdo = db();
    $failedLogins = (int)$pdo->query('SELECT COUNT(*) FROM login_history WHERE was_successful = 0')->fetchColumn();
    $gradeChanges = (int)$pdo->query('SELECT COUNT(*) FROM grade_audit')->fetchColumn();
    $docAccesses = (int)$pdo->query('SELECT COUNT(*) FROM document_access_log')->fetchColumn();

    render_banner('Reports & Database Backup', 'Export an SQL backup of CampusShield tables and review system summary counts.', 'database');
    ?>
    <div class="cs-grid-2">
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('database') ?> Export Database Backup</h2>
            <p style="font-size:0.89rem;color:var(--cs-muted);">Generates a full SQL dump of all CampusShield tables, saves a timestamped copy outside <code>htdocs</code>, and downloads it securely.</p>
            <form method="post" action="<?= e(url('portal.php?page=admin_backup')) ?>" data-no-loading="true">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="export_backup">
                <button type="submit" class="cs-btn"><?= icon('download') ?> Export SQL Database Backup</button>
            </form>
        </section>

        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('clipboard') ?> Security Activity Summary</h2>
            <ul style="list-style:none;padding:0;display:grid;gap:0.55rem;font-size:0.92rem;">
                <li><strong>Total Failed Login Attempts Logged:</strong> <?= $failedLogins ?></li>
                <li><strong>Total Grade Audit Entries (HMAC-Chained):</strong> <?= $gradeChanges ?></li>
                <li><strong>Total Document Access Log Entries:</strong> <?= $docAccesses ?></li>
            </ul>
        </section>
    </div>
    <?php
}
