<?php
declare(strict_types=1);

/**
 * Registrar Portal Pages:
 * - registrar_dashboard
 * - registrar_students (search/filter/pagination, edit student academic/clearance/encrypted contact, cannot edit admin)
 * - registrar_enrollment (subjects, classes, student enrollments)
 * - registrar_grades (view grades + reset student grade password only)
 * - registrar_reports (summary & clearance holds)
 */

function handle_registrar_students_post(array $user): void
{
    require_role(['registrar']);
    $pdo = db();
    $regId = (int)$user['id'];
    $action = (string)($_POST['reg_action'] ?? 'update_student');

    $targetUserId = (int)($_POST['target_user_id'] ?? 0);
    $uStmt = $pdo->prepare('SELECT u.*, s.id AS stu_id FROM users u LEFT JOIN students s ON s.user_id = u.id WHERE u.id = ? LIMIT 1');
    $uStmt->execute([$targetUserId]);
    $target = $uStmt->fetch();

    // Strict guard: Registrar cannot modify System Administrator or non-student accounts
    if (!$target || $target['role'] !== 'student' || empty($target['stu_id'])) {
        log_security_incident($regId, 'registrar_unauthorized_target', 'high', "Registrar '{$user['username']}' attempted to modify non-student/admin account user_id={$targetUserId}.");
        set_flash('error', 'Access denied: Registrar can only manage student records.');
        redirect(url('portal.php?page=registrar_students'));
    }

    if ($action === 'toggle_student_active') {
        $newState = ((int)$target['is_active'] === 1) ? 0 : 1;
        $pdo->prepare('UPDATE users SET is_active = ? WHERE id = ? AND role = "student"')->execute([$newState, $targetUserId]);
        log_security_incident($regId, 'registrar_student_status', 'medium', "Registrar set active={$newState} for student '{$target['username']}'.");
        set_flash('success', "Student account '{$target['username']}' updated.");
        redirect(url('portal.php?page=registrar_students'));
    }

    if ($action === 'update_student') {
        $program = trim((string)($_POST['program'] ?? 'BSIT'));
        $yearLevel = max(1, min(5, (int)($_POST['year_level'] ?? 3)));
        $section = trim((string)($_POST['section_name'] ?? 'CCS-3A'));
        $enrollStatus = trim((string)($_POST['enrollment_status'] ?? 'Enrolled'));
        $cReg = trim((string)($_POST['clearance_registrar'] ?? 'Cleared'));
        $cLib = trim((string)($_POST['clearance_library'] ?? 'Cleared'));
        $cAcc = trim((string)($_POST['clearance_accounting'] ?? 'Cleared'));
        $cCcs = trim((string)($_POST['clearance_ccs'] ?? 'Cleared'));
        $phone = trim((string)($_POST['phone'] ?? ''));
        $address = trim((string)($_POST['address'] ?? ''));

        $validEnroll = ['Enrolled', 'Enlisted', 'Pending', 'On Leave', 'Graduated'];
        $validClear = ['Cleared', 'Pending', 'Hold'];
        if (!in_array($enrollStatus, $validEnroll, true)
            || !in_array($cReg, $validClear, true)
            || !in_array($cLib, $validClear, true)
            || !in_array($cAcc, $validClear, true)
            || !in_array($cCcs, $validClear, true)) {
            set_flash('error', 'Invalid status or clearance selection.');
            redirect(url('portal.php?page=registrar_students&edit=' . $targetUserId));
        }

        $sql = 'UPDATE students SET program = ?, year_level = ?, section_name = ?, enrollment_status = ?, clearance_registrar = ?, clearance_library = ?, clearance_accounting = ?, clearance_ccs = ?';
        $params = [substr($program, 0, 30), $yearLevel, substr($section, 0, 30), $enrollStatus, $cReg, $cLib, $cAcc, $cCcs];

        if ($phone !== '') {
            $sql .= ', phone_encrypted = ?';
            $params[] = encrypt_field($phone);
        }
        if ($address !== '') {
            $sql .= ', address_encrypted = ?';
            $params[] = encrypt_field($address);
        }
        $sql .= ' WHERE id = ?';
        $params[] = (int)$target['stu_id'];

        $pdo->prepare($sql)->execute($params);
        log_security_incident($regId, 'registrar_updated_student', 'low', "Registrar updated record for student '{$target['username']}'.");
        set_flash('success', "Student record for '{$target['full_name']}' updated.");
        redirect(url('portal.php?page=registrar_students'));
    }
}

function handle_registrar_enrollment_post(array $user): void
{
    require_role(['registrar']);
    $pdo = db();
    $regId = (int)$user['id'];
    $action = (string)($_POST['enr_action'] ?? '');

    if ($action === 'add_subject') {
        $code = trim((string)($_POST['code'] ?? ''));
        $title = trim((string)($_POST['title'] ?? ''));
        $units = max(1, min(6, (int)($_POST['units'] ?? 3)));
        if ($code === '' || $title === '') {
            set_flash('error', 'Subject code and title are required.');
            redirect(url('portal.php?page=registrar_enrollment'));
        }
        $chk = $pdo->prepare('SELECT id FROM subjects WHERE code = ? LIMIT 1');
        $chk->execute([$code]);
        if ($chk->fetch()) {
            set_flash('error', 'Subject code already exists.');
            redirect(url('portal.php?page=registrar_enrollment'));
        }
        $pdo->prepare('INSERT INTO subjects (code, title, units, department) VALUES (?, ?, ?, "CCS")')->execute([substr($code, 0, 25), substr($title, 0, 160), $units]);
        set_flash('success', "Subject '{$code}' added.");
        redirect(url('portal.php?page=registrar_enrollment'));
    }

    if ($action === 'enroll_student') {
        $studentId = (int)($_POST['student_id'] ?? 0);
        $classId = (int)($_POST['class_id'] ?? 0);
        if ($studentId <= 0 || $classId <= 0) {
            set_flash('error', 'Select both student and class.');
            redirect(url('portal.php?page=registrar_enrollment'));
        }
        $chk = $pdo->prepare('SELECT id FROM enrollments WHERE student_id = ? AND class_id = ? LIMIT 1');
        $chk->execute([$studentId, $classId]);
        if ($chk->fetch()) {
            $pdo->prepare('UPDATE enrollments SET status = "enrolled" WHERE student_id = ? AND class_id = ?')->execute([$studentId, $classId]);
        } else {
            $pdo->prepare('INSERT INTO enrollments (student_id, class_id, status) VALUES (?, ?, "enrolled")')->execute([$studentId, $classId]);
        }
        log_security_incident($regId, 'registrar_enrollment_updated', 'low', "Registrar enrolled student_id={$studentId} into class_id={$classId}.");
        set_flash('success', 'Student enrollment updated.');
        redirect(url('portal.php?page=registrar_enrollment'));
    }
}

function handle_registrar_grades_post(array $user): void
{
    require_role(['registrar']);
    $pdo = db();
    $regId = (int)$user['id'];
    if ((string)($_POST['reg_grade_action'] ?? '') !== 'reset_grade_pw') {
        redirect(url('portal.php?page=registrar_grades'));
    }

    $targetUserId = (int)($_POST['target_user_id'] ?? 0);
    $stmt = $pdo->prepare('SELECT id, username, full_name, role FROM users WHERE id = ? LIMIT 1');
    $stmt->execute([$targetUserId]);
    $target = $stmt->fetch();

    if (!$target || $target['role'] !== 'student') {
        log_security_incident($regId, 'registrar_unauthorized_pw_reset', 'high', "Registrar attempted grade password reset on non-student user_id={$targetUserId}.");
        set_flash('error', 'Access denied: Registrar can only reset student grade passwords.');
        redirect(url('portal.php?page=registrar_grades'));
    }

    $tempGradePw = generate_temp_password(14);
    $hash = password_hash($tempGradePw, PASSWORD_DEFAULT);
    $pdo->prepare('UPDATE users SET grade_password_hash = ?, must_change_grade_password = 1, grade_failed_attempts = 0, grade_locked_until = NULL WHERE id = ?')
        ->execute([$hash, $targetUserId]);

    $_SESSION['_one_time_secret'] = [
        'label' => "One-Time Temporary Grade Password for {$target['full_name']} ({$target['username']})",
        'secret' => $tempGradePw,
    ];
    log_security_incident($regId, 'grade_password_reset_by_registrar', 'medium', "Registrar reset grade password for student '{$target['username']}'.");
    set_flash('success', "Temporary grade password generated for '{$target['full_name']}'.");
    redirect(url('portal.php?page=registrar_grades'));
}

function render_registrar_dashboard_page(array $user): void
{
    require_role(['registrar']);
    $pdo = db();
    $totalStudents = (int)$pdo->query('SELECT COUNT(*) FROM students')->fetchColumn();
    $enrolledCount = (int)$pdo->query('SELECT COUNT(*) FROM students WHERE enrollment_status = "Enrolled"')->fetchColumn();
    $clearanceHold = (int)$pdo->query('SELECT COUNT(*) FROM students WHERE clearance_registrar != "Cleared" OR clearance_library != "Cleared" OR clearance_accounting != "Cleared" OR clearance_ccs != "Cleared"')->fetchColumn();
    $totalEnrollments = (int)$pdo->query('SELECT COUNT(*) FROM enrollments WHERE status = "enrolled"')->fetchColumn();

    render_banner('Registrar Dashboard', 'Manage student records, enrollments, clearances, and student grade password resets.', 'dashboard');
    ?>
    <div class="cs-grid-4 cs-mb-md">
        <div class="cs-card"><div class="cs-stat-label">Total Students</div><div class="cs-stat-val"><?= $totalStudents ?></div></div>
        <div class="cs-card"><div class="cs-stat-label">Officially Enrolled</div><div class="cs-stat-val"><?= $enrolledCount ?></div></div>
        <div class="cs-card"><div class="cs-stat-label">Clearance Pending/Hold</div><div class="cs-stat-val"><?= $clearanceHold ?></div></div>
        <div class="cs-card"><div class="cs-stat-label">Subject Enrollments</div><div class="cs-stat-val"><?= $totalEnrollments ?></div></div>
    </div>
    <div class="cs-card">
        <h2 class="cs-card-title"><?= icon('info') ?> Registrar Security Boundary</h2>
        <p class="cs-text-sm cs-mb-0">Registrar access covers student academic records, course/enrollment management, and student grade password resets. System Administrator credentials and security configurations remain strictly separated.</p>
    </div>
    <?php
}

function render_registrar_students_page(array $user): void
{
    require_role(['registrar']);
    $pdo = db();
    render_banner('Student Records', 'Search, filter, and update student academic profiles, clearances, and encrypted contacts.', 'users');

    $editUid = (int)($_GET['edit'] ?? 0);
    if ($editUid > 0) {
        $eStmt = $pdo->prepare('SELECT u.*, s.* , u.id AS uid FROM users u INNER JOIN students s ON s.user_id = u.id WHERE u.id = ? AND u.role = "student" LIMIT 1');
        $eStmt->execute([$editUid]);
        $stu = $eStmt->fetch();
        if ($stu):
            $curPhone = decrypt_field($stu['phone_encrypted'] ?? null);
            $curAddr = decrypt_field($stu['address_encrypted'] ?? null);
            ?>
            <section class="cs-card cs-mb-md">
                <div class="cs-flex-between cs-mb-sm">
                    <h2 class="cs-card-title cs-mb-0"><?= icon('edit') ?> Edit Student: <?= e($stu['full_name']) ?> (<?= e($stu['student_number']) ?>)</h2>
                    <a class="cs-btn cs-btn-secondary cs-btn-sm" href="<?= e(url('portal.php?page=registrar_students')) ?>">Cancel</a>
                </div>
                <p class="cs-text-xs cs-text-muted">Saved Encrypted Contact: <?= $curPhone !== '' ? e($curPhone) : 'None' ?> | Saved Address: <?= $curAddr !== '' ? e($curAddr) : 'None' ?></p>
                <form method="post" action="<?= e(url('portal.php?page=registrar_students')) ?>" autocomplete="off">
                    <?= csrf_field() ?>
                    <input type="hidden" name="reg_action" value="update_student">
                    <input type="hidden" name="target_user_id" value="<?= (int)$stu['uid'] ?>">
                    <div class="cs-grid-4">
                        <div class="cs-field"><label>Program</label><input class="cs-input" type="text" name="program" value="<?= e($stu['program']) ?>" required></div>
                        <div class="cs-field"><label>Year Level</label><input class="cs-input" type="number" min="1" max="5" name="year_level" value="<?= (int)$stu['year_level'] ?>" required></div>
                        <div class="cs-field"><label>Section</label><input class="cs-input" type="text" name="section_name" value="<?= e($stu['section_name']) ?>" required></div>
                        <div class="cs-field">
                            <label>Enrollment Status</label>
                            <select class="cs-select" name="enrollment_status">
                                <?php foreach (['Enrolled','Enlisted','Pending','On Leave','Graduated'] as $st): ?>
                                    <option value="<?= e($st) ?>" <?= $stu['enrollment_status'] === $st ? 'selected' : '' ?>><?= e($st) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                    </div>
                    <div class="cs-grid-4">
                        <?php foreach ([
                            'clearance_registrar' => 'Registrar Clearance',
                            'clearance_library' => 'Library Clearance',
                            'clearance_accounting' => 'Accounting Clearance',
                            'clearance_ccs' => 'CCS Clearance',
                        ] as $col => $lbl): ?>
                            <div class="cs-field">
                                <label><?= e($lbl) ?></label>
                                <select class="cs-select" name="<?= e($col) ?>">
                                    <?php foreach (['Cleared','Pending','Hold'] as $cs): ?>
                                        <option value="<?= e($cs) ?>" <?= $stu[$col] === $cs ? 'selected' : '' ?>><?= e($cs) ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                        <?php endforeach; ?>
                    </div>
                    <div class="cs-grid-2">
                        <div class="cs-field"><label>New Contact Phone (leave blank to keep)</label><input class="cs-input" type="text" name="phone" autocomplete="off" placeholder="Enter new phone to re-encrypt"></div>
                        <div class="cs-field"><label>New Address (leave blank to keep)</label><input class="cs-input" type="text" name="address" autocomplete="off" placeholder="Enter new address to re-encrypt"></div>
                    </div>
                    <button type="submit" class="cs-btn cs-btn-sm"><?= icon('check') ?> Save Student Record</button>
                </form>
            </section>
            <?php
        endif;
    }

    $q = trim((string)($_GET['q'] ?? ''));
    $status = trim((string)($_GET['status'] ?? ''));
    $where = ['u.role = "student"'];
    $params = [];
    if ($q !== '') {
        $where[] = '(u.full_name LIKE ? OR s.student_number LIKE ? OR s.program LIKE ?)';
        $like = '%' . $q . '%';
        array_push($params, $like, $like, $like);
    }
    if ($status !== '') {
        $where[] = 's.enrollment_status = ?';
        $params[] = $status;
    }
    $whereSql = implode(' AND ', $where);
    $cntStmt = $pdo->prepare("SELECT COUNT(*) FROM users u INNER JOIN students s ON s.user_id = u.id WHERE {$whereSql}");
    $cntStmt->execute($params);
    $pager = paginate_calc((int)$cntStmt->fetchColumn(), 10);

    $stmt = $pdo->prepare("SELECT u.id AS uid, u.username, u.full_name, u.is_active, s.* FROM users u INNER JOIN students s ON s.user_id = u.id WHERE {$whereSql} ORDER BY s.student_number ASC LIMIT {$pager['per_page']} OFFSET {$pager['offset']}");
    $stmt->execute($params);
    $students = $stmt->fetchAll();
    ?>
    <section class="cs-card">
        <div class="cs-flex-between cs-mb-sm">
            <h2 class="cs-card-title cs-mb-0"><?= icon('users') ?> Student Directory (<?= $pager['total'] ?>)</h2>
            <form method="get" action="<?= e(url('portal.php')) ?>" class="cs-flex-gap" autocomplete="off">
                <input type="hidden" name="page" value="registrar_students">
                <input class="cs-input" type="text" name="q" value="<?= e($q) ?>" placeholder="Search student name or no...">
                <select class="cs-select" name="status">
                    <option value="">All Status</option>
                    <?php foreach (['Enrolled','Enlisted','Pending','On Leave','Graduated'] as $st): ?>
                        <option value="<?= e($st) ?>" <?= $status === $st ? 'selected' : '' ?>><?= e($st) ?></option>
                    <?php endforeach; ?>
                </select>
                <button type="submit" class="cs-btn cs-btn-sm"><?= icon('search') ?> Filter</button>
            </form>
        </div>

        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead><tr><th>Student No.</th><th>Name</th><th>Program / Sec</th><th>Enrollment</th><th>Account</th><th>Actions</th></tr></thead>
                <tbody>
                <?php foreach ($students as $s): ?>
                    <tr>
                        <td><?= e($s['student_number']) ?></td>
                        <td><strong><?= e($s['full_name']) ?></strong></td>
                        <td><?= e($s['program']) ?> <?= (int)$s['year_level'] ?> • <?= e($s['section_name']) ?></td>
                        <td><span class="cs-badge <?= status_badge_class((string)$s['enrollment_status']) ?>"><?= e($s['enrollment_status']) ?></span></td>
                        <td><span class="cs-badge <?= (int)$s['is_active'] === 1 ? 'cs-badge-green' : 'cs-badge-red' ?>"><?= (int)$s['is_active'] === 1 ? 'Active' : 'Inactive' ?></span></td>
                        <td>
                            <div class="cs-flex-gap">
                                <a class="cs-btn cs-btn-secondary cs-btn-sm" href="<?= e(url('portal.php?page=registrar_students&edit=' . (int)$s['uid'])) ?>"><?= icon('edit') ?> Edit</a>
                                <form method="post" action="<?= e(url('portal.php?page=registrar_students')) ?>" data-confirm="Confirm changing active status for <?= e($s['full_name']) ?>?">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="reg_action" value="toggle_student_active">
                                    <input type="hidden" name="target_user_id" value="<?= (int)$s['uid'] ?>">
                                    <button type="submit" class="cs-btn cs-btn-secondary cs-btn-sm"><?= (int)$s['is_active'] === 1 ? 'Deactivate' : 'Activate' ?></button>
                                </form>
                            </div>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php render_pagination($pager, url('portal.php?page=registrar_students&q=' . urlencode($q) . '&status=' . urlencode($status))); ?>
    </section>
    <?php
}

function render_registrar_enrollment_page(array $user): void
{
    require_role(['registrar']);
    $pdo = db();
    render_banner('Enrollment & Classes', 'Manage subjects, class offerings, and student enrollments.', 'book');

    $subjects = $pdo->query('SELECT * FROM subjects ORDER BY code ASC')->fetchAll();
    $classes = $pdo->query('SELECT c.*, sub.code, sub.title, u.full_name AS instructor_name FROM classes c INNER JOIN subjects sub ON sub.id = c.subject_id INNER JOIN users u ON u.id = c.instructor_id ORDER BY sub.code ASC')->fetchAll();
    $students = $pdo->query('SELECT s.id, s.student_number, u.full_name FROM students s INNER JOIN users u ON u.id = s.user_id ORDER BY s.student_number ASC')->fetchAll();
    ?>
    <div class="cs-grid-2 cs-mb-md">
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('plus') ?> Add Subject</h2>
            <form method="post" action="<?= e(url('portal.php?page=registrar_enrollment')) ?>" autocomplete="off" data-always-empty="true">
                <?= csrf_field() ?>
                <input type="hidden" name="enr_action" value="add_subject">
                <div class="cs-grid-2">
                    <div class="cs-field"><label>Subject Code</label><input class="cs-input" type="text" name="code" required autocomplete="off" placeholder="e.g., CS312"></div>
                    <div class="cs-field"><label>Units</label><input class="cs-input" type="number" name="units" min="1" max="6" required autocomplete="off"></div>
                </div>
                <div class="cs-field"><label>Subject Title</label><input class="cs-input" type="text" name="title" required autocomplete="off"></div>
                <button type="submit" class="cs-btn cs-btn-sm"><?= icon('check') ?> Add Subject</button>
            </form>
        </section>

        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('users') ?> Enroll Student in Class</h2>
            <form method="post" action="<?= e(url('portal.php?page=registrar_enrollment')) ?>" autocomplete="off" data-always-empty="true">
                <?= csrf_field() ?>
                <input type="hidden" name="enr_action" value="enroll_student">
                <div class="cs-field">
                    <label>Student</label>
                    <select class="cs-select" name="student_id" required>
                        <option value="">Select Student</option>
                        <?php foreach ($students as $s): ?>
                            <option value="<?= (int)$s['id'] ?>"><?= e($s['student_number'] . ' - ' . $s['full_name']) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="cs-field">
                    <label>Class</label>
                    <select class="cs-select" name="class_id" required>
                        <option value="">Select Class</option>
                        <?php foreach ($classes as $c): ?>
                            <option value="<?= (int)$c['id'] ?>"><?= e($c['code'] . ' - ' . $c['title'] . ' (' . $c['instructor_name'] . ')') ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <button type="submit" class="cs-btn cs-btn-sm"><?= icon('check') ?> Enroll Student</button>
            </form>
        </section>
    </div>

    <section class="cs-card">
        <h2 class="cs-card-title"><?= icon('book') ?> Active Subjects & Class Offerings</h2>
        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead><tr><th>Code</th><th>Subject</th><th>Section</th><th>Schedule</th><th>Room</th><th>Instructor</th></tr></thead>
                <tbody>
                <?php foreach ($classes as $c): ?>
                    <tr>
                        <td><span class="cs-badge cs-badge-blue"><?= e($c['code']) ?></span></td>
                        <td><?= e($c['title']) ?></td>
                        <td><?= e($c['section_name']) ?></td>
                        <td><?= e($c['schedule_text']) ?></td>
                        <td><?= e($c['room']) ?></td>
                        <td><?= e($c['instructor_name']) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
}

function render_registrar_grades_page(array $user): void
{
    require_role(['registrar']);
    $pdo = db();
    render_banner('Grades & Grade Password Management', 'Review official student grades and reset forgotten student grade passwords.', 'key');

    if (!empty($_SESSION['_one_time_secret']) && is_array($_SESSION['_one_time_secret'])) {
        $box = $_SESSION['_one_time_secret'];
        unset($_SESSION['_one_time_secret']);
        echo '<div class="cs-alert cs-alert-warning" data-clear-on-back="true">' . icon('key') . '<div><strong>One-Time Temporary Grade Password (Shown Once):</strong><br>'
            . e((string)$box['label']) . ': <code class="cs-mono cs-fw-bold">' . e((string)$box['secret']) . '</code></div></div>';
    }

    $students = $pdo->query('SELECT u.id AS uid, u.username, u.full_name, u.grade_locked_until, s.student_number, s.program FROM users u INNER JOIN students s ON s.user_id = u.id WHERE u.role = "student" ORDER BY s.student_number ASC')->fetchAll();
    $grades = $pdo->query('SELECT s.student_number, u.full_name, sub.code, g.prelim_score, g.midterm_score, g.final_score, g.score, g.remarks FROM grades g INNER JOIN enrollments e ON e.id = g.enrollment_id INNER JOIN students s ON s.id = e.student_id INNER JOIN users u ON u.id = s.user_id INNER JOIN classes c ON c.id = e.class_id INNER JOIN subjects sub ON sub.id = c.subject_id ORDER BY s.student_number ASC, sub.code ASC')->fetchAll();
    ?>
    <section class="cs-card cs-mb-md">
        <h2 class="cs-card-title"><?= icon('key') ?> Reset Student Grade Password</h2>
        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead><tr><th>Student No.</th><th>Name</th><th>Program</th><th>Grade Lock Status</th><th>Action</th></tr></thead>
                <tbody>
                <?php foreach ($students as $st):
                    $locked = !empty($st['grade_locked_until']) && strtotime((string)$st['grade_locked_until']) > time();
                ?>
                    <tr>
                        <td><?= e($st['student_number']) ?></td>
                        <td><?= e($st['full_name']) ?></td>
                        <td><?= e($st['program']) ?></td>
                        <td><span class="cs-badge <?= $locked ? 'cs-badge-red' : 'cs-badge-green' ?>"><?= $locked ? 'Locked' : 'Normal' ?></span></td>
                        <td>
                            <form method="post" action="<?= e(url('portal.php?page=registrar_grades')) ?>" data-confirm="Reset grade password for <?= e($st['full_name']) ?>?">
                                <?= csrf_field() ?>
                                <input type="hidden" name="reg_grade_action" value="reset_grade_pw">
                                <input type="hidden" name="target_user_id" value="<?= (int)$st['uid'] ?>">
                                <button type="submit" class="cs-btn cs-btn-sm"><?= icon('key') ?> Reset Grade Password</button>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>

    <section class="cs-card">
        <h2 class="cs-card-title"><?= icon('clipboard') ?> Official Grades Overview (Read-Only)</h2>
        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead><tr><th>Student No.</th><th>Name</th><th>Subject</th><th>Prelim</th><th>Midterm</th><th>Final</th><th>Score</th><th>Remarks</th></tr></thead>
                <tbody>
                <?php foreach ($grades as $g): ?>
                    <tr>
                        <td><?= e($g['student_number']) ?></td>
                        <td><?= e($g['full_name']) ?></td>
                        <td><span class="cs-badge cs-badge-blue"><?= e($g['code']) ?></span></td>
                        <td><?= e($g['prelim_score'] ?? '-') ?></td>
                        <td><?= e($g['midterm_score'] ?? '-') ?></td>
                        <td><?= e($g['final_score'] ?? '-') ?></td>
                        <td class="cs-fw-bold"><?= e($g['score'] ?? '-') ?></td>
                        <td><span class="cs-badge <?= status_badge_class((string)($g['remarks'] ?? 'Pending')) ?>"><?= e($g['remarks'] ?? 'Pending') ?></span></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
}

function render_registrar_reports_page(array $user): void
{
    require_role(['registrar']);
    $pdo = db();
    render_banner('Documents & Registrar Reports', 'Enrollment and clearance compliance summary across CCS students.', 'file');
    $rows = $pdo->query('SELECT s.student_number, u.full_name, s.program, s.year_level, s.section_name, s.enrollment_status, s.clearance_registrar, s.clearance_library, s.clearance_accounting, s.clearance_ccs FROM students s INNER JOIN users u ON u.id = s.user_id ORDER BY s.student_number ASC')->fetchAll();
    ?>
    <section class="cs-card">
        <h2 class="cs-card-title"><?= icon('file') ?> Student Enrollment & Clearance Master Report</h2>
        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead><tr><th>Student No.</th><th>Name</th><th>Program</th><th>Status</th><th>Registrar</th><th>Library</th><th>Accounting</th><th>CCS</th></tr></thead>
                <tbody>
                <?php foreach ($rows as $r): ?>
                    <tr>
                        <td><?= e($r['student_number']) ?></td>
                        <td><?= e($r['full_name']) ?></td>
                        <td><?= e($r['program'] . ' ' . $r['year_level'] . '-' . $r['section_name']) ?></td>
                        <td><span class="cs-badge <?= status_badge_class((string)$r['enrollment_status']) ?>"><?= e($r['enrollment_status']) ?></span></td>
                        <td><span class="cs-badge <?= status_badge_class((string)$r['clearance_registrar']) ?>"><?= e($r['clearance_registrar']) ?></span></td>
                        <td><span class="cs-badge <?= status_badge_class((string)$r['clearance_library']) ?>"><?= e($r['clearance_library']) ?></span></td>
                        <td><span class="cs-badge <?= status_badge_class((string)$r['clearance_accounting']) ?>"><?= e($r['clearance_accounting']) ?></span></td>
                        <td><span class="cs-badge <?= status_badge_class((string)$r['clearance_ccs']) ?>"><?= e($r['clearance_ccs']) ?></span></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
}
