<?php
declare(strict_types=1);

/**
 * Registrar & Department Head (Sadicon, CCS) Portal Pages
 */

function handle_registrar_post(array $user, string $page): bool
{
    if ($user['role'] !== 'registrar') {
        return false;
    }
    $pdo = db();
    $action = (string)($_POST['action'] ?? '');

    if ($page === 'registrar_students' && $action === 'update_student') {
        $studentId = (int)($_POST['student_id'] ?? 0);
        $program = trim((string)($_POST['program'] ?? 'BSIT'));
        $yearLevel = max(1, min(5, (int)($_POST['year_level'] ?? 1)));
        $section = trim((string)($_POST['section_name'] ?? 'CCS-3A'));
        $status = (string)($_POST['enrollment_status'] ?? 'Enrolled');
        $clrReg = (string)($_POST['clearance_registrar'] ?? 'Cleared');
        $clrLib = (string)($_POST['clearance_library'] ?? 'Cleared');
        $clrAcc = (string)($_POST['clearance_accounting'] ?? 'Cleared');
        $clrCcs = (string)($_POST['clearance_ccs'] ?? 'Cleared');

        $validSt = ['Enrolled', 'Enlisted', 'Pending', 'On Leave', 'Graduated'];
        $validClr = ['Cleared', 'Pending', 'Hold'];
        if (!in_array($status, $validSt, true)) $status = 'Enrolled';
        foreach ([&$clrReg, &$clrLib, &$clrAcc, &$clrCcs] as &$c) {
            if (!in_array($c, $validClr, true)) $c = 'Cleared';
        }

        $pdo->prepare('
            UPDATE students SET program = ?, year_level = ?, section_name = ?, enrollment_status = ?,
            clearance_registrar = ?, clearance_library = ?, clearance_accounting = ?, clearance_ccs = ?
            WHERE id = ?
        ')->execute([$program, $yearLevel, $section, $status, $clrReg, $clrLib, $clrAcc, $clrCcs, $studentId]);

        log_security_incident((int)$user['id'], 'registrar_updated_student', 'low', "Registrar updated student #{$studentId} status={$status}.");
        set_flash('success', 'Student academic & clearance record updated.');
        redirect(url('portal.php?page=registrar_students'));
    }

    if ($page === 'registrar_enrollment' && $action === 'enroll_student') {
        $studentId = (int)($_POST['student_id'] ?? 0);
        $classId = (int)($_POST['class_id'] ?? 0);
        $chk = $pdo->prepare('SELECT id FROM enrollments WHERE student_id = ? AND class_id = ? LIMIT 1');
        $chk->execute([$studentId, $classId]);
        if ($chk->fetch()) {
            $pdo->prepare('UPDATE enrollments SET status = "enrolled" WHERE student_id = ? AND class_id = ?')->execute([$studentId, $classId]);
        } else {
            $pdo->prepare('INSERT INTO enrollments (student_id, class_id, status) VALUES (?, ?, "enrolled")')->execute([$studentId, $classId]);
        }
        set_flash('success', 'Student enrolled in class.');
        redirect(url('portal.php?page=registrar_enrollment'));
    }

    if ($page === 'registrar_enrollment' && $action === 'withdraw_enrollment') {
        $enrId = (int)($_POST['enrollment_id'] ?? 0);
        $pdo->prepare('UPDATE enrollments SET status = "withdrawn" WHERE id = ?')->execute([$enrId]);
        set_flash('success', 'Enrollment status updated to withdrawn.');
        redirect(url('portal.php?page=registrar_enrollment'));
    }

    if ($page === 'registrar_grades' && $action === 'reset_grade_password') {
        $targetUid = (int)($_POST['target_user_id'] ?? 0);
        $uStmt = $pdo->prepare('SELECT id, username, role FROM users WHERE id = ? LIMIT 1');
        $uStmt->execute([$targetUid]);
        $target = $uStmt->fetch();

        // Registrar CANNOT change admin credentials or non-student accounts
        if (!$target || $target['role'] !== 'student') {
            log_security_incident((int)$user['id'], 'registrar_forbidden_credential_action', 'critical', "Registrar attempted credential reset on non-student user #{$targetUid}.");
            http_response_code(403);
            set_flash('error', 'Denied: Registrar can only reset student grade passwords and cannot modify administrator or staff credentials.');
            redirect(url('portal.php?page=registrar_grades'));
        }

        $tempGradePw = generate_temp_password(14);
        $pdo->prepare('UPDATE users SET grade_password_hash = ?, must_change_grade_password = 1, grade_failed_attempts = 0, grade_locked_until = NULL WHERE id = ?')
            ->execute([password_hash($tempGradePw, PASSWORD_DEFAULT), $targetUid]);

        log_security_incident((int)$user['id'], 'registrar_reset_grade_password', 'medium', "Registrar reset grade password for student '{$target['username']}'.");
        $_SESSION['_one_time_grade_pw'] = "Temporary Grade Password for {$target['username']} (shown ONCE): {$tempGradePw}";
        set_flash('success', "Grade password reset for {$target['username']}.");
        redirect(url('portal.php?page=registrar_grades'));
    }

    return false;
}

function render_registrar_dashboard(array $user): void
{
    $pdo = db();
    $studCount = (int)$pdo->query('SELECT COUNT(*) FROM students')->fetchColumn();
    $enrCount = (int)$pdo->query('SELECT COUNT(*) FROM enrollments WHERE status = "enrolled"')->fetchColumn();
    $classCount = (int)$pdo->query('SELECT COUNT(*) FROM classes')->fetchColumn();

    render_banner('Registrar Dashboard', 'Manage student academic status, enrollments, clearances, and student grade password resets.', 'dashboard');
    ?>
    <div class="cs-grid-3">
        <div class="cs-card"><h3 class="cs-card-title"><?= icon('users') ?> Enrolled Students</h3><div style="font-size:2rem;font-weight:800;color:var(--cs-primary);"><?= $studCount ?></div></div>
        <div class="cs-card"><h3 class="cs-card-title"><?= icon('book') ?> Active Class Offerings</h3><div style="font-size:2rem;font-weight:800;color:var(--cs-primary);"><?= $classCount ?></div></div>
        <div class="cs-card"><h3 class="cs-card-title"><?= icon('check') ?> Subject Enrollments</h3><div style="font-size:2rem;font-weight:800;color:var(--cs-success);"><?= $enrCount ?></div></div>
    </div>
    <?php
}

function render_registrar_students(array $user): void
{
    $pdo = db();
    $q = trim((string)($_GET['q'] ?? ''));
    $sql = 'SELECT s.*, u.full_name, u.email, u.username FROM students s JOIN users u ON u.id = s.user_id';
    $params = [];
    if ($q !== '') {
        $sql .= ' WHERE s.student_number LIKE ? OR u.full_name LIKE ? OR s.program LIKE ?';
        $like = '%' . $q . '%';
        $params = [$like, $like, $like];
    }
    $sql .= ' ORDER BY s.student_number ASC';
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    $rows = $stmt->fetchAll();

    render_banner('Student Records & Clearance', 'Update student program, year level, enrollment status, and office clearances.', 'users');
    ?>
    <section class="cs-card">
        <form method="get" action="<?= e(url('portal.php')) ?>" style="display:flex;gap:0.5rem;margin-bottom:1rem;" data-no-auto-reset="true">
            <input type="hidden" name="page" value="registrar_students">
            <input class="cs-input" type="text" name="q" value="<?= e($q) ?>" placeholder="Search student number or name..." style="max-width:280px;" autocomplete="off">
            <button type="submit" class="cs-btn cs-btn-sm cs-btn-secondary"><?= icon('search') ?> Search</button>
        </form>

        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead><tr><th>Student No.</th><th>Name</th><th>Program / Yr / Sec</th><th>Status &amp; Clearances</th></tr></thead>
                <tbody>
                    <?php foreach ($rows as $r): ?>
                        <tr>
                            <td><strong><?= e($r['student_number']) ?></strong></td>
                            <td><?= e($r['full_name']) ?><br><span style="font-size:0.78rem;color:var(--cs-muted);"><?= e($r['email']) ?></span></td>
                            <td><?= e($r['program']) ?> Yr <?= (int)$r['year_level'] ?> (<?= e($r['section_name']) ?>)</td>
                            <td>
                                <form method="post" action="<?= e(url('portal.php?page=registrar_students')) ?>" style="display:flex;gap:5px;flex-wrap:wrap;align-items:center;">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="action" value="update_student">
                                    <input type="hidden" name="student_id" value="<?= (int)$r['id'] ?>">
                                    <input class="cs-input" type="text" name="program" value="<?= e($r['program']) ?>" style="width:70px;padding:0.3rem;" title="Program">
                                    <input class="cs-input" type="number" min="1" max="5" name="year_level" value="<?= (int)$r['year_level'] ?>" style="width:52px;padding:0.3rem;" title="Year">
                                    <input class="cs-input" type="text" name="section_name" value="<?= e($r['section_name']) ?>" style="width:82px;padding:0.3rem;" title="Section">
                                    <select class="cs-select" name="enrollment_status" style="width:auto;padding:0.3rem;font-size:0.8rem;">
                                        <?php foreach (['Enrolled','Enlisted','Pending','On Leave','Graduated'] as $st): ?>
                                            <option value="<?= e($st) ?>" <?= $r['enrollment_status'] === $st ? 'selected' : '' ?>><?= e($st) ?></option>
                                        <?php endforeach; ?>
                                    </select>
                                    <?php foreach (['clearance_registrar'=>'Reg','clearance_library'=>'Lib','clearance_accounting'=>'Acc','clearance_ccs'=>'CCS'] as $col=>$lbl): ?>
                                        <select class="cs-select" name="<?= e($col) ?>" style="width:auto;padding:0.3rem;font-size:0.78rem;" title="<?= e($lbl) ?> Clearance">
                                            <?php foreach (['Cleared','Pending','Hold'] as $cv): ?>
                                                <option value="<?= e($cv) ?>" <?= $r[$col] === $cv ? 'selected' : '' ?>><?= e($lbl) ?>: <?= e($cv) ?></option>
                                            <?php endforeach; ?>
                                        </select>
                                    <?php endforeach; ?>
                                    <button type="submit" class="cs-btn cs-btn-sm">Save</button>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
}

function render_registrar_enrollment(array $user): void
{
    $pdo = db();
    $students = $pdo->query('SELECT s.id, s.student_number, u.full_name FROM students s JOIN users u ON u.id = s.user_id ORDER BY s.student_number')->fetchAll();
    $classes = $pdo->query('SELECT c.id, sub.code, sub.title, c.section_name, u.full_name AS inst FROM classes c JOIN subjects sub ON sub.id = c.subject_id JOIN users u ON u.id = c.instructor_id')->fetchAll();
    $enrollments = $pdo->query('
        SELECT e.id, e.status, s.student_number, u.full_name, sub.code, sub.title
        FROM enrollments e
        JOIN students s ON s.id = e.student_id
        JOIN users u ON u.id = s.user_id
        JOIN classes c ON c.id = e.class_id
        JOIN subjects sub ON sub.id = c.subject_id
        ORDER BY sub.code, s.student_number
    ')->fetchAll();

    render_banner('Enrollment & Class Management', 'Assign students to subjects and manage enrollment status.', 'book');
    ?>
    <section class="cs-card" style="margin-bottom:1.25rem;">
        <h2 class="cs-card-title"><?= icon('plus') ?> Enroll Student in Class</h2>
        <form method="post" action="<?= e(url('portal.php?page=registrar_enrollment')) ?>" style="display:flex;gap:0.75rem;flex-wrap:wrap;align-items:end;" autocomplete="off">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="enroll_student">
            <div class="cs-field" style="margin:0;min-width:240px;">
                <label>Student</label>
                <select class="cs-select" name="student_id" required>
                    <option value="">-- Select Student --</option>
                    <?php foreach ($students as $s): ?>
                        <option value="<?= (int)$s['id'] ?>"><?= e($s['student_number'] . ' - ' . $s['full_name']) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="cs-field" style="margin:0;min-width:260px;">
                <label>Subject / Class</label>
                <select class="cs-select" name="class_id" required>
                    <option value="">-- Select Class --</option>
                    <?php foreach ($classes as $c): ?>
                        <option value="<?= (int)$c['id'] ?>"><?= e($c['code'] . ' - ' . $c['title'] . ' (' . $c['inst'] . ')') ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <button type="submit" class="cs-btn cs-btn-sm"><?= icon('check') ?> Enroll</button>
        </form>
    </section>

    <section class="cs-card">
        <h2 class="cs-card-title"><?= icon('clipboard') ?> Current Subject Enrollments</h2>
        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead><tr><th>Subject</th><th>Student No.</th><th>Student Name</th><th>Status</th><th>Action</th></tr></thead>
                <tbody>
                    <?php foreach ($enrollments as $en): ?>
                        <tr>
                            <td><strong><?= e($en['code']) ?></strong> — <?= e($en['title']) ?></td>
                            <td><?= e($en['student_number']) ?></td>
                            <td><?= e($en['full_name']) ?></td>
                            <td><span class="cs-badge <?= $en['status'] === 'enrolled' ? 'cs-badge-green' : 'cs-badge-amber' ?>"><?= e(ucfirst($en['status'])) ?></span></td>
                            <td>
                                <?php if ($en['status'] === 'enrolled'): ?>
                                    <form method="post" action="<?= e(url('portal.php?page=registrar_enrollment')) ?>" data-confirm="Withdraw this student from the class?">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="action" value="withdraw_enrollment">
                                        <input type="hidden" name="enrollment_id" value="<?= (int)$en['id'] ?>">
                                        <button type="submit" class="cs-btn cs-btn-sm cs-btn-secondary">Withdraw</button>
                                    </form>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
}

function render_registrar_grades(array $user): void
{
    $pdo = db();
    $oneTime = $_SESSION['_one_time_grade_pw'] ?? null;
    unset($_SESSION['_one_time_grade_pw']);

    $students = $pdo->query('SELECT u.id AS user_id, u.username, u.full_name, s.student_number, u.grade_locked_until FROM users u JOIN students s ON s.user_id = u.id WHERE u.role = "student" ORDER BY s.student_number')->fetchAll();

    render_banner('Reset Student Grade Passwords', 'Registrar can reset student grade passwords (strictly restricted from administrator or staff credentials).', 'key');
    if ($oneTime): ?>
        <div class="cs-alert cs-alert-warning"><?= icon('key') ?> <strong><?= e($oneTime) ?></strong></div>
    <?php endif; ?>
    <section class="cs-card">
        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead><tr><th>Student No.</th><th>Student Name</th><th>Username</th><th>Grade Lock Status</th><th>Reset Grade Password</th></tr></thead>
                <tbody>
                    <?php foreach ($students as $s):
                        $locked = $s['grade_locked_until'] && strtotime((string)$s['grade_locked_until']) > time();
                    ?>
                        <tr>
                            <td><?= e($s['student_number']) ?></td>
                            <td><?= e($s['full_name']) ?></td>
                            <td><?= e($s['username']) ?></td>
                            <td><span class="cs-badge <?= $locked ? 'cs-badge-red' : 'cs-badge-green' ?>"><?= $locked ? 'Locked' : 'Normal' ?></span></td>
                            <td>
                                <form method="post" action="<?= e(url('portal.php?page=registrar_grades')) ?>" data-confirm="Reset grade password for <?= e($s['full_name']) ?>?">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="action" value="reset_grade_password">
                                    <input type="hidden" name="target_user_id" value="<?= (int)$s['user_id'] ?>">
                                    <button type="submit" class="cs-btn cs-btn-sm"><?= icon('key') ?> Reset Grade Password</button>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
}

function render_registrar_reports(array $user): void
{
    $pdo = db();
    $rows = $pdo->query('
        SELECT sub.code, sub.title, COUNT(e.id) AS total_enrolled,
               ROUND(AVG(g.score), 2) AS avg_score
        FROM classes c
        JOIN subjects sub ON sub.id = c.subject_id
        LEFT JOIN enrollments e ON e.class_id = c.id AND e.status = "enrolled"
        LEFT JOIN grades g ON g.enrollment_id = e.id
        GROUP BY c.id, sub.code, sub.title
    ')->fetchAll();

    render_banner('Academic & Enrollment Summary Reports', 'Overview of subject enrollments and average numeric performance.', 'file');
    ?>
    <section class="cs-card">
        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead><tr><th>Code</th><th>Subject</th><th>Enrolled Students</th><th>Mean Score (0-100)</th></tr></thead>
                <tbody>
                    <?php foreach ($rows as $r): ?>
                        <tr>
                            <td><strong><?= e($r['code']) ?></strong></td>
                            <td><?= e($r['title']) ?></td>
                            <td><?= (int)$r['total_enrolled'] ?></td>
                            <td><?= $r['avg_score'] !== null ? e($r['avg_score']) : '—' ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
}

function render_dept_dashboard(array $user): void
{
    $pdo = db();
    $classes = (int)$pdo->query('SELECT COUNT(*) FROM classes')->fetchColumn();
    $students = (int)$pdo->query('SELECT COUNT(*) FROM students')->fetchColumn();
    $evals = (int)$pdo->query('SELECT COUNT(*) FROM evaluation_answers')->fetchColumn();
    render_banner('Department Head Dashboard (CCS)', 'Academic monitoring and reporting for the College of Computer Studies.', 'dashboard');
    ?>
    <div class="cs-grid-3">
        <div class="cs-card"><h3 class="cs-card-title"><?= icon('book') ?> CCS Class Offerings</h3><div style="font-size:2rem;font-weight:800;color:var(--cs-primary);"><?= $classes ?></div></div>
        <div class="cs-card"><h3 class="cs-card-title"><?= icon('users') ?> Active Students</h3><div style="font-size:2rem;font-weight:800;color:var(--cs-primary);"><?= $students ?></div></div>
        <div class="cs-card"><h3 class="cs-card-title"><?= icon('star') ?> Anonymous Evaluations</h3><div style="font-size:2rem;font-weight:800;color:var(--cs-success);"><?= $evals ?></div></div>
    </div>
    <?php
}

function render_dept_classes(array $user): void
{
    $rows = db()->query('
        SELECT c.*, sub.code, sub.title, u.full_name AS instructor_name,
               (SELECT COUNT(*) FROM enrollments e WHERE e.class_id = c.id AND e.status = "enrolled") AS roster_count
        FROM classes c
        JOIN subjects sub ON sub.id = c.subject_id
        JOIN users u ON u.id = c.instructor_id
        ORDER BY sub.code
    ')->fetchAll();
    render_banner('CCS Class Monitoring', 'Read-only monitoring of subjects, schedules, and assigned instructors.', 'book');
    ?>
    <section class="cs-card">
        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead><tr><th>Code</th><th>Subject</th><th>Instructor</th><th>Section</th><th>Schedule</th><th>Enrolled</th></tr></thead>
                <tbody>
                    <?php foreach ($rows as $r): ?>
                        <tr>
                            <td><strong><?= e($r['code']) ?></strong></td>
                            <td><?= e($r['title']) ?></td>
                            <td><?= e($r['instructor_name']) ?></td>
                            <td><?= e($r['section_name']) ?></td>
                            <td><?= e($r['schedule_text']) ?> (<?= e($r['room']) ?>)</td>
                            <td><?= (int)$r['roster_count'] ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
}

function render_dept_reports(array $user): void
{
    $rows = db()->query('
        SELECT sub.code, sub.title, u.full_name AS instructor_name,
               COUNT(e.id) AS total_students,
               SUM(CASE WHEN g.score >= 75 THEN 1 ELSE 0 END) AS passed_cnt,
               SUM(CASE WHEN g.score < 75 THEN 1 ELSE 0 END) AS failed_cnt,
               ROUND(AVG(g.score), 2) AS avg_score
        FROM classes c
        JOIN subjects sub ON sub.id = c.subject_id
        JOIN users u ON u.id = c.instructor_id
        LEFT JOIN enrollments e ON e.class_id = c.id AND e.status = "enrolled"
        LEFT JOIN grades g ON g.enrollment_id = e.id
        GROUP BY c.id, sub.code, sub.title, u.full_name
    ')->fetchAll();
    render_banner('CCS Academic Grade Reports', 'Monitor pass/fail distribution and grade encoding progress across subjects.', 'clipboard');
    ?>
    <section class="cs-card">
        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead><tr><th>Subject</th><th>Instructor</th><th>Students</th><th>Passed (&ge;75)</th><th>Failed (&lt;75)</th><th>Mean Score</th></tr></thead>
                <tbody>
                    <?php foreach ($rows as $r): ?>
                        <tr>
                            <td><strong><?= e($r['code']) ?></strong> — <?= e($r['title']) ?></td>
                            <td><?= e($r['instructor_name']) ?></td>
                            <td><?= (int)$r['total_students'] ?></td>
                            <td><span class="cs-badge cs-badge-green"><?= (int)$r['passed_cnt'] ?></span></td>
                            <td><span class="cs-badge cs-badge-red"><?= (int)$r['failed_cnt'] ?></span></td>
                            <td><strong><?= $r['avg_score'] !== null ? e($r['avg_score']) : '—' ?></strong></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
}

function render_dept_evaluations(array $user): void
{
    $rows = db()->query('
        SELECT sub.code, sub.title, u.full_name AS instructor_name,
               COUNT(ea.id) AS responses,
               ROUND(AVG((ea.q1_mastery + ea.q2_clarity + ea.q3_fairness + ea.q4_engagement + ea.q5_punctuality)/5), 2) AS overall_avg
        FROM classes c
        JOIN subjects sub ON sub.id = c.subject_id
        JOIN users u ON u.id = c.instructor_id
        LEFT JOIN evaluation_answers ea ON ea.class_id = c.id
        GROUP BY c.id, sub.code, sub.title, u.full_name
    ')->fetchAll();
    render_banner('Department Faculty Evaluation Summary', 'Aggregated anonymous evaluation ratings for CCS faculty.', 'star');
    ?>
    <section class="cs-card">
        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead><tr><th>Subject</th><th>Instructor</th><th>Anonymous Responses</th><th>Overall Rating (out of 5.00)</th></tr></thead>
                <tbody>
                    <?php foreach ($rows as $r): ?>
                        <tr>
                            <td><strong><?= e($r['code']) ?></strong> — <?= e($r['title']) ?></td>
                            <td><?= e($r['instructor_name']) ?></td>
                            <td><?= (int)$r['responses'] ?></td>
                            <td><strong><?= $r['overall_avg'] !== null ? e($r['overall_avg']) : 'No responses yet' ?></strong></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
}
