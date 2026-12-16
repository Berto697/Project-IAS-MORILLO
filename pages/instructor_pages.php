<?php
declare(strict_types=1);

/**
 * Instructor Portal Pages (Almenanza: 3205 LEC, Capal: PF311)
 * Strictly enforces subject ownership (classes.instructor_id === $user['id']).
 * Cross-subject URL or form tampering is denied and logged as a security incident.
 */

function handle_instructor_post(array $user, string $page): bool
{
    if ($user['role'] !== 'instructor') {
        return false;
    }
    $pdo = db();
    $action = (string)($_POST['action'] ?? '');

    if ($page === 'inst_grades' && $action === 'save_grade') {
        $enrollmentId = (int)($_POST['enrollment_id'] ?? 0);
        $classId = (int)($_POST['class_id'] ?? 0);
        $prelim = trim((string)($_POST['prelim_score'] ?? ''));
        $midterm = trim((string)($_POST['midterm_score'] ?? ''));
        $final = trim((string)($_POST['final_score'] ?? ''));
        $scoreRaw = trim((string)($_POST['score'] ?? ''));
        $reason = trim((string)($_POST['reason'] ?? ''));

        // Server-side ownership verification: enrollment must belong to a class taught by this instructor
        $stmt = $pdo->prepare('
            SELECT e.id AS enrollment_id, e.student_id, e.class_id, c.instructor_id,
                   g.id AS grade_id, g.score AS prev_score
            FROM enrollments e
            JOIN classes c ON c.id = e.class_id
            LEFT JOIN grades g ON g.enrollment_id = e.id
            WHERE e.id = ?
            LIMIT 1
        ');
        $stmt->execute([$enrollmentId]);
        $row = $stmt->fetch();

        if (!$row || (int)$row['instructor_id'] !== (int)$user['id'] || ($classId > 0 && (int)$row['class_id'] !== $classId)) {
            log_security_incident(
                (int)$user['id'],
                'instructor_unauthorized_grade_edit',
                'high',
                "Instructor '{$user['username']}' attempted to modify enrollment #{$enrollmentId} (class #{$classId}) outside assigned classes."
            );
            http_response_code(403);
            set_flash('error', 'Access denied: you are only authorized to encode grades for your assigned subject.');
            redirect(url('portal.php?page=inst_grades'));
        }

        if ($scoreRaw === '' || !is_numeric($scoreRaw)) {
            set_flash('error', 'Final numeric grade (0 to 100) is required.');
            redirect(url('portal.php?page=inst_grades&class_id=' . (int)$row['class_id']));
        }

        $score = (float)$scoreRaw;
        if ($score < 0 || $score > 100) {
            set_flash('error', 'Grade must be between 0 and 100.');
            redirect(url('portal.php?page=inst_grades&class_id=' . (int)$row['class_id']));
        }
        $pVal = ($prelim !== '' && is_numeric($prelim)) ? max(0.0, min(100.0, (float)$prelim)) : null;
        $mVal = ($midterm !== '' && is_numeric($midterm)) ? max(0.0, min(100.0, (float)$midterm)) : null;
        $fVal = ($final !== '' && is_numeric($final)) ? max(0.0, min(100.0, (float)$final)) : null;

        if (mb_strlen($reason, 'UTF-8') < 5) {
            set_flash('error', 'A valid reason (at least 5 characters) is required for every grade encoding or update.');
            redirect(url('portal.php?page=inst_grades&class_id=' . (int)$row['class_id']));
        }

        $eq = grade_equivalent($score);
        $scoreStr = number_format($score, 2, '.', '');
        $prevStr = $row['prev_score'] !== null ? number_format((float)$row['prev_score'], 2, '.', '') : null;

        $pdo->beginTransaction();
        try {
            if ($row['grade_id']) {
                $gradeId = (int)$row['grade_id'];
                $upd = $pdo->prepare('UPDATE grades SET prelim_score = ?, midterm_score = ?, final_score = ?, score = ?, remarks = ?, updated_by = ?, updated_at = NOW() WHERE id = ?');
                $upd->execute([$pVal, $mVal, $fVal, $scoreStr, $eq[1], (int)$user['id'], $gradeId]);
            } else {
                $ins = $pdo->prepare('INSERT INTO grades (enrollment_id, prelim_score, midterm_score, final_score, score, remarks, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, NOW())');
                $ins->execute([$enrollmentId, $pVal, $mVal, $fVal, $scoreStr, $eq[1], (int)$user['id']]);
                $gradeId = (int)$pdo->lastInsertId();
            }

            record_grade_change_with_audit(
                $pdo,
                $gradeId,
                $enrollmentId,
                (int)$row['student_id'],
                (int)$row['class_id'],
                $prevStr,
                $scoreStr,
                (int)$user['id'],
                substr($reason, 0, 500)
            );
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }

        set_flash('success', 'Grade updated and recorded in tamper-evident HMAC audit log.');
        redirect(url('portal.php?page=inst_grades&class_id=' . (int)$row['class_id']));
    }

    return false;
}

function get_instructor_classes(int $instructorId): array
{
    $stmt = db()->prepare('
        SELECT c.*, sub.code, sub.title, sub.units
        FROM classes c
        JOIN subjects sub ON sub.id = c.subject_id
        WHERE c.instructor_id = ?
        ORDER BY sub.code ASC
    ');
    $stmt->execute([$instructorId]);
    return $stmt->fetchAll();
}

function render_instructor_dashboard(array $user): void
{
    $classes = get_instructor_classes((int)$user['id']);
    $acad = get_academic_settings();
    render_banner('Instructor Dashboard', 'Manage your assigned subject roster, encode grades with audit reason, and review anonymous feedback.', 'dashboard');
    ?>
    <div class="cs-grid-3">
        <div class="cs-card">
            <h2 class="cs-card-title"><?= icon('book') ?> Assigned Subjects</h2>
            <div style="font-size:2rem;font-weight:800;color:var(--cs-primary);"><?= count($classes) ?></div>
            <p style="margin:0.35rem 0 0;font-size:0.85rem;color:var(--cs-muted);">Strict subject-level access enforcement active.</p>
        </div>
        <div class="cs-card">
            <h2 class="cs-card-title"><?= icon('calendar') ?> Active Grading Period</h2>
            <div style="font-size:1.5rem;font-weight:800;"><?= e($acad['grading_period']) ?></div>
            <p style="margin:0.35rem 0 0;font-size:0.85rem;color:var(--cs-muted);">SY <?= e($acad['current_school_year']) ?> • <?= e($acad['current_semester']) ?></p>
        </div>
        <div class="cs-card">
            <h2 class="cs-card-title"><?= icon('shield') ?> Audit Integrity</h2>
            <p style="margin:0 0 0.85rem;font-size:0.88rem;color:var(--cs-muted);">Every grade update requires a reason and appends an HMAC-chained audit record.</p>
            <a class="cs-btn cs-btn-sm" href="<?= e(url('portal.php?page=inst_grades')) ?>"><?= icon('edit') ?> Go to Grade Encoding</a>
        </div>
    </div>
    <?php
}

function render_instructor_classes(array $user): void
{
    $classes = get_instructor_classes((int)$user['id']);
    render_banner('My Assigned Classes', 'You may only access subjects assigned to your faculty account.', 'book');
    ?>
    <div class="cs-grid-2">
        <?php foreach ($classes as $c): ?>
            <section class="cs-card">
                <span class="cs-badge cs-badge-blue"><?= e($c['code']) ?></span>
                <h2 style="margin:0.5rem 0;"><?= e($c['title']) ?></h2>
                <p style="font-size:0.88rem;color:var(--cs-muted);margin:0 0 1rem;">
                    <?= icon('clock') ?> <?= e($c['schedule_text']) ?> • <?= icon('map-pin') ?> <?= e($c['room']) ?> (<?= e($c['section_name']) ?>)
                </p>
                <a class="cs-btn cs-btn-sm" href="<?= e(url('portal.php?page=inst_grades&class_id=' . (int)$c['id'])) ?>">
                    <?= icon('edit') ?> Encode / Update Grades
                </a>
            </section>
        <?php endforeach; ?>
    </div>
    <?php
}

function render_instructor_grades(array $user): void
{
    $pdo = db();
    $classes = get_instructor_classes((int)$user['id']);
    if (empty($classes)) {
        render_banner('Grade Encoding', 'No assigned classes found.', 'edit');
        echo '<div class="cs-card"><p>No subjects assigned to your account.</p></div>';
        return;
    }

    $requestedClassId = isset($_GET['class_id']) ? (int)$_GET['class_id'] : (int)$classes[0]['id'];
    $ownedClass = null;
    foreach ($classes as $c) {
        if ((int)$c['id'] === $requestedClassId) {
            $ownedClass = $c;
            break;
        }
    }

    // URL tampering detection!
    if ($ownedClass === null) {
        log_security_incident(
            (int)$user['id'],
            'instructor_url_tampering',
            'high',
            "Instructor '{$user['username']}' attempted to open class_id={$requestedClassId} via URL tampering."
        );
        http_response_code(403);
        render_banner('Access Denied', 'Unauthorized subject access attempt has been logged.', 'alert');
        echo '<div class="cs-alert cs-alert-error">' . icon('alert') . '<span>Access denied: You are not assigned to class #' . (int)$requestedClassId . '. This attempt has been logged in Security Incidents.</span></div>';
        return;
    }

    $stmt = $pdo->prepare('
        SELECT e.id AS enrollment_id, s.student_number, u.full_name, s.program,
               g.prelim_score, g.midterm_score, g.final_score, g.score, g.remarks, g.updated_at
        FROM enrollments e
        JOIN students s ON s.id = e.student_id
        JOIN users u ON u.id = s.user_id
        LEFT JOIN grades g ON g.enrollment_id = e.id
        WHERE e.class_id = ? AND e.status = "enrolled"
        ORDER BY s.student_number ASC
    ');
    $stmt->execute([(int)$ownedClass['id']]);
    $roster = $stmt->fetchAll();

    render_banner('Grade Encoding: ' . $ownedClass['code'], $ownedClass['title'] . ' (' . $ownedClass['section_name'] . ')', 'edit');
    ?>
    <section class="cs-card">
        <div class="cs-alert cs-alert-info" style="font-size:0.86rem;">
            <?= icon('shield') ?>
            <span>Enter numeric grades (<strong>0 – 100</strong>) and provide a clear reason for every save. Input boxes reset after submission; current saved scores are shown in the table.</span>
        </div>
        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead>
                    <tr>
                        <th>Student No.</th>
                        <th>Student Name</th>
                        <th>Saved Score (0-100)</th>
                        <th>PH Equiv.</th>
                        <th>Encode / Update Grade</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($roster as $r):
                        $saved = $r['score'] !== null ? (float)$r['score'] : null;
                        $eq = $saved !== null ? grade_equivalent($saved) : ['—', 'Pending'];
                    ?>
                        <tr>
                            <td><strong><?= e($r['student_number']) ?></strong></td>
                            <td><?= e($r['full_name']) ?></td>
                            <td>
                                <?php if ($saved !== null): ?>
                                    <strong><?= e(number_format($saved, 2)) ?></strong>
                                    <div style="font-size:0.75rem;color:var(--cs-muted);">
                                        P: <?= $r['prelim_score'] !== null ? e($r['prelim_score']) : '—' ?> |
                                        M: <?= $r['midterm_score'] !== null ? e($r['midterm_score']) : '—' ?> |
                                        F: <?= $r['final_score'] !== null ? e($r['final_score']) : '—' ?>
                                    </div>
                                <?php else: ?>
                                    <span style="color:var(--cs-muted);">Not encoded</span>
                                <?php endif; ?>
                            </td>
                            <td><span class="cs-badge <?= $eq[1] === 'Passed' ? 'cs-badge-green' : ($eq[1] === 'Failed' ? 'cs-badge-red' : 'cs-badge-slate') ?>"><?= e($eq[0]) ?> (<?= e($eq[1]) ?>)</span></td>
                            <td>
                                <form method="post" action="<?= e(url('portal.php?page=inst_grades&class_id=' . (int)$ownedClass['id'])) ?>" style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;" autocomplete="off">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="action" value="save_grade">
                                    <input type="hidden" name="class_id" value="<?= (int)$ownedClass['id'] ?>">
                                    <input type="hidden" name="enrollment_id" value="<?= (int)$r['enrollment_id'] ?>">
                                    <input class="cs-input" type="number" step="0.01" min="0" max="100" name="prelim_score" placeholder="Prelim" style="width:76px;padding:0.4rem;" autocomplete="off">
                                    <input class="cs-input" type="number" step="0.01" min="0" max="100" name="midterm_score" placeholder="Mid" style="width:76px;padding:0.4rem;" autocomplete="off">
                                    <input class="cs-input" type="number" step="0.01" min="0" max="100" name="final_score" placeholder="Final" style="width:76px;padding:0.4rem;" autocomplete="off">
                                    <input class="cs-input" type="number" step="0.01" min="0" max="100" name="score" required placeholder="Score*" style="width:82px;padding:0.4rem;" autocomplete="off">
                                    <input class="cs-input" type="text" name="reason" required minlength="5" placeholder="Reason for change*" style="width:175px;padding:0.4rem;" autocomplete="off">
                                    <button type="submit" class="cs-btn cs-btn-sm"><?= icon('check') ?> Save</button>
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

function render_instructor_evaluations(array $user): void
{
    $pdo = db();
    $classes = get_instructor_classes((int)$user['id']);
    render_banner('Anonymous Evaluation Summary', 'Aggregated student ratings for your classes (respondent identities are never linked).', 'star');
    ?>
    <div class="cs-grid-2">
        <?php foreach ($classes as $c):
            $agg = $pdo->prepare('
                SELECT COUNT(*) AS cnt,
                       AVG(q1_mastery) AS a1, AVG(q2_clarity) AS a2,
                       AVG(q3_fairness) AS a3, AVG(q4_engagement) AS a4, AVG(q5_punctuality) AS a5
                FROM evaluation_answers WHERE class_id = ?
            ');
            $agg->execute([(int)$c['id']]);
            $stats = $agg->fetch();
            $commStmt = $pdo->prepare('SELECT comments, created_at FROM evaluation_answers WHERE class_id = ? AND comments IS NOT NULL ORDER BY id DESC LIMIT 10');
            $commStmt->execute([(int)$c['id']]);
            $comments = $commStmt->fetchAll();
        ?>
            <section class="cs-card">
                <span class="cs-badge cs-badge-blue"><?= e($c['code']) ?></span>
                <h2 class="cs-card-title" style="margin-top:0.5rem;"><?= e($c['title']) ?></h2>
                <p style="font-size:0.86rem;color:var(--cs-muted);">Total Anonymous Responses: <strong><?= (int)($stats['cnt'] ?? 0) ?></strong></p>
                <?php if ((int)($stats['cnt'] ?? 0) > 0): ?>
                    <ul style="list-style:none;padding:0;display:grid;gap:0.35rem;font-size:0.88rem;">
                        <li>Subject Mastery: <strong><?= number_format((float)$stats['a1'], 2) ?> / 5.00</strong></li>
                        <li>Clarity of Explanations: <strong><?= number_format((float)$stats['a2'], 2) ?> / 5.00</strong></li>
                        <li>Grading Fairness: <strong><?= number_format((float)$stats['a3'], 2) ?> / 5.00</strong></li>
                        <li>Student Engagement: <strong><?= number_format((float)$stats['a4'], 2) ?> / 5.00</strong></li>
                        <li>Punctuality: <strong><?= number_format((float)$stats['a5'], 2) ?> / 5.00</strong></li>
                    </ul>
                    <?php if (!empty($comments)): ?>
                        <h4 style="margin:0.8rem 0 0.4rem;">Anonymous Comments</h4>
                        <?php foreach ($comments as $cm): ?>
                            <div style="padding:0.5rem;background:#F8FAFC;border-radius:8px;font-size:0.84rem;margin-bottom:0.4rem;">"<?= e($cm['comments']) ?>"</div>
                        <?php endforeach; ?>
                    <?php endif; ?>
                <?php else: ?>
                    <p style="color:var(--cs-muted);font-size:0.88rem;">No evaluation responses submitted yet.</p>
                <?php endif; ?>
            </section>
        <?php endforeach; ?>
    </div>
    <?php
}
