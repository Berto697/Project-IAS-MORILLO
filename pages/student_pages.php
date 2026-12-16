<?php
declare(strict_types=1);

/**
 * Student Portal Pages:
 * - Dashboard (Profile Card, Enrollment History, Clearance)
 * - Profile / Enlistment (AES-256-GCM encrypted contact & address + photo upload)
 * - Classes (3-col cards + live search + teaching banner)
 * - Documents (4 tabs + red grade password notice + password modal)
 * - Faculty Evaluation (5-col cards + once per class per semester + anonymous)
 */

function handle_student_post(array $user, string $page): bool
{
    if ($user['role'] !== 'student') {
        return false;
    }
    $pdo = db();
    $action = (string)($_POST['action'] ?? '');
    $studentId = (int)$user['student_id'];

    if ($page === 'profile' && $action === 'update_profile') {
        $phone = trim((string)($_POST['phone'] ?? ''));
        $address = trim((string)($_POST['address'] ?? ''));
        $email = trim((string)($_POST['email'] ?? ''));

        if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            set_flash('error', 'Please enter a valid email address.');
            redirect(url('portal.php?page=profile'));
        }
        if (strlen($phone) > 40 || strlen($address) > 250) {
            set_flash('error', 'Phone or address exceeds allowed length.');
            redirect(url('portal.php?page=profile'));
        }

        // Check email uniqueness against other users
        $chk = $pdo->prepare('SELECT id FROM users WHERE email = ? AND id <> ? LIMIT 1');
        $chk->execute([$email, (int)$user['id']]);
        if ($chk->fetch()) {
            set_flash('error', 'That email address is already assigned to another account.');
            redirect(url('portal.php?page=profile'));
        }

        $photoPath = $user['profile_photo'];
        if (!empty($_FILES['profile_photo']) && ($_FILES['profile_photo']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
            $up = handle_secure_image_upload($_FILES['profile_photo'], 'avatar_' . (int)$user['id']);
            if (!$up['ok']) {
                set_flash('error', (string)$up['error']);
                redirect(url('portal.php?page=profile'));
            }
            $photoPath = $up['path'];
        }

        $pdo->beginTransaction();
        try {
            $pdo->prepare('UPDATE users SET email = ?, profile_photo = ? WHERE id = ?')
                ->execute([$email, $photoPath, (int)$user['id']]);
            $pdo->prepare('UPDATE students SET phone_encrypted = ?, address_encrypted = ? WHERE id = ?')
                ->execute([encrypt_field($phone), encrypt_field($address), $studentId]);
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }

        log_document_access((int)$user['id'], $studentId, 'student_profile', 'update', true, 'Updated encrypted contact info');
        set_flash('success', 'Personal information updated (contact & address encrypted with AES-256-GCM).');
        redirect(url('portal.php?page=profile'));
    }

    if ($page === 'evaluation' && $action === 'submit_evaluation') {
        $acad = get_academic_settings();
        if ((int)$acad['evaluation_open'] !== 1) {
            set_flash('error', 'Faculty evaluation is currently closed.');
            redirect(url('portal.php?page=evaluation'));
        }

        $classId = (int)($_POST['class_id'] ?? 0);
        // Ownership check: student must be enrolled in this class
        $enr = $pdo->prepare('SELECT id FROM enrollments WHERE student_id = ? AND class_id = ? AND status = "enrolled" LIMIT 1');
        $enr->execute([$studentId, $classId]);
        if (!$enr->fetch()) {
            log_security_incident((int)$user['id'], 'unauthorized_evaluation', 'high', "Student attempted to evaluate non-enrolled class ID {$classId}.");
            set_flash('error', 'You can only evaluate classes you are enrolled in.');
            redirect(url('portal.php?page=evaluation'));
        }

        $q1 = (int)($_POST['q1'] ?? 0);
        $q2 = (int)($_POST['q2'] ?? 0);
        $q3 = (int)($_POST['q3'] ?? 0);
        $q4 = (int)($_POST['q4'] ?? 0);
        $q5 = (int)($_POST['q5'] ?? 0);
        $comments = trim((string)($_POST['comments'] ?? ''));

        foreach ([$q1, $q2, $q3, $q4, $q5] as $rating) {
            if ($rating < 1 || $rating > 5) {
                set_flash('error', 'All rating criteria must be between 1 and 5.');
                redirect(url('portal.php?page=evaluation'));
            }
        }

        $sy = (string)$acad['current_school_year'];
        $sem = (string)$acad['current_semester'];

        // Check once-per-class-per-semester submission
        $chk = $pdo->prepare('SELECT id FROM evaluation_submissions WHERE student_id = ? AND class_id = ? AND school_year = ? AND semester = ? LIMIT 1');
        $chk->execute([$studentId, $classId, $sy, $sem]);
        if ($chk->fetch()) {
            set_flash('error', 'You have already submitted an evaluation for this class this semester.');
            redirect(url('portal.php?page=evaluation'));
        }

        $pdo->beginTransaction();
        try {
            $pdo->prepare('INSERT INTO evaluation_submissions (student_id, class_id, school_year, semester) VALUES (?, ?, ?, ?)')
                ->execute([$studentId, $classId, $sy, $sem]);
            // Anonymous insert-only table (zero student identity stored)
            $pdo->prepare('INSERT INTO evaluation_answers (class_id, school_year, semester, q1_mastery, q2_clarity, q3_fairness, q4_engagement, q5_punctuality, comments) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
                ->execute([$classId, $sy, $sem, $q1, $q2, $q3, $q4, $q5, $comments !== '' ? substr($comments, 0, 600) : null]);
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }

        set_flash('success', 'Thank you! Your anonymous faculty evaluation has been recorded.');
        redirect(url('portal.php?page=evaluation'));
    }

    return false;
}

function render_student_dashboard(array $user): void
{
    $pdo = db();
    $studentId = (int)$user['student_id'];
    $phone = decrypt_field($user['phone_encrypted'] ?? null);
    $address = decrypt_field($user['address_encrypted'] ?? null);

    $hist = $pdo->prepare('SELECT * FROM enrollment_history WHERE student_id = ? ORDER BY date_enlisted DESC');
    $hist->execute([$studentId]);
    $historyRows = $hist->fetchAll();

    render_banner('Dashboard', 'View/Edit personal information, enrollment history, and clearance status.', 'dashboard');
    ?>
    <div class="cs-dash-grid">
        <!-- Left: Profile Card -->
        <section class="cs-card" style="text-align:center;">
            <div style="display:flex;justify-content:center;margin-bottom:0.8rem;">
                <?= render_avatar($user, 'cs-avatar-lg') ?>
            </div>
            <span class="cs-badge cs-badge-blue"><?= e($user['student_number']) ?></span>
            <h2 style="margin:0.55rem 0 0.2rem;font-size:1.15rem;"><?= e($user['full_name']) ?></h2>
            <p style="margin:0 0 1rem;color:var(--cs-muted);font-size:0.86rem;">
                <?= e($user['department']) ?> • <?= e($user['program']) ?> Year <?= (int)$user['year_level'] ?> (<?= e($user['student_section']) ?>)
            </p>
            <div style="text-align:left;border-top:1px solid var(--cs-border);padding-top:0.85rem;display:grid;gap:0.5rem;font-size:0.86rem;">
                <div><strong><?= icon('mail') ?> Email:</strong> <?= e($user['email']) ?></div>
                <div><strong><?= icon('user') ?> Phone (AES):</strong> <?= e($phone !== '' ? $phone : 'Not set') ?></div>
                <div><strong><?= icon('map-pin') ?> Address (AES):</strong> <?= e($address !== '' ? $address : 'Not set') ?></div>
            </div>
            <a class="cs-btn cs-btn-sm" style="margin-top:1rem;width:100%;" href="<?= e(url('portal.php?page=profile')) ?>">
                <?= icon('edit') ?> Edit Personal Information
            </a>
        </section>

        <!-- Middle: Enrollment History + Status Description -->
        <div style="display:grid;gap:1.2rem;">
            <section class="cs-card">
                <h2 class="cs-card-title"><?= icon('calendar') ?> Enrollment History</h2>
                <div class="cs-table-wrap">
                    <table class="cs-table">
                        <thead>
                            <tr>
                                <th>Academic Year / Sem</th>
                                <th>Status</th>
                                <th>Date Enlisted</th>
                                <th>Date Enrolled</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php if (empty($historyRows)): ?>
                                <tr><td colspan="4" style="color:var(--cs-muted);">No enrollment history found.</td></tr>
                            <?php else: foreach ($historyRows as $hr):
                                $bClass = match ($hr['status']) {
                                    'Enrolled' => 'cs-badge-green',
                                    'Completed' => 'cs-badge-blue',
                                    'Enlisted' => 'cs-badge-amber',
                                    default => 'cs-badge-red',
                                };
                            ?>
                                <tr>
                                    <td><strong><?= e($hr['school_year']) ?></strong><br><span style="font-size:0.78rem;color:var(--cs-muted);"><?= e($hr['semester']) ?></span></td>
                                    <td><span class="cs-badge <?= e($bClass) ?>"><?= e($hr['status']) ?></span></td>
                                    <td><?= e($hr['date_enlisted']) ?></td>
                                    <td><?= e($hr['date_enrolled'] ?? '—') ?></td>
                                </tr>
                            <?php endforeach; endif; ?>
                        </tbody>
                    </table>
                </div>
            </section>

            <section class="cs-card">
                <h3 class="cs-card-title"><?= icon('info') ?> Enrollment Status Description</h3>
                <div style="display:grid;gap:0.5rem;font-size:0.86rem;">
                    <div><span class="cs-badge cs-badge-green">Enrolled</span> Officially registered and validated for the active semester.</div>
                    <div><span class="cs-badge cs-badge-amber">Enlisted</span> Subjects selected, awaiting Registrar &amp; Accounting validation.</div>
                    <div><span class="cs-badge cs-badge-blue">Completed</span> Term finished and archived in academic records.</div>
                </div>
            </section>
        </div>

        <!-- Right: Clearance -->
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('check') ?> Clearance</h2>
            <div class="cs-table-wrap">
                <table class="cs-table">
                    <thead>
                        <tr><th>Office</th><th>Status</th></tr>
                    </thead>
                    <tbody>
                        <?php
                        $clearances = [
                            'Registrar Office' => $user['clearance_registrar'],
                            'School Library' => $user['clearance_library'],
                            'Accounting / Finance' => $user['clearance_accounting'],
                            'CCS Department' => $user['clearance_ccs'],
                        ];
                        foreach ($clearances as $office => $st):
                            $cBadge = $st === 'Cleared' ? 'cs-badge-green' : ($st === 'Pending' ? 'cs-badge-amber' : 'cs-badge-red');
                        ?>
                            <tr>
                                <td><?= e($office) ?></td>
                                <td><span class="cs-badge <?= e($cBadge) ?>"><?= e($st) ?></span></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
            <div class="cs-alert cs-alert-error" style="margin-top:1rem;margin-bottom:0;font-size:0.83rem;">
                <?= icon('alert') ?>
                <span><strong>Reminder:</strong> Any Hold or Pending clearance must be settled before release of official printed records.</span>
            </div>
        </section>
    </div>
    <?php
}

function render_student_profile(array $user): void
{
    $phone = decrypt_field($user['phone_encrypted'] ?? null);
    $address = decrypt_field($user['address_encrypted'] ?? null);
    render_banner('Profile / Enlistment', 'Update personal contact information (protected with AES-256-GCM encryption).', 'user');
    ?>
    <div class="cs-grid-2">
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('edit') ?> Edit Personal Information</h2>
            <div class="cs-alert cs-alert-info" style="font-size:0.84rem;">
                <?= icon('shield') ?>
                <div>
                    <strong>Current Saved Values (Decrypted for your view):</strong><br>
                    Phone: <?= e($phone !== '' ? $phone : 'None') ?> • Address: <?= e($address !== '' ? $address : 'None') ?><br>
                    <em>Note: Form fields intentionally start blank so returning via Back/Forward never exposes cached data.</em>
                </div>
            </div>
            <form method="post" action="<?= e(url('portal.php?page=profile')) ?>" enctype="multipart/form-data" autocomplete="off">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="update_profile">
                <div class="cs-field">
                    <label for="prof_email">Email Address</label>
                    <input class="cs-input" type="email" id="prof_email" name="email" required autocomplete="off" placeholder="<?= e($user['email']) ?>">
                </div>
                <div class="cs-field">
                    <label for="prof_phone">Mobile / Phone Number</label>
                    <input class="cs-input" type="text" id="prof_phone" name="phone" maxlength="40" autocomplete="off" placeholder="e.g. +63 917 555 0100">
                </div>
                <div class="cs-field">
                    <label for="prof_addr">Home Address</label>
                    <textarea class="cs-textarea" id="prof_addr" name="address" rows="2" maxlength="250" autocomplete="off" placeholder="Enter updated residential address"></textarea>
                </div>
                <div class="cs-field">
                    <label for="prof_photo">Profile Photo (PNG/JPG/WEBP, max 2 MB)</label>
                    <input class="cs-input" type="file" id="prof_photo" name="profile_photo" accept="image/png,image/jpeg,image/webp">
                </div>
                <button type="submit" class="cs-btn"><?= icon('check') ?> Save Encrypted Profile</button>
            </form>
        </section>

        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('graduation') ?> Enlistment Summary</h2>
            <div style="display:grid;gap:0.65rem;font-size:0.92rem;">
                <div><strong>Student Number:</strong> <?= e($user['student_number']) ?></div>
                <div><strong>Full Name:</strong> <?= e($user['full_name']) ?></div>
                <div><strong>Department / Program:</strong> <?= e($user['department']) ?> / <?= e($user['program']) ?></div>
                <div><strong>Year &amp; Section:</strong> Year <?= (int)$user['year_level'] ?> — <?= e($user['student_section']) ?></div>
                <div><strong>Enrollment Status:</strong> <span class="cs-badge cs-badge-green"><?= e($user['enrollment_status']) ?></span></div>
            </div>
        </section>
    </div>
    <?php
}

function render_student_classes(array $user): void
{
    $stmt = db()->prepare('
        SELECT c.id AS class_id, sub.code, sub.title, sub.units, c.section_name, c.schedule_text, c.room,
               c.school_year, c.semester, u.full_name AS instructor_name, u.profile_photo AS instructor_photo
        FROM enrollments e
        JOIN classes c ON c.id = e.class_id
        JOIN subjects sub ON sub.id = c.subject_id
        JOIN users u ON u.id = c.instructor_id
        WHERE e.student_id = ? AND e.status = "enrolled"
        ORDER BY sub.code ASC
    ');
    $stmt->execute([(int)$user['student_id']]);
    $classes = $stmt->fetchAll();

    $rightHtml = svg_teaching_illustration()
        . '<div style="margin-top:0.5rem;text-align:right;">'
        . '<button type="button" class="cs-btn cs-btn-secondary cs-btn-sm" data-open-modal="cs-schedule-modal">'
        . icon('calendar') . ' Class Schedule</button></div>';

    render_banner('My Classes', 'View enrolled subjects, schedules, rooms, and assigned instructors.', 'book', $rightHtml);
    ?>
    <div style="margin-bottom:1.2rem;max-width:420px;">
        <div class="cs-input-group">
            <span class="cs-input-icon"><?= icon('search') ?></span>
            <input type="text" id="cs-class-search" class="cs-input" placeholder="Search Class (code, title, instructor, room)..." autocomplete="off">
        </div>
    </div>

    <div class="cs-grid-3">
        <?php foreach ($classes as $c):
            $searchHay = $c['code'] . ' ' . $c['title'] . ' ' . $c['instructor_name'] . ' ' . $c['room'] . ' ' . $c['section_name'];
        ?>
            <article class="cs-class-card" data-class-card data-class-search="<?= e($searchHay) ?>">
                <div class="cs-class-body">
                    <span class="cs-badge cs-badge-blue"><?= e($c['code']) ?></span>
                    <h3 style="margin:0.6rem 0 0.7rem;font-size:1.05rem;"><?= e($c['title']) ?></h3>
                    <div style="display:grid;gap:0.4rem;font-size:0.86rem;color:var(--cs-muted);">
                        <div><?= icon('clock') ?> <?= e($c['schedule_text']) ?></div>
                        <div><?= icon('map-pin') ?> <?= e($c['room']) ?> • <?= e($c['section_name']) ?></div>
                    </div>
                </div>
                <div class="cs-class-footer">
                    <div style="display:flex;align-items:center;gap:8px;min-width:0;">
                        <?= render_avatar(['full_name' => $c['instructor_name'], 'profile_photo' => $c['instructor_photo']]) ?>
                        <div style="font-size:0.85rem;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">
                            <?= e($c['instructor_name']) ?>
                        </div>
                    </div>
                    <button type="button" class="cs-btn cs-btn-sm" data-open-modal="cs-class-detail-<?= (int)$c['class_id'] ?>">
                        <?= icon('arrow-right') ?> Enter
                    </button>
                </div>
            </article>

            <div class="cs-modal-backdrop" id="cs-class-detail-<?= (int)$c['class_id'] ?>" role="dialog" aria-modal="true">
                <div class="cs-modal">
                    <span class="cs-badge cs-badge-blue"><?= e($c['code']) ?></span>
                    <h3 style="margin:0.5rem 0;"><?= e($c['title']) ?></h3>
                    <p style="font-size:0.9rem;"><strong>Instructor:</strong> <?= e($c['instructor_name']) ?></p>
                    <p style="font-size:0.9rem;"><strong>Schedule:</strong> <?= e($c['schedule_text']) ?></p>
                    <p style="font-size:0.9rem;"><strong>Room / Section:</strong> <?= e($c['room']) ?> (<?= e($c['section_name']) ?>)</p>
                    <p style="font-size:0.9rem;"><strong>Units:</strong> <?= (int)$c['units'] ?> • <strong>Term:</strong> <?= e($c['school_year']) ?> (<?= e($c['semester']) ?>)</p>
                    <p style="font-size:0.84rem;color:var(--cs-muted);">To view your grade for this subject, proceed to <strong>Documents</strong> and enter your grade password.</p>
                    <button type="button" class="cs-btn cs-btn-secondary" data-close-modal>Close</button>
                </div>
            </div>
        <?php endforeach; ?>
    </div>
    <p id="cs-class-empty" class="cs-hidden" style="color:var(--cs-muted);margin-top:1rem;">No classes match your search.</p>

    <div class="cs-modal-backdrop" id="cs-schedule-modal" role="dialog" aria-modal="true">
        <div class="cs-modal" style="max-width:640px;">
            <h3 class="cs-card-title"><?= icon('calendar') ?> Weekly Class Schedule</h3>
            <div class="cs-table-wrap">
                <table class="cs-table">
                    <thead><tr><th>Code</th><th>Subject</th><th>Schedule</th><th>Room</th></tr></thead>
                    <tbody>
                        <?php foreach ($classes as $c): ?>
                            <tr>
                                <td><?= e($c['code']) ?></td>
                                <td><?= e($c['title']) ?></td>
                                <td><?= e($c['schedule_text']) ?></td>
                                <td><?= e($c['room']) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
            <button type="button" class="cs-btn cs-btn-secondary" style="margin-top:1rem;" data-close-modal>Close</button>
        </div>
    </div>
    <?php
}

function render_student_documents(array $user): void
{
    $tab = (string)($_GET['tab'] ?? 'cor_eform');
    $tabs = [
        'cor_eform' => ['label' => 'COR/E-Form', 'icon' => 'file', 'doc' => 'Certificate of Registration (COR / E-Form)', 'pw' => false],
        'term_grades' => ['label' => 'Term Grades', 'icon' => 'clipboard', 'doc' => 'Official Term Grades Report', 'pw' => true],
        'academic_evaluation' => ['label' => 'Academic Evaluation', 'icon' => 'graduation', 'doc' => 'Academic Evaluation Sheet', 'pw' => true],
        'summary_of_grades' => ['label' => 'Summary of Grades', 'icon' => 'lock', 'doc' => 'Summary of Grades', 'pw' => true],
    ];
    if (!isset($tabs[$tab])) {
        $tab = 'cor_eform';
    }
    $active = $tabs[$tab];
    $acad = get_academic_settings();

    render_banner('Academic Documents', 'Available records: COR/E-Form, Term Grades, Academic Evaluation, and Summary of Grades.', 'file');
    ?>
    <div class="cs-alert cs-alert-error">
        <?= icon('lock') ?>
        <div>
            <strong>Grade Password Protection Notice:</strong> Being logged in is not enough to view or download grade documents.
            You will be asked to verify your separate Grade Password on every view or download. Five consecutive wrong attempts temporarily lock grade access and trigger a security incident alert.
        </div>
    </div>

    <nav class="cs-tabs" aria-label="Document Categories">
        <?php foreach ($tabs as $key => $info): ?>
            <a class="cs-tab-link <?= $tab === $key ? 'is-active' : '' ?>" href="<?= e(url('portal.php?page=documents&tab=' . $key)) ?>">
                <?= icon($info['icon']) ?> <?= e($info['label']) ?>
            </a>
        <?php endforeach; ?>
    </nav>

    <section class="cs-card">
        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead>
                    <tr>
                        <th>Name</th>
                        <th style="width:220px;">Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td>
                            <div style="display:flex;align-items:center;gap:10px;">
                                <?= icon('file') ?>
                                <div>
                                    <strong><?= e($active['doc']) ?> — SY <?= e($acad['current_school_year']) ?> (<?= e($acad['current_semester']) ?>)</strong>
                                    <span class="cs-badge cs-badge-green" style="margin-left:6px;">Latest</span>
                                </div>
                            </div>
                        </td>
                        <td>
                            <div style="display:flex;gap:0.5rem;flex-wrap:wrap;">
                                <?php if (!$active['pw']): ?>
                                    <form method="post" action="<?= e(url('grade_document.php')) ?>" style="display:inline;" data-no-auto-reset="true">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="document_type" value="<?= e($tab) ?>">
                                        <input type="hidden" name="action_type" value="view">
                                        <button type="submit" class="cs-btn cs-btn-sm cs-btn-secondary"><?= icon('eye') ?> View</button>
                                    </form>
                                    <form method="post" action="<?= e(url('grade_document.php')) ?>" style="display:inline;" data-no-auto-reset="true" data-no-loading="true">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="document_type" value="<?= e($tab) ?>">
                                        <input type="hidden" name="action_type" value="download">
                                        <button type="submit" class="cs-btn cs-btn-sm"><?= icon('download') ?> Download</button>
                                    </form>
                                <?php else: ?>
                                    <button type="button" class="cs-btn cs-btn-sm cs-btn-secondary"
                                        data-open-modal="cs-grade-pw-modal"
                                        data-doc-type="<?= e($tab) ?>"
                                        data-action-type="view"
                                        data-doc-label="View <?= e($active['label']) ?>">
                                        <?= icon('eye') ?> View
                                    </button>
                                    <button type="button" class="cs-btn cs-btn-sm"
                                        data-open-modal="cs-grade-pw-modal"
                                        data-doc-type="<?= e($tab) ?>"
                                        data-action-type="download"
                                        data-doc-label="Download <?= e($active['label']) ?>">
                                        <?= icon('download') ?> Download
                                    </button>
                                <?php endif; ?>
                            </div>
                        </td>
                    </tr>
                </tbody>
            </table>
        </div>
    </section>

    <!-- Grade Password Prompt Modal (never remembered) -->
    <div class="cs-modal-backdrop" id="cs-grade-pw-modal" role="dialog" aria-modal="true">
        <div class="cs-modal">
            <h3 class="cs-card-title"><?= icon('lock') ?> <span data-modal-doc-label>Verify Grade Password</span></h3>
            <p style="font-size:0.88rem;color:var(--cs-muted);">Enter your Grade Password to authorize this request. It is verified on the server and never stored.</p>
            <form method="post" action="<?= e(url('grade_document.php')) ?>" autocomplete="off" data-no-loading="true">
                <?= csrf_field() ?>
                <input type="hidden" name="document_type" value="">
                <input type="hidden" name="action_type" value="view">
                <div class="cs-field">
                    <label for="modal_grade_pw">Grade Password</label>
                    <div class="cs-input-group">
                        <span class="cs-input-icon"><?= icon('key') ?></span>
                        <input class="cs-input" type="password" id="modal_grade_pw" name="grade_password" required autocomplete="new-password" placeholder="Enter grade password">
                        <button type="button" class="cs-pw-toggle" data-toggle-pw="modal_grade_pw"><?= icon('eye') ?></button>
                    </div>
                </div>
                <div style="display:flex;gap:0.6rem;">
                    <button type="submit" class="cs-btn"><?= icon('check') ?> Verify &amp; Proceed</button>
                    <button type="button" class="cs-btn cs-btn-secondary" data-close-modal>Cancel</button>
                </div>
            </form>
        </div>
    </div>
    <?php
}

function render_student_evaluation(array $user): void
{
    $pdo = db();
    $acad = get_academic_settings();
    $studentId = (int)$user['student_id'];
    $sy = (string)$acad['current_school_year'];
    $sem = (string)$acad['current_semester'];

    $stmt = $pdo->prepare('
        SELECT c.id AS class_id, sub.code, sub.title, c.schedule_text, u.full_name AS instructor_name, u.profile_photo,
               es.id AS submitted_id
        FROM enrollments e
        JOIN classes c ON c.id = e.class_id
        JOIN subjects sub ON sub.id = c.subject_id
        JOIN users u ON u.id = c.instructor_id
        LEFT JOIN evaluation_submissions es
          ON es.student_id = e.student_id AND es.class_id = c.id AND es.school_year = ? AND es.semester = ?
        WHERE e.student_id = ? AND e.status = "enrolled"
        ORDER BY sub.code ASC
    ');
    $stmt->execute([$sy, $sem, $studentId]);
    $rows = $stmt->fetchAll();

    render_banner('Class and Faculty Evaluation', 'Submit anonymous feedback once per class per semester. Instructors cannot see your identity.', 'star');
    ?>
    <?php if ((int)$acad['evaluation_open'] !== 1): ?>
        <div class="cs-alert cs-alert-warning"><?= icon('alert') ?> <span>Faculty evaluation is currently closed for this term.</span></div>
    <?php endif; ?>

    <div class="cs-grid-5">
        <?php foreach ($rows as $r):
            $done = !empty($r['submitted_id']);
        ?>
            <article class="cs-eval-card">
                <div class="cs-eval-top">
                    <span class="cs-badge cs-badge-slate"><?= e($r['code']) ?></span>
                    <h3 style="margin:0.5rem 0 0.35rem;font-size:0.96rem;"><?= e($r['title']) ?></h3>
                    <div style="font-size:0.78rem;opacity:0.9;"><?= icon('clock') ?> <?= e($r['schedule_text']) ?></div>
                </div>
                <div class="cs-eval-bottom">
                    <div style="display:flex;align-items:center;gap:8px;">
                        <?= render_avatar(['full_name' => $r['instructor_name'], 'profile_photo' => $r['profile_photo']]) ?>
                        <div style="font-size:0.86rem;font-weight:600;"><?= e($r['instructor_name']) ?></div>
                    </div>
                    <?php if ($done): ?>
                        <button type="button" class="cs-btn cs-btn-sm cs-btn-secondary is-disabled" disabled>
                            <?= icon('check') ?> Done
                        </button>
                    <?php else: ?>
                        <button type="button" class="cs-btn cs-btn-sm"
                            data-open-modal="cs-eval-modal"
                            data-class-id="<?= (int)$r['class_id'] ?>"
                            data-class-label="<?= e($r['code'] . ' - ' . $r['title'] . ' (' . $r['instructor_name'] . ')') ?>"
                            <?= (int)$acad['evaluation_open'] !== 1 ? 'disabled' : '' ?>>
                            <?= icon('star') ?> Evaluate
                        </button>
                    <?php endif; ?>
                </div>
            </article>
        <?php endforeach; ?>
    </div>

    <div class="cs-modal-backdrop" id="cs-eval-modal" role="dialog" aria-modal="true">
        <div class="cs-modal">
            <h3 class="cs-card-title"><?= icon('star') ?> Anonymous Faculty Evaluation</h3>
            <p data-eval-class-label style="font-weight:600;font-size:0.9rem;color:var(--cs-primary);margin-top:0;"></p>
            <form method="post" action="<?= e(url('portal.php?page=evaluation')) ?>" autocomplete="off">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="submit_evaluation">
                <input type="hidden" name="class_id" value="">

                <?php
                $questions = [
                    'q1' => '1. Subject Mastery & Preparedness',
                    'q2' => '2. Clarity of Explanations',
                    'q3' => '3. Fairness in Grading & Feedback',
                    'q4' => '4. Student Engagement & Support',
                    'q5' => '5. Punctuality & Professionalism',
                ];
                foreach ($questions as $qKey => $qLabel): ?>
                    <div class="cs-field">
                        <label for="<?= e($qKey) ?>"><?= e($qLabel) ?></label>
                        <select class="cs-select" id="<?= e($qKey) ?>" name="<?= e($qKey) ?>" required>
                            <option value="">-- Select Rating (1=Poor, 5=Excellent) --</option>
                            <option value="5">5 - Excellent</option>
                            <option value="4">4 - Very Good</option>
                            <option value="3">3 - Satisfactory</option>
                            <option value="2">2 - Needs Improvement</option>
                            <option value="1">1 - Poor</option>
                        </select>
                    </div>
                <?php endforeach; ?>

                <div class="cs-field">
                    <label for="eval_comments">Additional Anonymous Comments (optional)</label>
                    <textarea class="cs-textarea" id="eval_comments" name="comments" rows="3" maxlength="600" autocomplete="off"></textarea>
                </div>

                <div style="display:flex;gap:0.6rem;">
                    <button type="submit" class="cs-btn"><?= icon('check') ?> Submit Anonymous Evaluation</button>
                    <button type="button" class="cs-btn cs-btn-secondary" data-close-modal>Cancel</button>
                </div>
            </form>
        </div>
    </div>
    <?php
}
