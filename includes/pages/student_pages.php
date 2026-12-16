<?php
declare(strict_types=1);

/**
 * Student Portal Pages:
 * - Dashboard (profile card, enrollment history + description, clearance + red reminder)
 * - Profile / Enlistment (AES-256-GCM encrypted contact/address + secure avatar upload)
 * - Classes (live search, 3-per-row cards, schedule modal, class info modal)
 * - Documents (tabs, PDF icon, Latest badge, Eye/Download with server-side Grade Password modal)
 * - Faculty Evaluation (5-per-row cards, once per class per semester, anonymous answers)
 */

function handle_profile_post(array $user): void
{
    require_role(['student']);
    $pdo = db();
    $uid = (int)$user['id'];
    $studentId = (int)($user['student_id'] ?? 0);
    if ($studentId <= 0) {
        set_flash('error', 'Student record not found.');
        redirect(url('portal.php?page=profile'));
    }

    $phoneInput = trim((string)($_POST['phone'] ?? ''));
    $addressInput = trim((string)($_POST['address'] ?? ''));
    $nameSubmitted = array_key_exists('first_name', $_POST) || array_key_exists('surname', $_POST);
    $firstName = trim((string)($_POST['first_name'] ?? $user['first_name']));
    $surname = trim((string)($_POST['surname'] ?? $user['surname']));
    if ($nameSubmitted && (
        $firstName === ''
        || $surname === ''
        || mb_strlen($firstName, 'UTF-8') > 80
        || mb_strlen($surname, 'UTF-8') > 80
        || mb_strlen($firstName . ' ' . $surname, 'UTF-8') > 160
    )) {
        set_flash('error', 'Enter a first name and surname within the allowed length.');
        redirect(url('portal.php?page=profile'));
    }

    $updates = [];
    $params = [];
    $userUpdates = [];
    $userParams = [];

    if ($nameSubmitted && ($firstName !== $user['first_name'] || $surname !== $user['surname'])) {
        $userUpdates[] = 'first_name = ?';
        $userUpdates[] = 'surname = ?';
        $userUpdates[] = 'full_name = ?';
        array_push($userParams, $firstName, $surname, $firstName . ' ' . $surname);
    }

    if ($phoneInput !== '') {
        if (!preg_match('/^[0-9+\-\s()]{7,25}$/', $phoneInput)) {
            set_flash('error', 'Please enter a valid contact phone number (7-25 characters).');
            redirect(url('portal.php?page=profile'));
        }
        $updates[] = 'phone_encrypted = ?';
        $params[] = encrypt_field($phoneInput);
    }

    if ($addressInput !== '') {
        if (mb_strlen($addressInput, 'UTF-8') > 250) {
            set_flash('error', 'Address must be 250 characters or fewer.');
            redirect(url('portal.php?page=profile'));
        }
        $updates[] = 'address_encrypted = ?';
        $params[] = encrypt_field($addressInput);
    }

    $photoFile = $_FILES['profile_photo'] ?? ['error' => UPLOAD_ERR_NO_FILE];
    if (($photoFile['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
        $upload = handle_secure_image_upload($photoFile, 'avatar_' . $uid);
        if (!$upload['ok'] && !$upload['skip']) {
            set_flash('error', (string)$upload['error']);
            redirect(url('portal.php?page=profile'));
        }
        if ($upload['ok']) {
            $userUpdates[] = 'profile_photo = ?';
            $userParams[] = $upload['path'];
        }
    }

    if ($updates === [] && $userUpdates === []) {
        set_flash('info', 'No changes were submitted. Enter a name, phone, address, or photo to update.');
        redirect(url('portal.php?page=profile'));
    }

    $pdo->beginTransaction();
    try {
        if ($userUpdates !== []) {
            $userParams[] = $uid;
            $pdo->prepare('UPDATE users SET ' . implode(', ', $userUpdates) . ' WHERE id = ?')->execute($userParams);
        }
        if ($updates !== []) {
            $params[] = $studentId;
            $pdo->prepare('UPDATE students SET ' . implode(', ', $updates) . ' WHERE id = ?')->execute($params);
        }
        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }

    log_security_incident($uid, 'student_profile_updated', 'low', 'Student updated their official name, encrypted contact details, or profile photo.');
    set_flash('success', 'Your profile has been updated.');
    redirect(url('portal.php?page=profile'));
}

function handle_evaluation_post(array $user): void
{
    require_role(['student']);
    $pdo = db();
    $uid = (int)$user['id'];
    $studentId = (int)($user['student_id'] ?? 0);
    $acad = get_academic_settings();

    if ((int)$acad['evaluation_open'] !== 1) {
        set_flash('error', 'Faculty evaluation is currently closed.');
        redirect(url('portal.php?page=evaluation'));
    }

    $classId = (int)($_POST['class_id'] ?? 0);
    $q1 = (int)($_POST['q1_mastery'] ?? 0);
    $q2 = (int)($_POST['q2_clarity'] ?? 0);
    $q3 = (int)($_POST['q3_fairness'] ?? 0);
    $q4 = (int)($_POST['q4_engagement'] ?? 0);
    $q5 = (int)($_POST['q5_punctuality'] ?? 0);
    $comments = trim((string)($_POST['comments'] ?? ''));

    foreach ([$q1, $q2, $q3, $q4, $q5] as $rating) {
        if ($rating < 1 || $rating > 5) {
            set_flash('error', 'Please rate all five criteria from 1 to 5.');
            redirect(url('portal.php?page=evaluation'));
        }
    }

    // Ownership check: verify student is enrolled in this class
    $enrStmt = $pdo->prepare('SELECT id FROM enrollments WHERE student_id = ? AND class_id = ? AND status = "enrolled" LIMIT 1');
    $enrStmt->execute([$studentId, $classId]);
    if (!$enrStmt->fetch()) {
        log_security_incident($uid, 'unauthorized_evaluation_attempt', 'high', "Student '{$user['username']}' tried to evaluate class_id={$classId} without enrollment.");
        set_flash('error', 'Access denied: you are not enrolled in that class.');
        redirect(url('portal.php?page=evaluation'));
    }

    $sy = (string)$acad['current_school_year'];
    $sem = (string)$acad['current_semester'];

    $dupStmt = $pdo->prepare('SELECT id FROM evaluation_submissions WHERE student_id = ? AND class_id = ? AND school_year = ? AND semester = ? LIMIT 1');
    $dupStmt->execute([$studentId, $classId, $sy, $sem]);
    if ($dupStmt->fetch()) {
        set_flash('warning', 'You have already submitted an evaluation for this class this semester.');
        redirect(url('portal.php?page=evaluation'));
    }

    $pdo->beginTransaction();
    try {
        $subIns = $pdo->prepare('INSERT INTO evaluation_submissions (student_id, class_id, school_year, semester) VALUES (?, ?, ?, ?)');
        $subIns->execute([$studentId, $classId, $sy, $sem]);

        // Stored anonymously with NO student_id
        $ansIns = $pdo->prepare('
            INSERT INTO evaluation_answers (class_id, school_year, semester, q1_mastery, q2_clarity, q3_fairness, q4_engagement, q5_punctuality, comments)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ');
        $ansIns->execute([$classId, $sy, $sem, $q1, $q2, $q3, $q4, $q5, $comments !== '' ? substr($comments, 0, 600) : null]);
        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }

    set_flash('success', 'Thank you! Your anonymous faculty evaluation has been recorded.');
    redirect(url('portal.php?page=evaluation'));
}

function render_dashboard_page(array $user): void
{
    require_role(['student']);
    $pdo = db();
    $studentId = (int)($user['student_id'] ?? 0);
    $phone = decrypt_field($user['phone_encrypted'] ?? null);

    $historyStmt = $pdo->prepare('SELECT * FROM enrollment_history WHERE student_id = ? ORDER BY date_enlisted DESC');
    $historyStmt->execute([$studentId]);
    $history = $historyStmt->fetchAll();

    render_banner('Dashboard', 'View/Edit personal information', 'dashboard', '<a class="cs-btn cs-btn-secondary cs-btn-sm" href="' . e(url('portal.php?page=profile')) . '">' . icon('edit') . ' Edit Profile</a>');
    ?>
    <div class="cs-dash-grid">
        <!-- Left: Profile Card -->
        <section class="cs-card">
            <div class="cs-flex-gap cs-mb-sm">
                <?= render_avatar($user, 'cs-avatar-lg') ?>
                <div>
                    <span class="cs-badge cs-badge-blue"><?= e($user['student_number'] ?? $user['id_number']) ?></span>
                    <h2 class="cs-mt-xs cs-mb-0"><?= e($user['full_name']) ?></h2>
                    <div class="cs-text-muted"><?= e($user['department']) ?> • <?= e($user['program'] ?? 'BSIT') ?> • Year <?= e($user['year_level'] ?? '3') ?></div>
                </div>
            </div>
            <div class="cs-policy-item cs-mb-sm">
                <div class="cs-text-xs cs-text-muted">Email Address</div>
                <div class="cs-text-sm cs-fw-semibold"><?= e($user['email']) ?></div>
            </div>
            <div class="cs-policy-item cs-mb-sm">
                <div class="cs-text-xs cs-text-muted">Contact Phone (AES-256-GCM Encrypted)</div>
                <div class="cs-text-sm cs-fw-semibold"><?= $phone !== '' ? e($phone) : 'Not set yet' ?></div>
            </div>
            <a class="cs-btn cs-w-full cs-btn-sm" href="<?= e(url('portal.php?page=profile')) ?>"><?= icon('user') ?> Update Personal Info</a>
        </section>

        <!-- Middle: Enrollment History + Status Description -->
        <div class="cs-flex-gap cs-w-full">
            <section class="cs-card cs-w-full">
                <h2 class="cs-card-title"><?= icon('calendar') ?> Enrollment History</h2>
                <div class="cs-table-wrap">
                    <table class="cs-table">
                        <thead>
                        <tr>
                            <th>Academic Year / Term</th>
                            <th>Status</th>
                            <th>Date Enlisted</th>
                            <th>Date Enrolled</th>
                        </tr>
                        </thead>
                        <tbody>
                        <?php if (empty($history)): ?>
                            <tr><td colspan="4" class="cs-empty-state">No enrollment history found.</td></tr>
                        <?php else: ?>
                            <?php foreach ($history as $h): ?>
                                <tr>
                                    <td><strong><?= e($h['school_year']) ?></strong><br><span class="cs-text-xs cs-text-muted"><?= e($h['semester']) ?></span></td>
                                    <td><span class="cs-badge <?= status_badge_class((string)$h['status']) ?>"><?= e($h['status']) ?></span></td>
                                    <td><?= e($h['date_enlisted']) ?></td>
                                    <td><?= e($h['date_enrolled'] ?? 'Pending') ?></td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </section>

            <section class="cs-card cs-w-full">
                <h2 class="cs-card-title"><?= icon('info') ?> Enrollment Status Description</h2>
                <div class="cs-grid-2">
                    <div class="cs-policy-item">
                        <span class="cs-badge cs-badge-green">Enrolled</span>
                        <p class="cs-text-xs cs-text-muted cs-mt-xs cs-mb-0">Officially registered and validated for the term.</p>
                    </div>
                    <div class="cs-policy-item">
                        <span class="cs-badge cs-badge-amber">Enlisted</span>
                        <p class="cs-text-xs cs-text-muted cs-mt-xs cs-mb-0">Subjects pre-selected; awaiting final validation.</p>
                    </div>
                    <div class="cs-policy-item">
                        <span class="cs-badge cs-badge-blue">Completed</span>
                        <p class="cs-text-xs cs-text-muted cs-mt-xs cs-mb-0">Prior academic term finished and archived.</p>
                    </div>
                    <div class="cs-policy-item">
                        <span class="cs-badge cs-badge-red">Cancelled</span>
                        <p class="cs-text-xs cs-text-muted cs-mt-xs cs-mb-0">Enlistment cancelled prior to final enrollment.</p>
                    </div>
                </div>
            </section>
        </div>

        <!-- Right: Clearance Table + Red Reminder -->
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('check') ?> Clearance</h2>
            <div class="cs-table-wrap cs-mb-sm">
                <table class="cs-table">
                    <thead>
                    <tr>
                        <th>Office</th>
                        <th>Status</th>
                    </tr>
                    </thead>
                    <tbody>
                    <?php
                    $clearances = [
                        'Registrar Office' => (string)($user['clearance_registrar'] ?? 'Cleared'),
                        'School Library' => (string)($user['clearance_library'] ?? 'Cleared'),
                        'Accounting Office' => (string)($user['clearance_accounting'] ?? 'Cleared'),
                        'CCS Department' => (string)($user['clearance_ccs'] ?? 'Cleared'),
                    ];
                    foreach ($clearances as $office => $st): ?>
                        <tr>
                            <td><?= e($office) ?></td>
                            <td><span class="cs-badge <?= status_badge_class($st) ?>"><?= e($st) ?></span></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
            <div class="cs-red-notice">
                <strong><?= icon('alert') ?> Reminder:</strong> Settle any <em>Pending</em> or <em>Hold</em> clearance items with the respective office before requesting official term documents.
            </div>
        </section>
    </div>
    <?php
}

function render_profile_page(array $user): void
{
    require_role(['student']);
    $phone = decrypt_field($user['phone_encrypted'] ?? null);
    $address = decrypt_field($user['address_encrypted'] ?? null);

    render_banner('Profile / Enlistment', 'Manage your encrypted contact information and review your current enlistment.', 'user');
    ?>
    <div class="cs-grid-2">
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('shield') ?> Saved Student Record (Protected)</h2>
            <div class="cs-flex-gap cs-mb-md">
                <?= render_avatar($user, 'cs-avatar-lg') ?>
                <div>
                    <h3 class="cs-mb-0"><?= e($user['full_name']) ?></h3>
                    <div class="cs-text-muted"><?= e($user['student_number']) ?> • <?= e($user['program']) ?> Year <?= e($user['year_level']) ?> (<?= e($user['student_section']) ?>)</div>
                    <span class="cs-badge <?= status_badge_class((string)$user['enrollment_status']) ?> cs-mt-xs"><?= e($user['enrollment_status']) ?></span>
                </div>
            </div>
            <div class="cs-policy-item cs-mb-sm">
                <div class="cs-text-xs cs-text-muted">Email (Managed by Registrar/Admin)</div>
                <div class="cs-fw-semibold"><?= e($user['email']) ?></div>
            </div>
            <div class="cs-policy-item cs-mb-sm">
                <div class="cs-text-xs cs-text-muted">Saved Phone (Decrypted from AES-256-GCM)</div>
                <div class="cs-fw-semibold"><?= $phone !== '' ? e($phone) : 'No phone saved yet' ?></div>
            </div>
            <div class="cs-policy-item">
                <div class="cs-text-xs cs-text-muted">Saved Address (Decrypted from AES-256-GCM)</div>
                <div class="cs-fw-semibold"><?= $address !== '' ? e($address) : 'No address saved yet' ?></div>
            </div>
        </section>

        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('edit') ?> Update Name, Contact & Photo</h2>
            <p class="cs-text-muted cs-mb-sm">Update your official name, or leave phone and address blank to keep their saved values. Phone and address are encrypted with AES-256-GCM before storage.</p>
            <form method="post" action="<?= e(url('portal.php?page=profile')) ?>" enctype="multipart/form-data" autocomplete="off">
                <?= csrf_field() ?>
                <div class="cs-field">
                    <label for="prof_first_name">First / Given Name</label>
                    <input class="cs-input" type="text" id="prof_first_name" name="first_name" value="<?= e($user['first_name']) ?>" maxlength="80" required autocomplete="given-name">
                </div>
                <div class="cs-field">
                    <label for="prof_surname">Surname / Family Name</label>
                    <input class="cs-input" type="text" id="prof_surname" name="surname" value="<?= e($user['surname']) ?>" maxlength="80" required autocomplete="family-name">
                </div>
                <div class="cs-field">
                    <label for="prof_phone">New Contact Phone</label>
                    <input class="cs-input" type="text" id="prof_phone" name="phone" maxlength="25" autocomplete="off" placeholder="e.g., 0917-555-0192">
                </div>
                <div class="cs-field">
                    <label for="prof_address">New Home Address</label>
                    <textarea class="cs-textarea" id="prof_address" name="address" rows="3" maxlength="250" autocomplete="off" placeholder="Enter your San Pedro / Laguna address"></textarea>
                </div>
                <div class="cs-field">
                    <label for="prof_photo">Profile Photo (PNG, JPG, WEBP up to 2 MB)</label>
                    <input class="cs-input" type="file" id="prof_photo" name="profile_photo" accept=".png,.jpg,.jpeg,.webp">
                </div>
                <button type="submit" class="cs-btn"><?= icon('check') ?> Save Encrypted Profile</button>
            </form>
        </section>
    </div>
    <?php
}

function render_classes_page(array $user): void
{
    require_role(['student']);
    $pdo = db();
    $studentId = (int)($user['student_id'] ?? 0);

    $stmt = $pdo->prepare('
        SELECT c.id AS class_id, sub.code, sub.title, sub.units, c.section_name, c.schedule_text, c.room,
               c.school_year, c.semester, u.full_name AS instructor_name, u.profile_photo AS instructor_photo
        FROM enrollments e
        INNER JOIN classes c ON c.id = e.class_id
        INNER JOIN subjects sub ON sub.id = c.subject_id
        INNER JOIN users u ON u.id = c.instructor_id
        WHERE e.student_id = ? AND e.status = "enrolled"
        ORDER BY sub.code ASC
    ');
    $stmt->execute([$studentId]);
    $classes = $stmt->fetchAll();

    $rightBanner = '<div class="cs-flex-gap">'
        . svg_teaching_illustration()
        . '<button type="button" class="cs-btn cs-btn-secondary cs-btn-sm" data-open-modal="class-schedule-modal">' . icon('calendar') . ' Class Schedule</button>'
        . '</div>';
    render_banner('My Classes', 'Browse your enrolled subjects, schedules, rooms, and assigned instructors.', 'book', $rightBanner);
    ?>
    <div class="cs-card cs-mb-md">
        <div class="cs-field cs-mb-0">
            <label for="cs-class-search">Search Class</label>
            <div class="cs-input-group">
                <span class="cs-input-icon"><?= icon('search') ?></span>
                <input class="cs-input" type="text" id="cs-class-search" autocomplete="off" placeholder="Type subject code, title, room, or instructor...">
            </div>
        </div>
    </div>

    <div class="cs-grid-3">
        <?php foreach ($classes as $c):
            $searchHay = $c['code'] . ' ' . $c['title'] . ' ' . $c['schedule_text'] . ' ' . $c['room'] . ' ' . $c['instructor_name'];
            $instMockUser = ['full_name' => $c['instructor_name'], 'profile_photo' => $c['instructor_photo']];
        ?>
            <article class="cs-class-card" data-class-card data-class-search="<?= e($searchHay) ?>">
                <div class="cs-class-body">
                    <span class="cs-badge cs-badge-blue cs-mb-sm"><?= e($c['code']) ?> • <?= (int)$c['units'] ?> units</span>
                    <h3 class="cs-mt-xs cs-mb-sm"><?= e($c['title']) ?></h3>
                    <div class="cs-text-sm cs-text-muted cs-mb-sm"><?= icon('clock') ?> <?= e($c['schedule_text']) ?></div>
                    <div class="cs-text-sm cs-text-muted"><?= icon('map-pin') ?> <?= e($c['room']) ?> • <?= e($c['section_name']) ?></div>
                </div>
                <div class="cs-class-footer">
                    <div class="cs-flex-gap">
                        <?= render_avatar($instMockUser) ?>
                        <span class="cs-text-sm cs-fw-semibold"><?= e($c['instructor_name']) ?></span>
                    </div>
                    <button type="button" class="cs-btn cs-btn-sm" data-open-modal="class-info-modal-<?= (int)$c['class_id'] ?>">
                        <?= icon('arrow-right') ?> Enter
                    </button>
                </div>
            </article>

            <div class="cs-modal-backdrop" id="class-info-modal-<?= (int)$c['class_id'] ?>" role="dialog" aria-modal="true">
                <div class="cs-modal">
                    <div class="cs-flex-between cs-mb-sm">
                        <h3 class="cs-card-title cs-mb-0"><?= icon('book') ?> <?= e($c['code']) ?> — <?= e($c['title']) ?></h3>
                        <button type="button" class="cs-btn cs-btn-secondary cs-btn-sm" data-close-modal>Close</button>
                    </div>
                    <p class="cs-text-sm"><strong>Instructor:</strong> <?= e($c['instructor_name']) ?></p>
                    <p class="cs-text-sm"><strong>Schedule:</strong> <?= e($c['schedule_text']) ?></p>
                    <p class="cs-text-sm"><strong>Room / Section:</strong> <?= e($c['room']) ?> (<?= e($c['section_name']) ?>)</p>
                    <p class="cs-text-sm cs-text-muted">Placeholder class workspace: course syllabus, lecture schedule, and attendance notes for <?= e($c['school_year']) ?> (<?= e($c['semester']) ?>). Grades are protected in the Documents tab.</p>
                </div>
            </div>
        <?php endforeach; ?>
    </div>

    <div class="cs-card cs-empty-state cs-hidden cs-mt-md" id="cs-class-empty">No enrolled classes match your search.</div>

    <div class="cs-modal-backdrop" id="class-schedule-modal" role="dialog" aria-modal="true">
        <div class="cs-modal">
            <div class="cs-flex-between cs-mb-sm">
                <h3 class="cs-card-title cs-mb-0"><?= icon('calendar') ?> Weekly Class Schedule</h3>
                <button type="button" class="cs-btn cs-btn-secondary cs-btn-sm" data-close-modal>Close</button>
            </div>
            <div class="cs-table-wrap">
                <table class="cs-table">
                    <thead><tr><th>Code</th><th>Schedule</th><th>Room</th></tr></thead>
                    <tbody>
                    <?php foreach ($classes as $c): ?>
                        <tr>
                            <td><strong><?= e($c['code']) ?></strong></td>
                            <td><?= e($c['schedule_text']) ?></td>
                            <td><?= e($c['room']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
    <?php
}

function render_documents_page(array $user): void
{
    require_role(['student']);
    $acad = get_academic_settings();
    $tabs = [
        'cor_eform' => ['label' => 'COR/E-Form', 'icon' => 'file', 'file' => 'COR_E-Form_' . $acad['current_school_year'] . '.pdf', 'protected' => false],
        'term_grades' => ['label' => 'Term Grades', 'icon' => 'clipboard', 'file' => 'Term_Grades_' . $acad['current_school_year'] . '.pdf', 'protected' => true],
        'academic_eval' => ['label' => 'Academic Evaluation', 'icon' => 'graduation', 'file' => 'Academic_Evaluation_' . $acad['current_school_year'] . '.pdf', 'protected' => true],
        'summary_grades' => ['label' => 'Summary of Grades', 'icon' => 'shield', 'file' => 'Summary_of_Grades_' . $acad['current_school_year'] . '.pdf', 'protected' => true],
    ];
    $activeTab = (string)($_GET['tab'] ?? 'cor_eform');
    if (!isset($tabs[$activeTab])) {
        $activeTab = 'cor_eform';
    }
    $currentDoc = $tabs[$activeTab];

    render_banner(
        'Documents & Academic Records',
        'Available records: COR/E-Form, Term Grades, Academic Evaluation, and Summary of Grades.',
        'file'
    );
    ?>
    <div class="cs-red-notice cs-mb-md">
        <strong><?= icon('lock') ?> Grade Password Protection:</strong> Your personal grade password is required every time you view or download Term Grades, Academic Evaluation, or Summary of Grades. CampusShield never remembers your grade password, and 5 failed attempts temporarily lock grade access.
    </div>

    <section class="cs-card">
        <div class="cs-tabs" role="tablist">
            <?php foreach ($tabs as $key => $meta): ?>
                <a class="cs-tab-link <?= $activeTab === $key ? 'is-active' : '' ?>" href="<?= e(url('portal.php?page=documents&tab=' . $key)) ?>">
                    <?= icon($meta['icon']) ?> <?= e($meta['label']) ?>
                </a>
            <?php endforeach; ?>
        </div>

        <div class="cs-table-wrap">
            <table class="cs-table">
                <thead>
                <tr>
                    <th>Name</th>
                    <th>Actions</th>
                </tr>
                </thead>
                <tbody>
                <tr>
                    <td>
                        <div class="cs-flex-gap">
                            <?= icon('file') ?>
                            <strong><?= e($currentDoc['file']) ?></strong>
                            <span class="cs-badge cs-badge-green">Latest</span>
                            <?php if ($currentDoc['protected']): ?>
                                <span class="cs-badge cs-badge-amber"><?= icon('lock') ?> Grade Password Required</span>
                            <?php endif; ?>
                        </div>
                    </td>
                    <td>
                        <?php if ($currentDoc['protected']): ?>
                            <div class="cs-flex-gap">
                                <button type="button" class="cs-btn cs-btn-secondary cs-btn-sm"
                                        data-open-modal="grade-password-modal"
                                        data-doc-type="<?= e($activeTab) ?>"
                                        data-action-type="view"
                                        data-doc-label="<?= e($currentDoc['label']) ?> (View)">
                                    <?= icon('eye') ?> View
                                </button>
                                <button type="button" class="cs-btn cs-btn-sm"
                                        data-open-modal="grade-password-modal"
                                        data-doc-type="<?= e($activeTab) ?>"
                                        data-action-type="download"
                                        data-doc-label="<?= e($currentDoc['label']) ?> (Download PDF)">
                                    <?= icon('download') ?> Download
                                </button>
                            </div>
                        <?php else: ?>
                            <div class="cs-flex-gap">
                                <form method="post" action="<?= e(url('document.php')) ?>" data-no-loading="true">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="document_type" value="<?= e($activeTab) ?>">
                                    <input type="hidden" name="action_type" value="view">
                                    <button type="submit" class="cs-btn cs-btn-secondary cs-btn-sm"><?= icon('eye') ?> View</button>
                                </form>
                                <form method="post" action="<?= e(url('document.php')) ?>" data-no-loading="true">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="document_type" value="<?= e($activeTab) ?>">
                                    <input type="hidden" name="action_type" value="download">
                                    <button type="submit" class="cs-btn cs-btn-sm"><?= icon('download') ?> Download</button>
                                </form>
                            </div>
                        <?php endif; ?>
                    </td>
                </tr>
                </tbody>
            </table>
        </div>
    </section>

    <!-- Grade Password Verification Modal (always empty, never remembered) -->
    <div class="cs-modal-backdrop" id="grade-password-modal" role="dialog" aria-modal="true">
        <div class="cs-modal">
            <div class="cs-flex-between cs-mb-sm">
                <h3 class="cs-card-title cs-mb-0"><?= icon('lock') ?> Verify Grade Password</h3>
                <button type="button" class="cs-btn cs-btn-secondary cs-btn-sm" data-close-modal>Cancel</button>
            </div>
            <p class="cs-text-sm cs-text-muted">Document: <strong data-modal-doc-label>Protected Grade Document</strong></p>
            <form method="post" action="<?= e(url('document.php')) ?>" autocomplete="off" data-always-empty="true" data-no-loading="true">
                <?= csrf_field() ?>
                <input type="hidden" name="document_type" value="">
                <input type="hidden" name="action_type" value="view">
                <div class="cs-field">
                    <label for="modal_grade_password">Enter Grade Password</label>
                    <div class="cs-input-group">
                        <span class="cs-input-icon"><?= icon('key') ?></span>
                        <input class="cs-input" type="password" id="modal_grade_password" name="grade_password" required autocomplete="new-password" placeholder="Enter your grade password">
                        <button type="button" class="cs-pw-toggle" data-toggle-pw="modal_grade_password" aria-label="Show password"><?= icon('eye') ?></button>
                    </div>
                </div>
                <button type="submit" class="cs-btn cs-w-full"><?= icon('shield') ?> Verify & Proceed</button>
            </form>
        </div>
    </div>
    <?php
}

function render_evaluation_page(array $user): void
{
    require_role(['student']);
    $pdo = db();
    $studentId = (int)($user['student_id'] ?? 0);
    $acad = get_academic_settings();
    $sy = (string)$acad['current_school_year'];
    $sem = (string)$acad['current_semester'];

    $stmt = $pdo->prepare('
        SELECT c.id AS class_id, sub.code, sub.title, c.schedule_text,
               u.full_name AS instructor_name, u.profile_photo AS instructor_photo,
               es.id AS submission_id
        FROM enrollments e
        INNER JOIN classes c ON c.id = e.class_id
        INNER JOIN subjects sub ON sub.id = c.subject_id
        INNER JOIN users u ON u.id = c.instructor_id
        LEFT JOIN evaluation_submissions es
            ON es.student_id = e.student_id AND es.class_id = c.id AND es.school_year = ? AND es.semester = ?
        WHERE e.student_id = ? AND e.status = "enrolled"
        ORDER BY sub.code ASC
    ');
    $stmt->execute([$sy, $sem, $studentId]);
    $rows = $stmt->fetchAll();

    render_banner('Class and Faculty Evaluation', 'Your answers are anonymous to instructors and limited to one submission per class per semester.', 'star');

    if ((int)$acad['evaluation_open'] !== 1) {
        echo '<div class="cs-alert cs-alert-warning">' . icon('alert') . '<span>Faculty evaluation is currently closed by the administrator.</span></div>';
    }
    ?>
    <div class="cs-grid-5">
        <?php foreach ($rows as $r):
            $done = !empty($r['submission_id']);
            $instMock = ['full_name' => $r['instructor_name'], 'profile_photo' => $r['instructor_photo']];
        ?>
            <article class="cs-eval-card">
                <div class="cs-eval-top">
                    <div class="cs-text-xs cs-fw-bold"><?= e($r['code']) ?></div>
                    <div class="cs-fw-bold cs-mt-xs"><?= e($r['title']) ?></div>
                    <div class="cs-text-xs cs-mt-xs"><?= e($r['schedule_text']) ?></div>
                </div>
                <div class="cs-eval-bottom">
                    <div class="cs-flex-gap">
                        <?= render_avatar($instMock) ?>
                        <span class="cs-text-sm cs-fw-semibold"><?= e($r['instructor_name']) ?></span>
                    </div>
                    <?php if ($done): ?>
                        <button type="button" class="cs-btn cs-btn-secondary cs-btn-sm cs-w-full" disabled><?= icon('check') ?> Done</button>
                    <?php elseif ((int)$acad['evaluation_open'] !== 1): ?>
                        <button type="button" class="cs-btn cs-btn-secondary cs-btn-sm cs-w-full" disabled><?= icon('lock') ?> Closed</button>
                    <?php else: ?>
                        <button type="button" class="cs-btn cs-btn-sm cs-w-full"
                                data-open-modal="eval-submit-modal"
                                data-class-id="<?= (int)$r['class_id'] ?>"
                                data-class-label="<?= e($r['code'] . ' - ' . $r['title'] . ' (' . $r['instructor_name'] . ')') ?>">
                            <?= icon('star') ?> Evaluate
                        </button>
                    <?php endif; ?>
                </div>
            </article>
        <?php endforeach; ?>
    </div>

    <div class="cs-modal-backdrop" id="eval-submit-modal" role="dialog" aria-modal="true">
        <div class="cs-modal">
            <div class="cs-flex-between cs-mb-sm">
                <h3 class="cs-card-title cs-mb-0"><?= icon('star') ?> Anonymous Evaluation</h3>
                <button type="button" class="cs-btn cs-btn-secondary cs-btn-sm" data-close-modal>Cancel</button>
            </div>
            <p class="cs-text-sm cs-fw-semibold" data-eval-class-label></p>
            <form method="post" action="<?= e(url('portal.php?page=evaluation')) ?>" autocomplete="off" data-always-empty="true">
                <?= csrf_field() ?>
                <input type="hidden" name="class_id" value="">
                <?php
                $criteria = [
                    'q1_mastery' => '1. Subject Mastery',
                    'q2_clarity' => '2. Clarity of Explanation',
                    'q3_fairness' => '3. Fairness in Grading',
                    'q4_engagement' => '4. Student Engagement',
                    'q5_punctuality' => '5. Punctuality & Professionalism',
                ];
                foreach ($criteria as $name => $label): ?>
                    <div class="cs-field">
                        <label for="<?= e($name) ?>"><?= e($label) ?></label>
                        <select class="cs-select" id="<?= e($name) ?>" name="<?= e($name) ?>" required>
                            <option value="">Select rating (1–5)</option>
                            <option value="5">5 - Outstanding</option>
                            <option value="4">4 - Very Satisfactory</option>
                            <option value="3">3 - Satisfactory</option>
                            <option value="2">2 - Fair</option>
                            <option value="1">1 - Needs Improvement</option>
                        </select>
                    </div>
                <?php endforeach; ?>
                <div class="cs-field">
                    <label for="eval_comments">Anonymous Comments (Optional)</label>
                    <textarea class="cs-textarea" id="eval_comments" name="comments" rows="3" maxlength="600" autocomplete="off" placeholder="Share constructive feedback (your identity is not stored)..."></textarea>
                </div>
                <button type="submit" class="cs-btn cs-w-full"><?= icon('check') ?> Submit Anonymous Evaluation</button>
            </form>
        </div>
    </div>
    <?php
}
