<?php
declare(strict_types=1);

/**
 * Shared Portal Pages: Welcome, Change Password, Newsletter, Announcement
 */

function handle_profile_post(array $user): void
{
    $uid = (int)$user['id'];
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

    $upload = handle_secure_image_upload(
        $_FILES['profile_photo'] ?? ['error' => UPLOAD_ERR_NO_FILE],
        'avatar_' . $uid
    );

    if (!$upload['ok'] && !$upload['skip']) {
        set_flash('error', (string)$upload['error']);
        redirect(url('portal.php?page=profile'));
    }
    $updates = [];
    $params = [];
    if ($nameSubmitted && ($firstName !== $user['first_name'] || $surname !== $user['surname'])) {
        $updates[] = 'first_name = ?';
        $updates[] = 'surname = ?';
        $updates[] = 'full_name = ?';
        array_push($params, $firstName, $surname, $firstName . ' ' . $surname);
    }
    if ($upload['ok']) {
        $updates[] = 'profile_photo = ?';
        $params[] = $upload['path'];
    }
    if ($updates === []) {
        set_flash('info', 'No profile changes were submitted.');
        redirect(url('portal.php?page=profile'));
    }

    $params[] = $uid;
    db()->prepare('UPDATE users SET ' . implode(', ', $updates) . ' WHERE id = ?')
        ->execute($params);
    log_security_incident($uid, 'account_profile_updated', 'low', 'User updated their official name or profile photo.');
    set_flash('success', 'Your profile has been updated.');
    redirect(url('portal.php?page=profile'));
}

function render_profile_page(array $user): void
{
    render_banner('My Profile', 'Update your official name and the photo shown in your CampusShield account.', 'user');
    ?>
    <section class="cs-card">
        <h2 class="cs-card-title"><?= icon('user') ?> Account Details</h2>
        <div class="cs-flex-gap cs-mb-md">
            <?= render_avatar($user, 'cs-avatar-lg') ?>
            <div>
                <h3 class="cs-mb-0"><?= e($user['full_name']) ?></h3>
                <div class="cs-text-muted"><?= e(role_label((string)$user['role'])) ?></div>
            </div>
        </div>
        <p class="cs-text-muted cs-mb-sm">Your official name is shown in CampusShield account displays, class rosters, and reports.</p>
        <p class="cs-text-muted cs-mb-sm">Choose a PNG, JPG, or WEBP image up to 2 MB.</p>
        <form method="post" action="<?= e(url('portal.php?page=profile')) ?>" enctype="multipart/form-data" autocomplete="off">
            <?= csrf_field() ?>
            <div class="cs-field">
                <label for="profile_first_name">First / Given Name</label>
                <input class="cs-input" type="text" id="profile_first_name" name="first_name" value="<?= e($user['first_name']) ?>" maxlength="80" required autocomplete="given-name">
            </div>
            <div class="cs-field">
                <label for="profile_surname">Surname / Family Name</label>
                <input class="cs-input" type="text" id="profile_surname" name="surname" value="<?= e($user['surname']) ?>" maxlength="80" required autocomplete="family-name">
            </div>
            <div class="cs-field">
                <label for="profile_photo">New Profile Photo</label>
                <input class="cs-input" type="file" id="profile_photo" name="profile_photo" accept="image/png,image/jpeg,image/webp">
            </div>
            <button type="submit" class="cs-btn"><?= icon('check') ?> Save Profile</button>
        </form>
    </section>
    <?php
}

function handle_change_password_post(array $user): void
{
    $pdo = db();
    $uid = (int)$user['id'];
    $action = (string)($_POST['pw_action'] ?? 'login_pw');

    if ($action === 'login_pw') {
        $current = (string)($_POST['current_password'] ?? '');
        $newPw = (string)($_POST['new_password'] ?? '');
        $confirm = (string)($_POST['confirm_password'] ?? '');

        if ($current === '' || $newPw === '' || $confirm === '') {
            set_flash('error', 'All login password fields are required.');
            redirect(url('portal.php?page=change_password'));
        }
        if (!password_verify($current, (string)$user['password_hash'])) {
            log_security_incident($uid, 'password_change_failed', 'medium', 'Incorrect current login password entered during password update.');
            set_flash('error', 'Current login password is incorrect.');
            redirect(url('portal.php?page=change_password'));
        }
        if ($newPw !== $confirm) {
            set_flash('error', 'New login password and confirmation do not match.');
            redirect(url('portal.php?page=change_password'));
        }
        if (password_verify($newPw, (string)$user['password_hash'])) {
            set_flash('error', 'New login password must be different from your current/default password.');
            redirect(url('portal.php?page=change_password'));
        }

        $policyErr = validate_password_policy($newPw, $user);
        if ($policyErr !== null) {
            set_flash('error', $policyErr);
            redirect(url('portal.php?page=change_password'));
        }

        $hash = password_hash($newPw, PASSWORD_DEFAULT);
        $upd = $pdo->prepare('UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?');
        $upd->execute([$hash, $uid]);
        log_security_incident($uid, 'password_changed', 'low', 'User updated login password.');
        set_flash('success', 'Your login password has been updated.');
        redirect(url('portal.php?page=change_password'));
    }

    if ($action === 'grade_pw') {
        if ($user['role'] !== 'student') {
            log_security_incident($uid, 'unauthorized_action', 'high', 'Non-student attempted to change a student grade password.');
            set_flash('error', 'Only student accounts have a grade viewing password.');
            redirect(url('portal.php?page=change_password'));
        }

        $current = (string)($_POST['current_grade_password'] ?? '');
        $newPw = (string)($_POST['new_grade_password'] ?? '');
        $confirm = (string)($_POST['confirm_grade_password'] ?? '');

        if ($current === '' || $newPw === '' || $confirm === '') {
            set_flash('error', 'All grade password fields are required.');
            redirect(url('portal.php?page=change_password'));
        }
        if (empty($user['grade_password_hash']) || !password_verify($current, (string)$user['grade_password_hash'])) {
            log_security_incident($uid, 'grade_pw_change_failed', 'medium', 'Incorrect current grade password entered during update.');
            set_flash('error', 'Current grade password is incorrect.');
            redirect(url('portal.php?page=change_password'));
        }
        if ($newPw !== $confirm) {
            set_flash('error', 'New grade password and confirmation do not match.');
            redirect(url('portal.php?page=change_password'));
        }
        if (password_verify($newPw, (string)$user['grade_password_hash'])) {
            set_flash('error', 'New grade password must be different from your current/default grade password.');
            redirect(url('portal.php?page=change_password'));
        }
        if (password_verify($newPw, (string)$user['password_hash'])) {
            set_flash('error', 'For stronger protection, your grade password must not be the same as your login password.');
            redirect(url('portal.php?page=change_password'));
        }

        $policyErr = validate_password_policy($newPw, $user);
        if ($policyErr !== null) {
            set_flash('error', $policyErr);
            redirect(url('portal.php?page=change_password'));
        }

        $hash = password_hash($newPw, PASSWORD_DEFAULT);
        $upd = $pdo->prepare('UPDATE users SET grade_password_hash = ?, must_change_grade_password = 0, grade_failed_attempts = 0, grade_locked_until = NULL WHERE id = ?');
        $upd->execute([$hash, $uid]);
        log_security_incident($uid, 'grade_password_changed', 'low', 'Student updated personal grade viewing password.');
        set_flash('success', 'Your grade viewing password has been updated. Remember: you will enter it every time you view or download grades.');
        redirect(url('portal.php?page=change_password'));
    }
}

function render_change_password_page(array $user): void
{
    render_banner(
        'Change Passwords',
        'Protect your account and academic records with a strong password (minimum 10 characters, no surname or ID number).',
        'key'
    );

    if ((int)$user['must_change_password'] === 1) {
        echo '<div class="cs-alert cs-alert-warning" role="alert">'
            . icon('alert')
            . '<span><strong>Action Required:</strong> Please change your default/temporary login password now to unlock the rest of the portal.</span>'
            . '</div>';
    }
    echo '<div class="' . ($user['role'] === 'student' ? 'cs-grid-2' : 'cs-card') . '">';
    ?>
    <section class="cs-card">
        <h2 class="cs-card-title"><?= icon('lock') ?> Update Login Password</h2>
        <form method="post" action="<?= e(url('portal.php?page=change_password')) ?>" autocomplete="off" data-always-empty="true">
            <?= csrf_field() ?>
            <input type="hidden" name="pw_action" value="login_pw">

            <div class="cs-field">
                <label for="current_password">Current Login Password</label>
                <div class="cs-input-group">
                    <span class="cs-input-icon"><?= icon('lock') ?></span>
                    <input class="cs-input" type="password" id="current_password" name="current_password" required autocomplete="new-password">
                    <button type="button" class="cs-pw-toggle" data-toggle-pw="current_password" aria-label="Show password"><?= icon('eye') ?></button>
                </div>
            </div>

            <div class="cs-field">
                <label for="new_password">New Login Password (min 10 chars)</label>
                <div class="cs-input-group">
                    <span class="cs-input-icon"><?= icon('key') ?></span>
                    <input class="cs-input" type="password" id="new_password" name="new_password" minlength="10" required autocomplete="new-password">
                    <button type="button" class="cs-pw-toggle" data-toggle-pw="new_password" aria-label="Show password"><?= icon('eye') ?></button>
                </div>
            </div>

            <div class="cs-field">
                <label for="confirm_password">Confirm New Login Password</label>
                <div class="cs-input-group">
                    <span class="cs-input-icon"><?= icon('check') ?></span>
                    <input class="cs-input" type="password" id="confirm_password" name="confirm_password" minlength="10" required autocomplete="new-password">
                    <button type="button" class="cs-pw-toggle" data-toggle-pw="confirm_password" aria-label="Show password"><?= icon('eye') ?></button>
                </div>
            </div>

            <button type="submit" class="cs-btn"><?= icon('check') ?> Save Login Password</button>
        </form>
    </section>

    <?php if ($user['role'] === 'student'): ?>
    <section class="cs-card">
        <h2 class="cs-card-title"><?= icon('shield') ?> Update Grade Viewing Password</h2>
        <p class="cs-text-muted cs-mb-sm">Required every time you view or download Term Grades, Academic Evaluation, or Summary of Grades. Never shared or remembered.</p>
        <form method="post" action="<?= e(url('portal.php?page=change_password')) ?>" autocomplete="off" data-always-empty="true">
            <?= csrf_field() ?>
            <input type="hidden" name="pw_action" value="grade_pw">

            <div class="cs-field">
                <label for="current_grade_password">Current Grade Password</label>
                <div class="cs-input-group">
                    <span class="cs-input-icon"><?= icon('lock') ?></span>
                    <input class="cs-input" type="password" id="current_grade_password" name="current_grade_password" required autocomplete="new-password">
                    <button type="button" class="cs-pw-toggle" data-toggle-pw="current_grade_password" aria-label="Show password"><?= icon('eye') ?></button>
                </div>
            </div>

            <div class="cs-field">
                <label for="new_grade_password">New Grade Password (min 10 chars)</label>
                <div class="cs-input-group">
                    <span class="cs-input-icon"><?= icon('key') ?></span>
                    <input class="cs-input" type="password" id="new_grade_password" name="new_grade_password" minlength="10" required autocomplete="new-password">
                    <button type="button" class="cs-pw-toggle" data-toggle-pw="new_grade_password" aria-label="Show password"><?= icon('eye') ?></button>
                </div>
            </div>

            <div class="cs-field">
                <label for="confirm_grade_password">Confirm New Grade Password</label>
                <div class="cs-input-group">
                    <span class="cs-input-icon"><?= icon('check') ?></span>
                    <input class="cs-input" type="password" id="confirm_grade_password" name="confirm_grade_password" minlength="10" required autocomplete="new-password">
                    <button type="button" class="cs-pw-toggle" data-toggle-pw="confirm_grade_password" aria-label="Show password"><?= icon('eye') ?></button>
                </div>
            </div>

            <button type="submit" class="cs-btn"><?= icon('shield') ?> Save Grade Password</button>
        </form>
    </section>
    <?php endif; ?>
    <?php
    echo '</div>';
}

function render_welcome_page(array $user): void
{
    $theme = get_appearance_settings();
    $pdo = db();
    $latest = $pdo->query("
        SELECT a.*, u.full_name AS author_name, u.role AS author_role
        FROM announcements a
        LEFT JOIN users u ON u.id = a.posted_by
        WHERE a.category = 'announcement' AND a.is_published = 1
        ORDER BY a.published_at DESC
        LIMIT 1
    ")->fetch();

    render_banner((string)$theme['welcome_title'], (string)$theme['welcome_subtitle'], 'hand');

    $features = match ($user['role']) {
        'system_administrator' => [
            ['icon' => 'users', 'text' => 'Review pending sign-ups, roles, and password reset requests'],
            ['icon' => 'shield', 'text' => 'Verify tamper-evident grade audit logs and inspect incidents'],
            ['icon' => 'palette', 'text' => 'Customize portal colors, logos, and welcome texts'],
            ['icon' => 'database', 'text' => 'Export offline database backups anytime'],
        ],
        'registrar' => [
            ['icon' => 'users', 'text' => 'Maintain student profiles, enrollment status, and clearances'],
            ['icon' => 'book', 'text' => 'Manage subjects, class offerings, and student enrollments'],
            ['icon' => 'key', 'text' => 'Reset student grade passwords after identity verification'],
            ['icon' => 'file', 'text' => 'Generate official enrollment and clearance reports'],
        ],
        'department_head' => [
            ['icon' => 'book', 'text' => 'Monitor CCS class offerings and faculty assignments'],
            ['icon' => 'clipboard', 'text' => 'Track academic performance and grade completion'],
            ['icon' => 'star', 'text' => 'Review anonymous aggregated faculty evaluation reports'],
        ],
        'instructor' => [
            ['icon' => 'book', 'text' => 'Access your assigned subject classes and student rosters'],
            ['icon' => 'edit', 'text' => 'Encode and update student grades with a required audit reason'],
            ['icon' => 'star', 'text' => 'View anonymous aggregated evaluation summaries'],
        ],
        default => [
            ['icon' => 'dashboard', 'text' => 'Check your enrollment history and office clearances'],
            ['icon' => 'book', 'text' => 'Browse your enrolled classes, schedules, and instructors'],
            ['icon' => 'file', 'text' => 'View and download COR and password-protected grade reports'],
            ['icon' => 'star', 'text' => 'Submit anonymous faculty evaluations once per semester'],
        ],
    };
    ?>
    <div class="cs-grid-3">
        <!-- Column 1: Latest Announcement -->
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('megaphone') ?> Latest Announcement</h2>
            <?php if ($latest): ?>
                <span class="cs-badge cs-badge-blue cs-mb-sm"><?= e(date('M d, Y', strtotime((string)$latest['published_at']))) ?></span>
                <h3 class="cs-mt-xs cs-mb-sm"><?= e($latest['title']) ?></h3>
                <p class="cs-text-muted cs-mb-sm">Posted by <?= e($latest['author_name'] ?? 'School Administration') ?> (<?= e(role_label((string)($latest['author_role'] ?? 'system_administrator'))) ?>)</p>
                <p><?= e($latest['summary']) ?></p>
                <div class="cs-mt-sm">
                    <a class="cs-btn cs-btn-sm" href="<?= e(url('portal.php?page=announcement&read=' . (int)$latest['id'])) ?>">
                        <?= icon('arrow-right') ?> Read Announcement
                    </a>
                </div>
            <?php else: ?>
                <p class="cs-empty-state">No announcements posted yet.</p>
            <?php endif; ?>
        </section>

        <!-- Column 2: What can you do here? + Policies and Guidelines -->
        <div class="cs-flex-gap cs-w-full">
            <section class="cs-card cs-w-full">
                <h2 class="cs-card-title"><?= icon('shield') ?> What can you do here?</h2>
                <p class="cs-text-muted cs-mb-sm">Security-first academic tools tailored for your role.</p>
                <div class="cs-flex-gap">
                    <?php foreach ($features as $f): ?>
                        <div class="cs-policy-item cs-w-full cs-flex-gap">
                            <?= icon($f['icon']) ?>
                            <span class="cs-text-sm"><?= e($f['text']) ?></span>
                        </div>
                    <?php endforeach; ?>
                </div>
            </section>

            <section class="cs-card cs-w-full">
                <h2 class="cs-card-title"><?= icon('file') ?> Policies and Guidelines</h2>
                <div class="cs-flex-gap">
                    <div class="cs-policy-item cs-w-full cs-flex-between">
                        <span class="cs-text-sm cs-fw-semibold">Data Privacy Policy (RA 10173 Draft)</span>
                        <button type="button" class="cs-btn cs-btn-secondary cs-btn-sm" data-open-modal="policy-privacy-modal">
                            <?= icon('eye') ?> Read Policy
                        </button>
                    </div>
                    <div class="cs-policy-item cs-w-full cs-flex-between">
                        <span class="cs-text-sm cs-fw-semibold">Password & Grade Access Rules</span>
                        <button type="button" class="cs-btn cs-btn-secondary cs-btn-sm" data-open-modal="policy-security-modal">
                            <?= icon('eye') ?> Read Policy
                        </button>
                    </div>
                </div>
            </section>
        </div>

        <!-- Column 3: What's New? + Upcoming App Maintenance -->
        <div class="cs-flex-gap cs-w-full">
            <section class="cs-card cs-w-full">
                <h2 class="cs-card-title"><?= icon('newspaper') ?> What's New?</h2>
                <div class="cs-policy-item cs-mb-sm">
                    <div class="cs-flex-between">
                        <strong>CampusShield v<?= e(APP_VERSION) ?></strong>
                        <span class="cs-badge cs-badge-green">Latest</span>
                    </div>
                    <p class="cs-text-muted cs-mt-xs cs-mb-0">Added grade password verification gate, AES-256-GCM encrypted student contact records, and chained HMAC grade audit logs.</p>
                </div>
                <div class="cs-policy-item">
                    <div class="cs-flex-between">
                        <strong>Offline Architecture</strong>
                        <span class="cs-badge cs-badge-slate">Local XAMPP</span>
                    </div>
                    <p class="cs-text-muted cs-mt-xs cs-mb-0">Zero external CDNs or cloud dependencies; local icons, fonts, and keys stored safely outside web root.</p>
                </div>
            </section>

            <section class="cs-card cs-w-full">
                <h2 class="cs-card-title"><?= icon('clock') ?> Upcoming App Maintenance</h2>
                <div class="cs-alert cs-alert-info cs-mb-0">
                    <?= icon('info') ?>
                    <div>
                        <strong>Weekly Offline Backup Window</strong><br>
                        <span class="cs-text-sm">Sample schedule: Every Friday, 6:00 PM – 6:30 PM (Asia/Manila) for database backup & HMAC audit verification.</span>
                    </div>
                </div>
            </section>
        </div>
    </div>

    <!-- Policy Modals -->
    <div class="cs-modal-backdrop" id="policy-privacy-modal" role="dialog" aria-modal="true">
        <div class="cs-modal">
            <div class="cs-flex-between cs-mb-sm">
                <h3 class="cs-card-title cs-mb-0"><?= icon('shield') ?> Data Privacy Policy (RA 10173 Draft)</h3>
                <button type="button" class="cs-btn cs-btn-secondary cs-btn-sm" data-close-modal>Close</button>
            </div>
            <p class="cs-text-sm">In compliance with the Philippine Data Privacy Act of 2012 (Republic Act No. 10173), St. Louis Anne Colleges of San Pedro, Laguna collects only the minimum personal and academic data needed for enrollment, grading, clearance, and institutional records.</p>
            <p class="cs-text-sm">Sensitive contact details (phone and home address) are encrypted at rest using AES-256-GCM. Access to grades requires explicit grade password verification and is logged in an insert-only audit trail.</p>
            <a class="cs-btn cs-btn-sm" href="<?= e(url('public.php?page=privacy')) ?>"><?= icon('globe') ?> View Full Privacy Notice</a>
        </div>
    </div>

    <div class="cs-modal-backdrop" id="policy-security-modal" role="dialog" aria-modal="true">
        <div class="cs-modal">
            <div class="cs-flex-between cs-mb-sm">
                <h3 class="cs-card-title cs-mb-0"><?= icon('lock') ?> Password & Grade Access Rules</h3>
                <button type="button" class="cs-btn cs-btn-secondary cs-btn-sm" data-close-modal>Close</button>
            </div>
            <ul class="cs-text-sm">
                <li>Passwords must be at least 10 characters and must not contain your surname, ID number, or username.</li>
                <li>Accounts temporarily lock for 15 minutes after 5 consecutive failed login or grade password attempts.</li>
                <li>Sessions automatically expire after 10 minutes of inactivity.</li>
                <li>Students must enter their personal grade password on every grade view or PDF download.</li>
            </ul>
        </div>
    </div>
    <?php
}

function handle_news_post_common(array $user, string $category): void
{
    if (!in_array($user['role'], ['system_administrator', 'registrar', 'department_head'], true)) {
        log_security_incident((int)$user['id'], 'unauthorized_post', 'high', "Role {$user['role']} attempted to publish a {$category}.");
        set_flash('error', 'Only authorized officers can publish posts.');
        redirect(url('portal.php?page=' . $category));
    }

    $title = trim((string)($_POST['title'] ?? ''));
    $summary = trim((string)($_POST['summary'] ?? ''));
    $body = trim((string)($_POST['body'] ?? ''));

    if ($title === '' || $summary === '' || $body === '') {
        set_flash('error', 'Title, summary, and content are required.');
        redirect(url('portal.php?page=' . $category));
    }

    $ins = db()->prepare('INSERT INTO announcements (category, title, summary, body, posted_by, is_published) VALUES (?, ?, ?, ?, ?, 1)');
    $ins->execute([$category, substr($title, 0, 180), substr($summary, 0, 300), $body, (int)$user['id']]);
    set_flash('success', ucfirst($category) . ' published.');
    redirect(url('portal.php?page=' . $category));
}

function handle_newsletter_post(array $user): void
{
    handle_news_post_common($user, 'newsletter');
}

function handle_announcement_post(array $user): void
{
    handle_news_post_common($user, 'announcement');
}

function render_news_page_common(array $user, string $category, string $heading, string $subtitle, string $iconName): void
{
    $pdo = db();
    $q = trim((string)($_GET['q'] ?? ''));
    $readId = (int)($_GET['read'] ?? 0);

    render_banner($heading, $subtitle, $iconName);

    if ($readId > 0) {
        $stmt = $pdo->prepare('SELECT a.*, u.full_name AS author_name, u.role AS author_role FROM announcements a LEFT JOIN users u ON u.id = a.posted_by WHERE a.id = ? AND a.category = ? AND a.is_published = 1 LIMIT 1');
        $stmt->execute([$readId, $category]);
        $article = $stmt->fetch();
        if ($article) {
            ?>
            <article class="cs-card cs-mb-md">
                <div class="cs-flex-between cs-mb-sm">
                    <span class="cs-badge cs-badge-blue"><?= e(ucfirst($category)) ?> • <?= e(date('M d, Y h:i A', strtotime((string)$article['published_at']))) ?></span>
                    <a class="cs-btn cs-btn-secondary cs-btn-sm" href="<?= e(url('portal.php?page=' . $category)) ?>">Back to List</a>
                </div>
                <h2 class="cs-mt-xs cs-mb-sm"><?= e($article['title']) ?></h2>
                <p class="cs-text-muted cs-mb-sm">Posted by <?= e($article['author_name'] ?? 'School Administration') ?> (<?= e(role_label((string)($article['author_role'] ?? 'system_administrator'))) ?>)</p>
                <p class="cs-fw-semibold"><?= e($article['summary']) ?></p>
                <p><?= nl2br(e($article['body'])) ?></p>
            </article>
            <?php
        }
    }

    $canPublish = in_array($user['role'], ['system_administrator', 'registrar', 'department_head'], true);
    ?>
    <div class="cs-card cs-mb-md cs-flex-between">
        <form method="get" action="<?= e(url('portal.php')) ?>" class="cs-flex-gap" autocomplete="off">
            <input type="hidden" name="page" value="<?= e($category) ?>">
            <input class="cs-input" type="text" name="q" value="<?= e($q) ?>" placeholder="Search <?= e($category) ?>s..." autocomplete="off">
            <button type="submit" class="cs-btn cs-btn-sm"><?= icon('search') ?> Search</button>
            <?php if ($q !== ''): ?>
                <a class="cs-btn cs-btn-secondary cs-btn-sm" href="<?= e(url('portal.php?page=' . $category)) ?>">Clear</a>
            <?php endif; ?>
        </form>
        <?php if ($canPublish): ?>
            <button type="button" class="cs-btn cs-btn-sm" data-open-modal="publish-post-modal"><?= icon('plus') ?> Publish <?= e(ucfirst($category)) ?></button>
        <?php endif; ?>
    </div>
    <?php

    $where = 'a.category = ? AND a.is_published = 1';
    $params = [$category];
    if ($q !== '') {
        $where .= ' AND (a.title LIKE ? OR a.summary LIKE ? OR a.body LIKE ?)';
        $like = '%' . $q . '%';
        $params[] = $like;
        $params[] = $like;
        $params[] = $like;
    }

    $countStmt = $pdo->prepare("SELECT COUNT(*) FROM announcements a WHERE {$where}");
    $countStmt->execute($params);
    $pager = paginate_calc((int)$countStmt->fetchColumn(), 6);

    $listStmt = $pdo->prepare("
        SELECT a.*, u.full_name AS author_name, u.role AS author_role
        FROM announcements a
        LEFT JOIN users u ON u.id = a.posted_by
        WHERE {$where}
        ORDER BY a.published_at DESC
        LIMIT {$pager['per_page']} OFFSET {$pager['offset']}
    ");
    $listStmt->execute($params);
    $items = $listStmt->fetchAll();

    if (empty($items)) {
        echo '<div class="cs-card cs-empty-state">No ' . e($category) . 's found matching your search.</div>';
    } else {
        echo '<div class="cs-grid-3">';
        foreach ($items as $item) {
            ?>
            <article class="cs-card">
                <div class="cs-flex-between cs-mb-sm">
                    <span class="cs-badge cs-badge-blue"><?= e(ucfirst($category)) ?></span>
                    <span class="cs-text-xs cs-text-muted"><?= e(date('M d, Y', strtotime((string)$item['published_at']))) ?></span>
                </div>
                <h3 class="cs-mt-xs cs-mb-sm"><?= e($item['title']) ?></h3>
                <p class="cs-text-muted cs-text-sm"><?= e($item['summary']) ?></p>
                <div class="cs-flex-between cs-mt-sm">
                    <span class="cs-text-xs cs-text-muted">By <?= e($item['author_name'] ?? 'Administration') ?></span>
                    <a class="cs-btn cs-btn-secondary cs-btn-sm" href="<?= e(url('portal.php?page=' . $category . '&read=' . (int)$item['id'])) ?>">
                        <?= icon('eye') ?> Read More
                    </a>
                </div>
            </article>
            <?php
        }
        echo '</div>';
        render_pagination($pager, url('portal.php?page=' . $category . ($q !== '' ? '&q=' . urlencode($q) : '')));
    }

    if ($canPublish): ?>
    <div class="cs-modal-backdrop" id="publish-post-modal" role="dialog" aria-modal="true">
        <div class="cs-modal">
            <div class="cs-flex-between cs-mb-sm">
                <h3 class="cs-card-title cs-mb-0"><?= icon($iconName) ?> Publish <?= e(ucfirst($category)) ?></h3>
                <button type="button" class="cs-btn cs-btn-secondary cs-btn-sm" data-close-modal>Close</button>
            </div>
            <form method="post" action="<?= e(url('portal.php?page=' . $category)) ?>" autocomplete="off" data-always-empty="true">
                <?= csrf_field() ?>
                <div class="cs-field">
                    <label for="post_title">Title</label>
                    <input class="cs-input" type="text" id="post_title" name="title" maxlength="180" required autocomplete="off">
                </div>
                <div class="cs-field">
                    <label for="post_summary">Short Summary</label>
                    <input class="cs-input" type="text" id="post_summary" name="summary" maxlength="300" required autocomplete="off">
                </div>
                <div class="cs-field">
                    <label for="post_body">Full Content</label>
                    <textarea class="cs-textarea" id="post_body" name="body" rows="5" required autocomplete="off"></textarea>
                </div>
                <button type="submit" class="cs-btn cs-w-full"><?= icon('check') ?> Publish</button>
            </form>
        </div>
    </div>
    <?php endif;
}

function render_newsletter_page(array $user): void
{
    render_news_page_common($user, 'newsletter', 'CampusShield Newsletter', 'School updates, privacy highlights, and system notices.', 'newspaper');
}

function render_announcement_page(array $user): void
{
    render_news_page_common($user, 'announcement', 'School Announcements', 'Official advisories, schedules, and student reminders.', 'megaphone');
}
