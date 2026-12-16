<?php
declare(strict_types=1);

/**
 * Common Portal Pages: Welcome, Change Password, Newsletter & Announcement
 */

function handle_common_post(array $user, string $page): bool
{
    $pdo = db();
    $action = (string)($_POST['action'] ?? '');

    if ($page === 'change_password' && $action === 'change_login_password') {
        $current = (string)($_POST['current_password'] ?? '');
        $newPw = (string)($_POST['new_password'] ?? '');
        $confirm = (string)($_POST['confirm_password'] ?? '');

        if (!password_verify($current, (string)$user['password_hash'])) {
            set_flash('error', 'Current login password is incorrect.');
            redirect(url('portal.php?page=change_password'));
        }
        if ($newPw !== $confirm) {
            set_flash('error', 'New password and confirmation do not match.');
            redirect(url('portal.php?page=change_password'));
        }
        if ($newPw === $current) {
            set_flash('error', 'New password must be different from your current password.');
            redirect(url('portal.php?page=change_password'));
        }
        $err = validate_password_policy($newPw, $user);
        if ($err !== null) {
            set_flash('error', $err);
            redirect(url('portal.php?page=change_password'));
        }

        $upd = $pdo->prepare('UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?');
        $upd->execute([password_hash($newPw, PASSWORD_DEFAULT), (int)$user['id']]);
        log_security_incident((int)$user['id'], 'password_changed', 'low', 'User updated login password.');
        set_flash('success', 'Login password updated successfully.');
        redirect(url('portal.php?page=welcome'));
    }

    if ($page === 'change_password' && $action === 'change_grade_password' && $user['role'] === 'student') {
        $current = (string)($_POST['current_grade_password'] ?? '');
        $newPw = (string)($_POST['new_grade_password'] ?? '');
        $confirm = (string)($_POST['confirm_grade_password'] ?? '');

        if (!empty($user['grade_password_hash']) && !password_verify($current, (string)$user['grade_password_hash'])) {
            set_flash('error', 'Current grade password is incorrect.');
            redirect(url('portal.php?page=change_password'));
        }
        if ($newPw !== $confirm) {
            set_flash('error', 'New grade password and confirmation do not match.');
            redirect(url('portal.php?page=change_password'));
        }
        $err = validate_password_policy($newPw, $user);
        if ($err !== null) {
            set_flash('error', $err);
            redirect(url('portal.php?page=change_password'));
        }

        $upd = $pdo->prepare('UPDATE users SET grade_password_hash = ?, must_change_grade_password = 0, grade_failed_attempts = 0, grade_locked_until = NULL WHERE id = ?');
        $upd->execute([password_hash($newPw, PASSWORD_DEFAULT), (int)$user['id']]);
        log_security_incident((int)$user['id'], 'grade_password_changed', 'low', 'Student updated grade password.');
        set_flash('success', 'Grade password updated successfully.');
        redirect(url('portal.php?page=documents'));
    }

    if (in_array($page, ['announcement', 'newsletter'], true) && $action === 'create_post') {
        if (!in_array($user['role'], ['system_administrator', 'registrar', 'department_head'], true)) {
            log_security_incident((int)$user['id'], 'unauthorized_post_create', 'high', 'Unauthorized attempt to publish announcement/newsletter.');
            set_flash('error', 'Only authorized officers can publish announcements or newsletters.');
            redirect(url('portal.php?page=' . $page));
        }
        $cat = $page === 'newsletter' ? 'newsletter' : 'announcement';
        $title = trim((string)($_POST['title'] ?? ''));
        $summary = trim((string)($_POST['summary'] ?? ''));
        $body = trim((string)($_POST['body'] ?? ''));
        if ($title === '' || $summary === '' || $body === '') {
            set_flash('error', 'Title, summary, and full content are required.');
            redirect(url('portal.php?page=' . $page));
        }
        $ins = $pdo->prepare('INSERT INTO announcements (category, title, summary, body, posted_by) VALUES (?, ?, ?, ?, ?)');
        $ins->execute([$cat, substr($title, 0, 180), substr($summary, 0, 300), $body, (int)$user['id']]);
        set_flash('success', ucfirst($cat) . ' published.');
        redirect(url('portal.php?page=' . $page));
    }

    return false;
}

function render_welcome_page(array $user): void
{
    $theme = get_appearance_settings();
    $latest = db()->query('SELECT a.*, u.full_name AS author_name FROM announcements a LEFT JOIN users u ON u.id = a.posted_by WHERE a.is_published = 1 ORDER BY a.published_at DESC LIMIT 1')->fetch();

    render_banner($theme['welcome_title'], $theme['welcome_subtitle'], 'hand');
    ?>
    <div class="cs-grid-3">
        <!-- Column 1: Latest Announcement -->
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('megaphone') ?> Latest Announcement</h2>
            <?php if ($latest): ?>
                <span class="cs-badge cs-badge-blue" style="margin-bottom:0.6rem;"><?= e(ucfirst($latest['category'])) ?></span>
                <h3 style="margin:0.35rem 0 0.4rem;font-size:1.05rem;"><?= e($latest['title']) ?></h3>
                <p style="font-size:0.8rem;color:var(--cs-muted);margin:0 0 0.75rem;">
                    <?= icon('calendar') ?> <?= e(date('M d, Y h:i A', strtotime((string)$latest['published_at']))) ?>
                    • By <?= e($latest['author_name'] ?? 'Administration') ?>
                </p>
                <p style="font-size:0.9rem;color:var(--cs-text);margin:0 0 1rem;"><?= e($latest['body']) ?></p>
                <a class="cs-btn cs-btn-sm cs-btn-secondary" href="<?= e(url('portal.php?page=announcement')) ?>">
                    <?= icon('arrow-right') ?> View All Announcements
                </a>
            <?php else: ?>
                <p style="color:var(--cs-muted);">No announcements posted yet.</p>
            <?php endif; ?>
        </section>

        <!-- Column 2: What can you do here? + Policies & Guidelines -->
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('info') ?> What can you do here?</h2>
            <p style="font-size:0.88rem;color:var(--cs-muted);margin-top:0;">Securely access your academic records with multi-layer protection.</p>
            <ul style="list-style:none;padding:0;margin:0 0 1.25rem;display:grid;gap:0.6rem;font-size:0.9rem;">
                <li><?= icon('user') ?> Review profile &amp; encrypted contact details</li>
                <li><?= icon('book') ?> View class schedules &amp; subject enrollments</li>
                <li><?= icon('lock') ?> Unlock protected grade documents with your grade password</li>
                <li><?= icon('star') ?> Submit anonymous faculty evaluations</li>
            </ul>

            <h3 class="cs-card-title" style="border-top:1px solid var(--cs-border);padding-top:1rem;">
                <?= icon('shield') ?> Policies and Guidelines
            </h3>
            <div style="display:grid;gap:0.55rem;">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                    <span style="font-size:0.88rem;">Password &amp; Grade Access Policy</span>
                    <button type="button" class="cs-btn cs-btn-sm cs-btn-secondary" data-open-modal="cs-policy-modal-1"><?= icon('file') ?> Read Policy</button>
                </div>
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                    <span style="font-size:0.88rem;">Data Privacy Notice (RA 10173 Draft)</span>
                    <a class="cs-btn cs-btn-sm cs-btn-secondary" href="<?= e(url('public.php?page=privacy')) ?>"><?= icon('file') ?> Read Policy</a>
                </div>
            </div>
        </section>

        <!-- Column 3: What's New? + Upcoming App Maintenance -->
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('check') ?> What's New?</h2>
            <div style="display:grid;gap:0.75rem;margin-bottom:1.25rem;font-size:0.88rem;">
                <div style="padding:0.65rem;background:#F8FAFC;border-radius:10px;border:1px solid var(--cs-border);">
                    <strong>v<?= e(APP_VERSION) ?> — Security Hardened Release</strong>
                    <div style="color:var(--cs-muted);">Chained HMAC grade audit log, AES-256-GCM PII encryption, and automatic form reset on navigation.</div>
                </div>
                <div style="padding:0.65rem;background:#F8FAFC;border-radius:10px;border:1px solid var(--cs-border);">
                    <strong>v0.9.0 — Grade Password Gate</strong>
                    <div style="color:var(--cs-muted);">Per-request server-side grade password verification with 5-attempt lockout.</div>
                </div>
            </div>

            <h3 class="cs-card-title" style="border-top:1px solid var(--cs-border);padding-top:1rem;">
                <?= icon('clock') ?> Upcoming App Maintenance
            </h3>
            <div class="cs-alert cs-alert-warning" style="margin-bottom:0;">
                <?= icon('alert') ?>
                <div style="font-size:0.85rem;">
                    <strong>Scheduled Backup Window</strong><br>
                    Offline database backup &amp; audit verification every Friday, 6:00 PM – 6:30 PM (Asia/Manila).
                </div>
            </div>
        </section>
    </div>

    <div class="cs-modal-backdrop" id="cs-policy-modal-1" role="dialog" aria-modal="true">
        <div class="cs-modal">
            <h3 class="cs-card-title"><?= icon('shield') ?> CampusShield Security Policy</h3>
            <ul style="font-size:0.9rem;padding-left:1.2rem;display:grid;gap:0.45rem;">
                <li>Passwords must be at least 10 characters and must not contain your surname or ID number.</li>
                <li>Five consecutive failed logins or failed grade password attempts temporarily lock access and log a security incident.</li>
                <li>Sessions automatically log out after 10 minutes of inactivity.</li>
                <li>Every grade view and download is logged with timestamp and IP address.</li>
            </ul>
            <button type="button" class="cs-btn cs-btn-secondary" data-close-modal>Close</button>
        </div>
    </div>
    <?php
}

function render_change_password_page(array $user): void
{
    render_banner('Password & Account Security', 'Manage your login password and (for students) your separate grade access password.', 'key');
    ?>
    <div class="cs-grid-2">
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('lock') ?> Change Login Password</h2>
            <p style="font-size:0.86rem;color:var(--cs-muted);">Minimum 10 characters. Must not contain your surname, ID number, or username.</p>
            <form method="post" action="<?= e(url('portal.php?page=change_password')) ?>" autocomplete="off">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="change_login_password">

                <div class="cs-field">
                    <label for="cur_pw">Current Login Password</label>
                    <div class="cs-input-group">
                        <span class="cs-input-icon"><?= icon('lock') ?></span>
                        <input class="cs-input" type="password" id="cur_pw" name="current_password" required autocomplete="new-password">
                        <button type="button" class="cs-pw-toggle" data-toggle-pw="cur_pw"><?= icon('eye') ?></button>
                    </div>
                </div>
                <div class="cs-field">
                    <label for="new_pw">New Login Password</label>
                    <div class="cs-input-group">
                        <span class="cs-input-icon"><?= icon('key') ?></span>
                        <input class="cs-input" type="password" id="new_pw" name="new_password" minlength="10" required autocomplete="new-password">
                        <button type="button" class="cs-pw-toggle" data-toggle-pw="new_pw"><?= icon('eye') ?></button>
                    </div>
                </div>
                <div class="cs-field">
                    <label for="conf_pw">Confirm New Password</label>
                    <div class="cs-input-group">
                        <span class="cs-input-icon"><?= icon('key') ?></span>
                        <input class="cs-input" type="password" id="conf_pw" name="confirm_password" minlength="10" required autocomplete="new-password">
                        <button type="button" class="cs-pw-toggle" data-toggle-pw="conf_pw"><?= icon('eye') ?></button>
                    </div>
                </div>
                <button type="submit" class="cs-btn"><?= icon('check') ?> Update Login Password</button>
            </form>
        </section>

        <?php if ($user['role'] === 'student'): ?>
        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('shield') ?> Change Grade Password</h2>
            <p style="font-size:0.86rem;color:var(--cs-muted);">Required every time you view or download grades. Never share this password.</p>
            <?php if ((int)$user['must_change_grade_password'] === 1): ?>
                <div class="cs-alert cs-alert-warning"><?= icon('alert') ?> <span>Default grade password must be changed before accessing grade documents.</span></div>
            <?php endif; ?>
            <form method="post" action="<?= e(url('portal.php?page=change_password')) ?>" autocomplete="off">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="change_grade_password">

                <?php if (!empty($user['grade_password_hash'])): ?>
                <div class="cs-field">
                    <label for="cur_gpw">Current Grade Password</label>
                    <div class="cs-input-group">
                        <span class="cs-input-icon"><?= icon('lock') ?></span>
                        <input class="cs-input" type="password" id="cur_gpw" name="current_grade_password" required autocomplete="new-password">
                        <button type="button" class="cs-pw-toggle" data-toggle-pw="cur_gpw"><?= icon('eye') ?></button>
                    </div>
                </div>
                <?php endif; ?>
                <div class="cs-field">
                    <label for="new_gpw">New Grade Password</label>
                    <div class="cs-input-group">
                        <span class="cs-input-icon"><?= icon('key') ?></span>
                        <input class="cs-input" type="password" id="new_gpw" name="new_grade_password" minlength="10" required autocomplete="new-password">
                        <button type="button" class="cs-pw-toggle" data-toggle-pw="new_gpw"><?= icon('eye') ?></button>
                    </div>
                </div>
                <div class="cs-field">
                    <label for="conf_gpw">Confirm Grade Password</label>
                    <div class="cs-input-group">
                        <span class="cs-input-icon"><?= icon('key') ?></span>
                        <input class="cs-input" type="password" id="conf_gpw" name="confirm_grade_password" minlength="10" required autocomplete="new-password">
                        <button type="button" class="cs-pw-toggle" data-toggle-pw="conf_gpw"><?= icon('eye') ?></button>
                    </div>
                </div>
                <button type="submit" class="cs-btn"><?= icon('check') ?> Update Grade Password</button>
            </form>
        </section>
        <?php endif; ?>
    </div>
    <?php
}

function render_feed_page(array $user, string $category): void
{
    $isNewsletter = $category === 'newsletter';
    $title = $isNewsletter ? 'Campus Newsletter' : 'Announcements';
    $sub = $isNewsletter
        ? 'Institutional updates, security awareness issues, and campus digests.'
        : 'Official notices, academic schedules, and security advisories.';
    render_banner($title, $sub, $isNewsletter ? 'newspaper' : 'megaphone');

    $q = trim((string)($_GET['q'] ?? ''));
    $sql = 'SELECT a.*, u.full_name AS author_name FROM announcements a LEFT JOIN users u ON u.id = a.posted_by WHERE a.category = ? AND a.is_published = 1';
    $params = [$category];
    if ($q !== '') {
        $sql .= ' AND (a.title LIKE ? OR a.summary LIKE ? OR a.body LIKE ?)';
        $like = '%' . $q . '%';
        array_push($params, $like, $like, $like);
    }
    $sql .= ' ORDER BY a.published_at DESC';
    $stmt = db()->prepare($sql);
    $stmt->execute($params);
    $posts = $stmt->fetchAll();

    $canCreate = in_array($user['role'], ['system_administrator', 'registrar', 'department_head'], true);
    ?>
    <div style="display:flex;justify-content:space-between;align-items:center;gap:1rem;flex-wrap:wrap;margin-bottom:1.2rem;">
        <form method="get" action="<?= e(url('portal.php')) ?>" style="display:flex;gap:0.5rem;flex-wrap:wrap;" data-no-auto-reset="true">
            <input type="hidden" name="page" value="<?= e($category) ?>">
            <input class="cs-input" type="text" name="q" value="<?= e($q) ?>" placeholder="Search <?= e($category) ?>s..." style="width:260px;" autocomplete="off">
            <button type="submit" class="cs-btn cs-btn-secondary"><?= icon('search') ?> Filter</button>
        </form>
        <?php if ($canCreate): ?>
            <button type="button" class="cs-btn" data-open-modal="cs-post-modal"><?= icon('plus') ?> Publish <?= e(ucfirst($category)) ?></button>
        <?php endif; ?>
    </div>

    <?php if (empty($posts)): ?>
        <div class="cs-card"><p style="margin:0;color:var(--cs-muted);">No <?= e($category) ?> entries matched your filter.</p></div>
    <?php else: ?>
        <div class="cs-grid-3">
            <?php foreach ($posts as $idx => $p): ?>
                <article class="cs-card" style="display:flex;flex-direction:column;justify-content:space-between;">
                    <div>
                        <span class="cs-badge cs-badge-blue"><?= e(ucfirst($p['category'])) ?></span>
                        <h3 style="margin:0.65rem 0 0.35rem;font-size:1.05rem;"><?= e($p['title']) ?></h3>
                        <p style="font-size:0.78rem;color:var(--cs-muted);margin:0 0 0.7rem;">
                            <?= icon('calendar') ?> <?= e(date('M d, Y', strtotime((string)$p['published_at']))) ?> • <?= e($p['author_name'] ?? 'Campus Admin') ?>
                        </p>
                        <p style="font-size:0.89rem;color:var(--cs-text);margin:0 0 1rem;"><?= e($p['summary']) ?></p>
                    </div>
                    <button type="button" class="cs-btn cs-btn-sm cs-btn-secondary" data-open-modal="cs-read-post-<?= (int)$p['id'] ?>">
                        <?= icon('eye') ?> Read More
                    </button>
                </article>

                <div class="cs-modal-backdrop" id="cs-read-post-<?= (int)$p['id'] ?>" role="dialog" aria-modal="true">
                    <div class="cs-modal">
                        <span class="cs-badge cs-badge-blue"><?= e(ucfirst($p['category'])) ?></span>
                        <h3 style="margin:0.5rem 0;"><?= e($p['title']) ?></h3>
                        <p style="font-size:0.8rem;color:var(--cs-muted);margin-top:0;"><?= e(date('F d, Y h:i A', strtotime((string)$p['published_at']))) ?></p>
                        <p style="font-size:0.93rem;white-space:pre-line;"><?= e($p['body']) ?></p>
                        <button type="button" class="cs-btn cs-btn-secondary" data-close-modal>Close</button>
                    </div>
                </div>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

    <?php if ($canCreate): ?>
    <div class="cs-modal-backdrop" id="cs-post-modal" role="dialog" aria-modal="true">
        <div class="cs-modal">
            <h3 class="cs-card-title"><?= icon('plus') ?> Publish <?= e(ucfirst($category)) ?></h3>
            <form method="post" action="<?= e(url('portal.php?page=' . $category)) ?>" autocomplete="off">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="create_post">
                <div class="cs-field">
                    <label for="post_title">Title</label>
                    <input class="cs-input" type="text" id="post_title" name="title" required autocomplete="off">
                </div>
                <div class="cs-field">
                    <label for="post_summary">Short Summary</label>
                    <input class="cs-input" type="text" id="post_summary" name="summary" maxlength="300" required autocomplete="off">
                </div>
                <div class="cs-field">
                    <label for="post_body">Full Content</label>
                    <textarea class="cs-textarea" id="post_body" name="body" rows="5" required autocomplete="off"></textarea>
                </div>
                <div style="display:flex;gap:0.6rem;">
                    <button type="submit" class="cs-btn"><?= icon('check') ?> Publish</button>
                    <button type="button" class="cs-btn cs-btn-secondary" data-close-modal>Cancel</button>
                </div>
            </form>
        </div>
    </div>
    <?php endif;
}
