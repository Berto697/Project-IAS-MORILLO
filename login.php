<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/bootstrap.php';
require_once __DIR__ . '/includes/security.php';

if (current_user()) {
    redirect(url('portal.php?page=welcome'));
}

$theme = get_appearance_settings();

// Handle POST actions with strict PRG (Post/Redirect/Get)
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();
    $action = (string)($_POST['action'] ?? '');
    $pdo = db();

    if ($action === 'login') {
        $username = trim((string)($_POST['username'] ?? ''));
        $password = (string)($_POST['password'] ?? '');
        $genericErr = 'Invalid username or password, or your account is unavailable/temporarily locked.';
        $_SESSION['_login_username'] = $username;

        if ($username === '' || $password === '') {
            log_login_history(null, $username, false, 'Empty credentials');
            set_flash('error', $genericErr);
            redirect(url('login.php'));
        }

        $stmt = $pdo->prepare('SELECT * FROM users WHERE username = ? OR email = ? ORDER BY username = ? DESC LIMIT 1');
        $stmt->execute([$username, $username, $username]);
        $user = $stmt->fetch();

        if (!$user) {
            // Constant-time-ish dummy hash check to prevent timing-based user enumeration
            password_verify($password, '$2y$10$usesomesillystringfore7hnbRJHxXVLeakoG8K30oukPsA.ztMG');
            log_login_history(null, $username, false, 'Unknown username');
            set_flash('error', $genericErr);
            redirect(url('login.php'));
        }

        $uid = (int)$user['id'];
        $lockedUntil = $user['locked_until'] ? strtotime((string)$user['locked_until']) : 0;
        if ($lockedUntil > time()) {
            log_login_history($uid, $username, false, 'Account locked');
            log_security_incident($uid, 'locked_login_attempt', 'medium', "Login attempted while account '{$username}' is temporarily locked.");
            set_flash('error', $genericErr);
            redirect(url('login.php'));
        }

        if ((int)$user['is_active'] !== 1 || (int)$user['is_pending'] === 1) {
            log_login_history($uid, $username, false, 'Inactive or pending approval');
            set_flash('error', $genericErr);
            redirect(url('login.php'));
        }

        if (!password_verify($password, (string)$user['password_hash'])) {
            $attempts = (int)$user['failed_login_attempts'] + 1;
            if ($attempts >= MAX_LOGIN_ATTEMPTS) {
                $lockTime = date('Y-m-d H:i:s', time() + (LOGIN_LOCKOUT_MINUTES * 60));
                $upd = $pdo->prepare('UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?');
                $upd->execute([$attempts, $lockTime, $uid]);
                log_security_incident($uid, 'account_lockout', 'high', "Account '{$username}' locked for " . LOGIN_LOCKOUT_MINUTES . " minutes after {$attempts} failed login attempts.");
            } else {
                $upd = $pdo->prepare('UPDATE users SET failed_login_attempts = ? WHERE id = ?');
                $upd->execute([$attempts, $uid]);
            }
            log_login_history($uid, $username, false, 'Wrong password');
            set_flash('error', $genericErr);
            redirect(url('login.php'));
        }

        // Successful login: reset lock counters & regenerate session ID
        $upd = $pdo->prepare('UPDATE users SET failed_login_attempts = 0, locked_until = NULL, last_login_at = NOW() WHERE id = ?');
        $upd->execute([$uid]);
        log_login_history($uid, $username, true, null);

        unset($_SESSION['_login_username']);
        session_regenerate_id(true);
        $_SESSION['_csrf_token'] = bin2hex(random_bytes(32));
        $_SESSION['user_id'] = $uid;
        $_SESSION['role'] = (string)$user['role'];
        $_SESSION['last_activity'] = time();

        if ((int)$user['must_change_password'] === 1) {
            set_flash('warning', 'You must change your default/temporary login password before continuing.');
            redirect(url('portal.php?page=change_password'));
        }
        redirect(url('portal.php?page=welcome'));
    }

    if ($action === 'signup') {
        $username = trim((string)($_POST['su_username'] ?? ''));
        $email = trim((string)($_POST['su_email'] ?? ''));
        $idNumber = trim((string)($_POST['su_id_number'] ?? ''));
        $firstName = trim((string)($_POST['su_first_name'] ?? ''));
        $surname = trim((string)($_POST['su_surname'] ?? ''));
        $password = (string)($_POST['su_password'] ?? '');
        $confirm = (string)($_POST['su_confirm'] ?? '');

        if ($username === '' || $email === '' || $idNumber === '' || $firstName === '' || $surname === '' || $password === '') {
            set_flash('error', 'All registration fields are required.');
            redirect(url('login.php?tab=signup'));
        }
        if (!preg_match('/^[a-zA-Z0-9._-]{4,35}$/', $username)) {
            set_flash('error', 'Username must be 4-35 characters (letters, numbers, dot, underscore, hyphen).');
            redirect(url('login.php?tab=signup'));
        }
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            set_flash('error', 'Please enter a valid email address.');
            redirect(url('login.php?tab=signup'));
        }
        if ($password !== $confirm) {
            set_flash('error', 'Passwords do not match.');
            redirect(url('login.php?tab=signup'));
        }

        $pwErr = validate_password_policy($password, [
            'surname' => $surname,
            'id_number' => $idNumber,
            'username' => $username,
        ]);
        if ($pwErr !== null) {
            set_flash('error', $pwErr);
            redirect(url('login.php?tab=signup'));
        }

        // Check uniqueness without leaking specifics unnecessarily
        $chk = $pdo->prepare('SELECT id FROM users WHERE username = ? OR email = ? OR id_number = ? LIMIT 1');
        $chk->execute([$username, $email, $idNumber]);
        if ($chk->fetch()) {
            set_flash('error', 'Unable to submit registration with the provided username, email, or ID number.');
            redirect(url('login.php?tab=signup'));
        }

        // Always inactive & pending approval; role is forced to student until admin approves & assigns role
        $fullName = $firstName . ' ' . $surname;
        $hash = password_hash($password, PASSWORD_DEFAULT);
        $ins = $pdo->prepare('
            INSERT INTO users
            (username, email, id_number, surname, first_name, full_name, password_hash, role, department, is_active, is_pending, must_change_password, must_change_grade_password)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, 0, 1)
        ');
        $ins->execute([$username, $email, $idNumber, $surname, $firstName, $fullName, $hash, 'student', 'CCS']);
        log_security_incident(null, 'signup_request', 'low', "New pending sign-up submitted for username '{$username}'.");

        set_flash('success', 'Sign-up request submitted. Your account remains inactive until reviewed and approved by the System Administrator.');
        redirect(url('login.php'));
    }

    if ($action === 'forgot') {
        $identifier = trim((string)($_POST['fp_username'] ?? ''));
        $note = trim((string)($_POST['fp_note'] ?? ''));
        if ($identifier === '' || $note === '') {
            set_flash('error', 'Please provide your username, email, or ID number and verification note.');
            redirect(url('login.php?tab=forgot'));
        }

        $stmt = $pdo->prepare('SELECT id FROM users WHERE username = ? OR email = ? OR id_number = ? LIMIT 1');
        $stmt->execute([$identifier, $identifier, $identifier]);
        $found = $stmt->fetch();
        $uid = $found ? (int)$found['id'] : null;

        $ins = $pdo->prepare('
            INSERT INTO password_reset_requests (user_id, requested_username, contact_note, status, ip_address)
            VALUES (?, ?, ?, "pending", ?)
        ');
        $ins->execute([$uid, substr($identifier, 0, 80), substr($note, 0, 255), client_ip()]);
        log_security_incident($uid, 'password_reset_request', 'low', 'Password reset request logged for verification.');

        // Never reveal whether the account exists
        set_flash('success', 'If a matching account exists, your password reset request has been logged. Please coordinate with the System Administrator for identity verification and a one-time temporary password.');
        redirect(url('login.php'));
    }

    redirect(url('login.php'));
}

$activeTab = (string)($_GET['tab'] ?? 'login');
if (!in_array($activeTab, ['login', 'signup', 'forgot'], true)) {
    $activeTab = 'login';
}
$flash = pop_flash();
$loginUsername = (string)($_SESSION['_login_username'] ?? '');
unset($_SESSION['_login_username']);
$hasLoginBg = !empty($theme['login_bg_path']) && file_exists(__DIR__ . '/' . $theme['login_bg_path']);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Portal Login - <?= e($theme['school_name']) ?></title>
    <link rel="stylesheet" href="<?= e(url('assets/css/campusshield.css')) ?>">
    <link rel="stylesheet" href="<?= e(url('theme_css.php')) ?>">
</head>
<body class="cs-auth-body<?= $hasLoginBg ? ' has-custom-bg' : '' ?>">
    <main class="cs-auth-card">
        <!-- Left Pane: School Identity + Swipeable Vision/Mission/Objectives + Wave -->
        <section class="cs-auth-left">
            <div class="cs-auth-brand">
                <div class="cs-auth-logo-wrap">
                    <?php if (!empty($theme['school_logo_path']) && file_exists(__DIR__ . '/' . $theme['school_logo_path'])): ?>
                        <img src="<?= e(url($theme['school_logo_path'])) ?>" alt="School Logo">
                    <?php else: ?>
                        <?= default_school_logo_svg() ?>
                    <?php endif; ?>
                </div>
                <div>
                    <div class="cs-auth-school"><?= e($theme['school_name']) ?></div>
                    <div class="cs-auth-portal-title"><?= e($theme['portal_title']) ?></div>
                </div>
            </div>

            <div class="cs-slides-viewport" id="cs-slides-viewport">
                <div class="cs-slides-track" id="cs-slides-track">
                    <article class="cs-slide">
                        <h3><?= icon('shield') ?> Vision</h3>
                        <p><?= e($theme['vision_text']) ?></p>
                    </article>
                    <article class="cs-slide">
                        <h3><?= icon('graduation') ?> Mission</h3>
                        <p><?= e($theme['mission_text']) ?></p>
                    </article>
                    <article class="cs-slide">
                        <h3><?= icon('check') ?> Objectives</h3>
                        <p><?= e($theme['objectives_text']) ?></p>
                    </article>
                </div>
            </div>

            <div class="cs-slide-dots" aria-label="Slide controls">
                <button type="button" class="cs-dot is-active" data-slide-dot="0" aria-label="Vision"></button>
                <button type="button" class="cs-dot" data-slide-dot="1" aria-label="Mission"></button>
                <button type="button" class="cs-dot" data-slide-dot="2" aria-label="Objectives"></button>
            </div>

            <svg class="cs-wave-decor" viewBox="0 0 500 90" preserveAspectRatio="none" aria-hidden="true">
                <path d="M0,45 C120,90 260,5 500,52 L500,90 L0,90 Z" fill="rgba(255,255,255,0.14)"></path>
                <path d="M0,64 C170,22 330,96 500,60 L500,90 L0,90 Z" fill="rgba(255,255,255,0.10)"></path>
            </svg>
        </section>

        <!-- Right Pane: Login / Sign Up / Forgot Password -->
        <section class="cs-auth-right">
            <span class="cs-pill-badge"><?= icon('shield') ?> Student Portal v<?= e(APP_VERSION) ?></span>

            <?php if ($flash): ?>
                <div class="cs-alert cs-alert-<?= e($flash['type']) ?>" data-clear-on-back="true" role="alert">
                    <?= icon($flash['type'] === 'error' ? 'alert' : 'check') ?>
                    <span><?= e($flash['message']) ?></span>
                </div>
            <?php endif; ?>

            <!-- LOGIN PANEL -->
            <div data-auth-panel="login" class="<?= $activeTab === 'login' ? '' : 'cs-hidden' ?>">
                <h1 class="cs-auth-heading"><?= icon('lock') ?> Sign in to CampusShield</h1>
                <p class="cs-auth-sub">Protected access for students, faculty, and school officers.</p>

                <form method="post" action="<?= e(url('login.php')) ?>" autocomplete="off">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="login">

                    <div class="cs-field">
                        <label for="login_username">Username or Email</label>
                        <div class="cs-input-group">
                            <span class="cs-input-icon"><?= icon('user') ?></span>
                            <input class="cs-input" type="text" id="login_username" name="username" value="<?= e($loginUsername) ?>" required autocomplete="username" placeholder="Enter username or email">
                        </div>
                    </div>

                    <div class="cs-field">
                        <label for="login_password">Password</label>
                        <div class="cs-input-group">
                            <span class="cs-input-icon"><?= icon('lock') ?></span>
                            <input class="cs-input" type="password" id="login_password" name="password" required autocomplete="new-password" placeholder="Enter password">
                            <button type="button" class="cs-pw-toggle" data-toggle-pw="login_password" aria-label="Show password">
                                <?= icon('eye') ?>
                            </button>
                        </div>
                    </div>

                    <div class="cs-auth-row">
                        <button type="button" class="cs-link-btn" data-switch-auth="forgot">Forgot password?</button>
                        <button type="button" class="cs-link-btn" data-switch-auth="signup">Sign up</button>
                    </div>

                    <button type="submit" class="cs-btn cs-w-full">
                        <?= icon('arrow-right') ?> Login
                    </button>
                </form>

                <p class="cs-privacy-note">
                    By logging in, you acknowledge our
                    <a href="<?= e(url('public.php?page=privacy')) ?>">Privacy Notice</a> and
                    <a href="<?= e(url('public.php?page=terms')) ?>">Terms of Use</a>.
                </p>
                <p class="cs-privacy-note cs-mt-xs">
                    <a href="<?= e(url('public.php')) ?>"><?= icon('home') ?> Back to Public Website</a>
                </p>
            </div>

            <!-- SIGN UP REQUEST PANEL -->
            <div data-auth-panel="signup" class="<?= $activeTab === 'signup' ? '' : 'cs-hidden' ?>">
                <h2 class="cs-auth-heading"><?= icon('user') ?> Request Portal Account</h2>
                <p class="cs-auth-sub">New sign-ups remain inactive until verified and activated by an administrator.</p>

                <form method="post" action="<?= e(url('login.php')) ?>" autocomplete="off" data-always-empty="true">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="signup">

                    <div class="cs-grid-2">
                        <div class="cs-field">
                            <label for="su_first_name">First Name</label>
                            <input class="cs-input" type="text" id="su_first_name" name="su_first_name" required autocomplete="off">
                        </div>
                        <div class="cs-field">
                            <label for="su_surname">Surname</label>
                            <input class="cs-input" type="text" id="su_surname" name="su_surname" required autocomplete="off">
                        </div>
                    </div>

                    <div class="cs-grid-2">
                        <div class="cs-field">
                            <label for="su_id_number">ID / Student No.</label>
                            <input class="cs-input" type="text" id="su_id_number" name="su_id_number" required autocomplete="off">
                        </div>
                        <div class="cs-field">
                            <label for="su_username">Desired Username</label>
                            <input class="cs-input" type="text" id="su_username" name="su_username" required autocomplete="off">
                        </div>
                    </div>

                    <div class="cs-field">
                        <label for="su_email">Email Address</label>
                        <input class="cs-input" type="email" id="su_email" name="su_email" required autocomplete="off">
                    </div>

                    <div class="cs-grid-2">
                        <div class="cs-field">
                            <label for="su_password">Password (min 10 chars)</label>
                            <div class="cs-input-group">
                                <span class="cs-input-icon"><?= icon('lock') ?></span>
                                <input class="cs-input" type="password" id="su_password" name="su_password" minlength="10" required autocomplete="new-password">
                                <button type="button" class="cs-pw-toggle" data-toggle-pw="su_password" aria-label="Show password"><?= icon('eye') ?></button>
                            </div>
                        </div>
                        <div class="cs-field">
                            <label for="su_confirm">Confirm Password</label>
                            <div class="cs-input-group">
                                <span class="cs-input-icon"><?= icon('lock') ?></span>
                                <input class="cs-input" type="password" id="su_confirm" name="su_confirm" minlength="10" required autocomplete="new-password">
                                <button type="button" class="cs-pw-toggle" data-toggle-pw="su_confirm" aria-label="Show password"><?= icon('eye') ?></button>
                            </div>
                        </div>
                    </div>

                    <button type="submit" class="cs-btn cs-w-full"><?= icon('check') ?> Submit Registration Request</button>
                </form>

                <div class="cs-auth-row cs-mt-sm cs-mb-0">
                    <button type="button" class="cs-link-btn" data-switch-auth="login">Back to Login</button>
                </div>
            </div>

            <!-- FORGOT PASSWORD REQUEST PANEL -->
            <div data-auth-panel="forgot" class="<?= $activeTab === 'forgot' ? '' : 'cs-hidden' ?>">
                <h2 class="cs-auth-heading"><?= icon('key') ?> Password Reset Request</h2>
                <p class="cs-auth-sub">Because CampusShield runs offline, an administrator verifies your identity and issues a one-time temporary password.</p>

                <form method="post" action="<?= e(url('login.php')) ?>" autocomplete="off" data-always-empty="true">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="forgot">

                    <div class="cs-field">
                        <label for="fp_username">Username, Email, or ID Number</label>
                        <div class="cs-input-group">
                            <span class="cs-input-icon"><?= icon('user') ?></span>
                            <input class="cs-input" type="text" id="fp_username" name="fp_username" required autocomplete="off" placeholder="Username, email, or ID number">
                        </div>
                    </div>

                    <div class="cs-field">
                        <label for="fp_note">Verification / Contact Note</label>
                        <textarea class="cs-textarea" id="fp_note" name="fp_note" rows="3" required autocomplete="off" placeholder="State your full name, section/department, and how to contact you at school."></textarea>
                    </div>

                    <button type="submit" class="cs-btn cs-w-full"><?= icon('mail') ?> Submit Reset Request</button>
                </form>

                <div class="cs-auth-row cs-mt-sm cs-mb-0">
                    <button type="button" class="cs-link-btn" data-switch-auth="login">Back to Login</button>
                </div>
            </div>
        </section>
    </main>

    <script src="<?= e(url('assets/js/campusshield.js')) ?>"></script>
</body>
</html>
