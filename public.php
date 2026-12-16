<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/bootstrap.php';
require_once __DIR__ . '/includes/security.php';

$requestedPage = $_GET['page'] ?? 'home';
$page = is_string($requestedPage) ? $requestedPage : '';
$pageTitles = [
    'home' => 'CampusShield',
    'privacy' => 'Privacy Notice',
    'terms' => 'Terms of Use',
];

if (!isset($pageTitles[$page])) {
    http_response_code(404);
    $page = 'home';
}

$theme = get_appearance_settings();
$announcements = [];
if ($page === 'home') {
    $announcements = db()->query(
        'SELECT category, title, summary, published_at
         FROM announcements
         WHERE is_published = 1
         ORDER BY published_at DESC
         LIMIT 3'
    )->fetchAll();
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="CampusShield academic portal for St. Louis Anne Colleges of San Pedro, Laguna.">
    <title><?= e($pageTitles[$page]) ?> - <?= e(APP_NAME) ?></title>
    <link rel="stylesheet" href="<?= e(url('assets/css/campusshield.css')) ?>">
    <link rel="stylesheet" href="<?= e(url('theme_css.php')) ?>">
</head>
<body>
<div class="cs-content">
    <header class="cs-flex-between cs-card cs-mb-md">
        <a class="cs-fw-bold" href="<?= e(url('public.php')) ?>">
            <?= icon('shield') ?> <?= e($theme['school_name']) ?>
        </a>
        <nav class="cs-flex-between" aria-label="Public navigation">
            <a class="cs-btn cs-btn-secondary cs-btn-sm" href="<?= e(url('public.php?page=privacy')) ?>">Privacy</a>
            <a class="cs-btn cs-btn-secondary cs-btn-sm" href="<?= e(url('public.php?page=terms')) ?>">Terms</a>
            <a class="cs-btn cs-btn-sm" href="<?= e(url('login.php')) ?>">Sign in</a>
        </nav>
    </header>

    <?php if ($page === 'home'): ?>
        <section class="cs-banner">
            <div>
                <h1><?= icon('shield') ?> <?= e($theme['welcome_title']) ?></h1>
                <p><?= e($theme['welcome_subtitle']) ?></p>
            </div>
        </section>

        <div class="cs-grid-3 cs-mb-md">
            <section class="cs-card">
                <h2 class="cs-card-title"><?= icon('book') ?> Academic access</h2>
                <p class="cs-text-muted">Students and staff can sign in to access the academic tools assigned to their role.</p>
                <a class="cs-btn cs-btn-sm" href="<?= e(url('login.php')) ?>">Go to sign in</a>
            </section>
            <section class="cs-card">
                <h2 class="cs-card-title"><?= icon('lock') ?> Protected records</h2>
                <p class="cs-text-muted">Grade records have a separate password check for students. Grade changes are recorded in an audit trail.</p>
            </section>
            <section class="cs-card">
                <h2 class="cs-card-title"><?= icon('shield') ?> Privacy information</h2>
                <p class="cs-text-muted">Review what information the local portal handles and how account holders should use it.</p>
                <a class="cs-btn cs-btn-secondary cs-btn-sm" href="<?= e(url('public.php?page=privacy')) ?>">Read privacy notice</a>
            </section>
        </div>

        <section class="cs-card">
            <h2 class="cs-card-title"><?= icon('megaphone') ?> Public notices</h2>
            <?php if ($announcements === []): ?>
                <p class="cs-empty-state">There are no published notices at this time.</p>
            <?php else: ?>
                <div class="cs-flex-gap">
                    <?php foreach ($announcements as $announcement): ?>
                        <article class="cs-policy-item cs-w-full">
                            <span class="cs-badge cs-badge-blue"><?= e(ucfirst((string)$announcement['category'])) ?></span>
                            <h3 class="cs-mt-xs cs-mb-xs"><?= e($announcement['title']) ?></h3>
                            <p class="cs-text-muted cs-mb-xs"><?= e($announcement['summary']) ?></p>
                            <time class="cs-text-xs cs-text-muted" datetime="<?= e(date('Y-m-d', strtotime((string)$announcement['published_at']))) ?>">
                                <?= e(date('M d, Y', strtotime((string)$announcement['published_at']))) ?>
                            </time>
                        </article>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
        </section>
    <?php elseif ($page === 'privacy'): ?>
        <section class="cs-banner">
            <div>
                <h1><?= icon('shield') ?> Privacy Notice</h1>
                <p>Information about the personal and academic records handled by CampusShield.</p>
            </div>
        </section>
        <article class="cs-card cs-text-sm">
            <p><strong>Draft notice:</strong> This summary describes the application’s current features and should be reviewed and completed by the institution’s privacy officer before being treated as its formal privacy policy.</p>

            <h2 class="cs-card-title"><?= icon('info') ?> Information handled</h2>
            <p>The portal may process account identifiers and contact details, student enrollment and clearance records, class rosters, grades, evaluation responses, and security logs. It uses this information to authenticate users, provide academic services, maintain institutional records, protect accounts, and investigate unauthorized access.</p>

            <h2 class="cs-card-title"><?= icon('lock') ?> Protection and access</h2>
            <p>In this application, login passwords are stored as password hashes, student contact phone numbers and addresses are encrypted at rest, and grade access and changes have dedicated controls and audit records. Staff access is limited by role. Users should keep credentials private and sign out of shared devices.</p>

            <h2 class="cs-card-title"><?= icon('database') ?> Storage and sharing</h2>
            <p>CampusShield is designed for local deployment and does not rely on third-party analytics, advertising, or cloud services. Records are stored by the institution administering the installation. Authorized school personnel may access records when needed for their assigned duties.</p>

            <h2 class="cs-card-title"><?= icon('user') ?> Questions and requests</h2>
            <p>For questions, corrections, or requests concerning personal information, contact the school office or its designated data protection officer through the institution’s established channels. The institution should publish its contact details and retention periods here.</p>
            <p class="cs-text-muted">This notice refers to the Philippine Data Privacy Act of 2012 (Republic Act No. 10173) as applicable; it is informational and is not legal advice.</p>
        </article>
    <?php else: ?>
        <section class="cs-banner">
            <div>
                <h1><?= icon('file') ?> Terms of Use</h1>
                <p>Guidelines for using the CampusShield academic portal.</p>
            </div>
        </section>
        <article class="cs-card cs-text-sm">
            <p>CampusShield is for authorized academic and administrative use. By signing in, you agree to use the account and records assigned to you only for legitimate school-related purposes.</p>
            <h2 class="cs-card-title"><?= icon('key') ?> Account responsibilities</h2>
            <ul>
                <li>Keep your login and grade passwords private and change temporary passwords when prompted.</li>
                <li>Do not attempt to access records or features outside your assigned role.</li>
                <li>Report suspected account compromise or incorrect records to the appropriate school office.</li>
            </ul>
            <h2 class="cs-card-title"><?= icon('shield') ?> Records and availability</h2>
            <p>Access to records and services is governed by school procedures and may be limited for maintenance, security, or operational reasons. Official requests and corrections should be made through the institution’s established channels.</p>
        </article>
    <?php endif; ?>

    <footer class="cs-flex-between cs-mt-md cs-text-xs cs-text-muted">
        <span>&copy; <?= date('Y') ?> <?= e($theme['school_name']) ?> · CampusShield v<?= e(APP_VERSION) ?></span>
        <span><a href="<?= e(url('public.php?page=privacy')) ?>">Privacy</a> · <a href="<?= e(url('public.php?page=terms')) ?>">Terms</a></span>
    </footer>
</div>
</body>
</html>
