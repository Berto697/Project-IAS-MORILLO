<?php
declare(strict_types=1);

/**
 * Shared Portal Shell (Collapsed-to-Hover Sidebar, Topbar Dropdown, Gradient Banners)
 */

function portal_menu_for_role(string $role): array
{
    return match ($role) {
        'student' => [
            ['id' => 'welcome', 'label' => 'Welcome', 'icon' => 'hand'],
            ['id' => 'dashboard', 'label' => 'Dashboard', 'icon' => 'dashboard'],
            ['id' => 'profile', 'label' => 'Profile / Enlistment', 'icon' => 'user'],
            ['id' => 'classes', 'label' => 'Classes', 'icon' => 'book'],
            ['id' => 'documents', 'label' => 'Documents', 'icon' => 'file'],
            ['id' => 'evaluation', 'label' => 'Faculty Evaluation', 'icon' => 'star'],
            ['id' => 'newsletter', 'label' => 'Newsletter', 'icon' => 'newspaper'],
            ['id' => 'announcement', 'label' => 'Announcement', 'icon' => 'megaphone'],
        ],
        'system_administrator' => [
            ['id' => 'welcome', 'label' => 'Welcome', 'icon' => 'hand'],
            ['id' => 'profile', 'label' => 'My Profile', 'icon' => 'user'],
            ['id' => 'admin_dashboard', 'label' => 'Dashboard', 'icon' => 'dashboard'],
            ['id' => 'admin_users', 'label' => 'User Management', 'icon' => 'users'],
            ['id' => 'admin_security', 'label' => 'Security & Audit', 'icon' => 'shield'],
            ['id' => 'admin_academic', 'label' => 'Academic Settings', 'icon' => 'calendar'],
            ['id' => 'admin_appearance', 'label' => 'Appearance Settings', 'icon' => 'palette'],
            ['id' => 'admin_backup', 'label' => 'Reports & Backup', 'icon' => 'database'],
            ['id' => 'newsletter', 'label' => 'Newsletter', 'icon' => 'newspaper'],
            ['id' => 'announcement', 'label' => 'Announcement', 'icon' => 'megaphone'],
        ],
        'registrar' => [
            ['id' => 'welcome', 'label' => 'Welcome', 'icon' => 'hand'],
            ['id' => 'profile', 'label' => 'My Profile', 'icon' => 'user'],
            ['id' => 'registrar_dashboard', 'label' => 'Dashboard', 'icon' => 'dashboard'],
            ['id' => 'registrar_students', 'label' => 'Student Records', 'icon' => 'users'],
            ['id' => 'registrar_enrollment', 'label' => 'Enrollment & Classes', 'icon' => 'book'],
            ['id' => 'registrar_grades', 'label' => 'Grades & Grade Pass', 'icon' => 'key'],
            ['id' => 'registrar_reports', 'label' => 'Documents & Reports', 'icon' => 'file'],
            ['id' => 'newsletter', 'label' => 'Newsletter', 'icon' => 'newspaper'],
            ['id' => 'announcement', 'label' => 'Announcement', 'icon' => 'megaphone'],
        ],
        'department_head' => [
            ['id' => 'welcome', 'label' => 'Welcome', 'icon' => 'hand'],
            ['id' => 'profile', 'label' => 'My Profile', 'icon' => 'user'],
            ['id' => 'dept_dashboard', 'label' => 'Dashboard', 'icon' => 'dashboard'],
            ['id' => 'dept_classes', 'label' => 'Class Monitoring', 'icon' => 'book'],
            ['id' => 'dept_reports', 'label' => 'Academic Reports', 'icon' => 'clipboard'],
            ['id' => 'dept_evaluations', 'label' => 'Evaluation Reports', 'icon' => 'star'],
            ['id' => 'newsletter', 'label' => 'Newsletter', 'icon' => 'newspaper'],
            ['id' => 'announcement', 'label' => 'Announcement', 'icon' => 'megaphone'],
        ],
        'instructor' => [
            ['id' => 'welcome', 'label' => 'Welcome', 'icon' => 'hand'],
            ['id' => 'profile', 'label' => 'My Profile', 'icon' => 'user'],
            ['id' => 'inst_dashboard', 'label' => 'Dashboard', 'icon' => 'dashboard'],
            ['id' => 'inst_classes', 'label' => 'My Classes', 'icon' => 'book'],
            ['id' => 'inst_grades', 'label' => 'Grade Encoding', 'icon' => 'edit'],
            ['id' => 'inst_evaluations', 'label' => 'Evaluation Summary', 'icon' => 'star'],
            ['id' => 'newsletter', 'label' => 'Newsletter', 'icon' => 'newspaper'],
            ['id' => 'announcement', 'label' => 'Announcement', 'icon' => 'megaphone'],
        ],
        default => [],
    };
}

function user_initials(string $fullName): string
{
    $parts = preg_split('/\s+/', trim($fullName)) ?: [];
    $ini = '';
    foreach (array_slice($parts, 0, 2) as $p) {
        $ini .= strtoupper(substr($p, 0, 1));
    }
    return $ini !== '' ? $ini : 'CS';
}

function render_avatar(array $user, string $extraClass = ''): string
{
    $photo = (string)($user['profile_photo'] ?? '');
    if ($photo !== '' && file_exists(__DIR__ . '/../' . $photo)) {
        return '<span class="cs-avatar ' . e($extraClass) . '"><img src="' . e(url($photo)) . '" alt="User Photo"></span>';
    }
    return '<span class="cs-avatar ' . e($extraClass) . '">' . e(user_initials((string)$user['full_name'])) . '</span>';
}

function render_banner(string $title, string $subtitle, string $iconName = 'shield', string $rightHtml = ''): void
{
    $theme = get_appearance_settings();
    $hasBannerBg = !empty($theme['banner_bg_path']) && file_exists(__DIR__ . '/../' . $theme['banner_bg_path']);
    echo '<section class="cs-banner' . ($hasBannerBg ? ' has-custom-bg' : '') . '">';
    echo '<div><h1>' . icon($iconName) . ' ' . e($title) . '</h1><p>' . e($subtitle) . '</p></div>';
    if ($rightHtml !== '') {
        echo '<div>' . $rightHtml . '</div>';
    }
    echo '</section>';
}

function render_portal_header(array $user, string $activePage, string $pageTitle): void
{
    $theme = get_appearance_settings();
    $acad = get_academic_settings();
    $menu = portal_menu_for_role((string)$user['role']);
    $flash = pop_flash();
    ?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= e($pageTitle) ?> - <?= e(APP_NAME) ?></title>
    <link rel="stylesheet" href="<?= e(url('assets/css/campusshield.css')) ?>">
    <link rel="stylesheet" href="<?= e(url('theme_css.php')) ?>">
</head>
<body>
<div class="cs-portal-wrap">
    <aside class="cs-sidebar" id="cs-sidebar" aria-label="Portal Navigation">
        <div class="cs-sb-header">
            <div class="cs-sb-logo">
                <?php if (!empty($theme['school_logo_path']) && file_exists(__DIR__ . '/../' . $theme['school_logo_path'])): ?>
                    <img src="<?= e(url($theme['school_logo_path'])) ?>" alt="Logo">
                <?php else: ?>
                    <?= default_school_logo_svg() ?>
                <?php endif; ?>
            </div>
            <div class="cs-sb-meta">
                <div class="cs-sb-school"><?= e($theme['school_name']) ?></div>
                <div class="cs-sb-ver">CampusShield v<?= e(APP_VERSION) ?></div>
            </div>
        </div>

        <nav class="cs-sb-nav">
            <?php foreach ($menu as $item): ?>
                <a class="cs-sb-link <?= $activePage === $item['id'] ? 'is-active' : '' ?>" href="<?= e(url('portal.php?page=' . $item['id'])) ?>">
                    <?= icon($item['icon']) ?>
                    <span class="cs-sb-label"><?= e($item['label']) ?></span>
                </a>
            <?php endforeach; ?>
        </nav>

        <div class="cs-sb-footer">
            <form method="post" action="<?= e(url('logout.php')) ?>" data-no-auto-reset="true">
                <?= csrf_field() ?>
                <button type="submit" class="cs-sb-link">
                    <?= icon('logout') ?>
                    <span class="cs-sb-label">Logout</span>
                </button>
            </form>
        </div>
    </aside>

    <div class="cs-main-shell">
        <header class="cs-topbar">
            <div class="cs-topbar-left">
                <button type="button" class="cs-mobile-menu-btn" id="cs-mobile-menu-btn" aria-label="Toggle Menu">
                    <?= icon('menu') ?>
                </button>
                <span class="cs-badge cs-badge-blue"><?= icon('shield') ?> <?= e(role_label((string)$user['role'])) ?></span>
                <span class="cs-term-pill"><?= icon('calendar') ?> SY <?= e($acad['current_school_year']) ?> • <?= e($acad['current_semester']) ?> (<?= e($acad['grading_period']) ?>)</span>
            </div>

            <div class="cs-user-menu">
                <button type="button" class="cs-user-trigger" id="cs-user-trigger">
                    <?= render_avatar($user) ?>
                    <span class="cs-text-sm cs-fw-semibold"><?= e($user['full_name']) ?></span>
                    <?= icon('chevron-down') ?>
                </button>
                <div class="cs-user-dropdown" id="cs-user-dropdown">
                    <div class="cs-dd-header">
                        <div class="cs-text-sm cs-fw-bold"><?= e($user['full_name']) ?></div>
                        <div class="cs-text-xs cs-text-muted"><?= e($user['id_number']) ?></div>
                    </div>
                    <a class="cs-dd-item" href="<?= e(url('portal.php?page=profile')) ?>">
                        <?= icon('user') ?> My Profile
                    </a>
                    <a class="cs-dd-item" href="<?= e(url('portal.php?page=change_password')) ?>">
                        <?= icon('key') ?> Change Password
                    </a>
                    <form method="post" action="<?= e(url('logout.php')) ?>" data-no-auto-reset="true">
                        <?= csrf_field() ?>
                        <button type="submit" class="cs-dd-item cs-text-danger">
                            <?= icon('logout') ?> Logout
                        </button>
                    </form>
                </div>
            </div>
        </header>

        <main class="cs-content">
            <?php if ($flash): ?>
                <div class="cs-alert cs-alert-<?= e($flash['type']) ?>" data-clear-on-back="true" role="alert">
                    <?= icon($flash['type'] === 'error' ? 'alert' : ($flash['type'] === 'warning' ? 'alert' : 'check')) ?>
                    <span><?= e($flash['message']) ?></span>
                </div>
            <?php endif; ?>
<?php
}

function render_portal_footer(): void
{
    ?>
        </main>
    </div>
</div>
<script src="<?= e(url('assets/js/campusshield.js')) ?>"></script>
</body>
</html>
<?php
}
