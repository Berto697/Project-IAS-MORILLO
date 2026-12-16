<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/bootstrap.php';
require_once __DIR__ . '/includes/security.php';
require_once __DIR__ . '/includes/layout.php';

$user = require_login();
$role = (string)$user['role'];
$page = trim((string)($_GET['page'] ?? 'welcome'));

// Enforce forced password change on first login before accessing any other portal page
if ((int)$user['must_change_password'] === 1 && $page !== 'change_password') {
    set_flash('warning', 'Security policy requires you to change your default/temporary login password before continuing.');
    redirect(url('portal.php?page=change_password'));
}

// Build strict allowlist of pages for this user's role
$allowedPages = array_map(static fn(array $item): string => $item['id'], portal_menu_for_role($role));
$allowedPages[] = 'change_password';

if (!in_array($page, $allowedPages, true)) {
    log_security_incident(
        (int)$user['id'],
        'unauthorized_page_access',
        'high',
        "Role '{$role}' attempted to access restricted or unknown portal page '{$page}'."
    );
    http_response_code(403);
    set_flash('error', 'Access denied: you are not authorized to open that page.');
    redirect(url('portal.php?page=welcome'));
}

// Load page module map
$moduleMap = [
    'welcome' => __DIR__ . '/includes/pages/shared_pages.php',
    'change_password' => __DIR__ . '/includes/pages/shared_pages.php',
    'newsletter' => __DIR__ . '/includes/pages/shared_pages.php',
    'announcement' => __DIR__ . '/includes/pages/shared_pages.php',

    'dashboard' => __DIR__ . '/includes/pages/student_pages.php',
    'profile' => $role === 'student'
        ? __DIR__ . '/includes/pages/student_pages.php'
        : __DIR__ . '/includes/pages/shared_pages.php',
    'classes' => __DIR__ . '/includes/pages/student_pages.php',
    'documents' => __DIR__ . '/includes/pages/student_pages.php',
    'evaluation' => __DIR__ . '/includes/pages/student_pages.php',

    'admin_dashboard' => __DIR__ . '/includes/pages/admin_pages.php',
    'admin_users' => __DIR__ . '/includes/pages/admin_pages.php',
    'admin_security' => __DIR__ . '/includes/pages/admin_pages.php',
    'admin_academic' => __DIR__ . '/includes/pages/admin_pages.php',
    'admin_appearance' => __DIR__ . '/includes/pages/admin_pages.php',
    'admin_backup' => __DIR__ . '/includes/pages/admin_pages.php',

    'registrar_dashboard' => __DIR__ . '/includes/pages/registrar_pages.php',
    'registrar_students' => __DIR__ . '/includes/pages/registrar_pages.php',
    'registrar_enrollment' => __DIR__ . '/includes/pages/registrar_pages.php',
    'registrar_grades' => __DIR__ . '/includes/pages/registrar_pages.php',
    'registrar_reports' => __DIR__ . '/includes/pages/registrar_pages.php',

    'dept_dashboard' => __DIR__ . '/includes/pages/dept_pages.php',
    'dept_classes' => __DIR__ . '/includes/pages/dept_pages.php',
    'dept_reports' => __DIR__ . '/includes/pages/dept_pages.php',
    'dept_evaluations' => __DIR__ . '/includes/pages/dept_pages.php',

    'inst_dashboard' => __DIR__ . '/includes/pages/instructor_pages.php',
    'inst_classes' => __DIR__ . '/includes/pages/instructor_pages.php',
    'inst_grades' => __DIR__ . '/includes/pages/instructor_pages.php',
    'inst_evaluations' => __DIR__ . '/includes/pages/instructor_pages.php',
];

require_once $moduleMap[$page];

$handlerFn = 'handle_' . $page . '_post';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();
    if (function_exists($handlerFn)) {
        $handlerFn($user);
    }
    redirect(url('portal.php?page=' . $page));
}

$titles = [
    'welcome' => 'Welcome',
    'change_password' => 'Change Password',
    'newsletter' => 'Newsletter',
    'announcement' => 'Announcement',
    'dashboard' => 'Dashboard',
    'profile' => $role === 'student' ? 'Profile / Enlistment' : 'My Profile',
    'classes' => 'Classes',
    'documents' => 'Documents',
    'evaluation' => 'Faculty Evaluation',
    'admin_dashboard' => 'Admin Dashboard',
    'admin_users' => 'User Management',
    'admin_security' => 'Security & Audit',
    'admin_academic' => 'Academic Settings',
    'admin_appearance' => 'Appearance Settings',
    'admin_backup' => 'Reports & Backup',
    'registrar_dashboard' => 'Registrar Dashboard',
    'registrar_students' => 'Student Records',
    'registrar_enrollment' => 'Enrollment & Classes',
    'registrar_grades' => 'Grades & Grade Password',
    'registrar_reports' => 'Documents & Reports',
    'dept_dashboard' => 'Department Head Dashboard',
    'dept_classes' => 'Class Monitoring',
    'dept_reports' => 'Academic Reports',
    'dept_evaluations' => 'Evaluation Reports',
    'inst_dashboard' => 'Instructor Dashboard',
    'inst_classes' => 'My Classes',
    'inst_grades' => 'Grade Encoding',
    'inst_evaluations' => 'Evaluation Summary',
];

render_portal_header($user, $page, $titles[$page] ?? 'Portal');
$renderFn = 'render_' . $page . '_page';
if (function_exists($renderFn)) {
    $renderFn($user);
}
render_portal_footer();
