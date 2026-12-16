<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/bootstrap.php';
require_once __DIR__ . '/includes/security.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    redirect(url('login.php'));
}

verify_csrf();
$uid = !empty($_SESSION['user_id']) ? (int)$_SESSION['user_id'] : null;
if ($uid !== null) {
    log_security_incident($uid, 'user_logout', 'low', 'User logged out cleanly.');
}
destroy_session_completely();
session_start();
set_flash('success', 'You have been securely logged out.');
redirect(url('login.php'));
