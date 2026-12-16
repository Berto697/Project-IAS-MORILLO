<?php
declare(strict_types=1);

/**
 * CampusShield - Central Application & Database Configuration (Template)
 * Copy to config/config.php and set local credentials before running.
 */

date_default_timezone_set('Asia/Manila');

define('APP_NAME', 'CampusShield');
define('APP_VERSION', '1.0.0');
define('BASE_URL', '/campusshield/');

// Database settings (least-privilege application user; never connect as root)
define('DB_HOST', '127.0.0.1');
define('DB_PORT', '3306');
define('DB_NAME', 'campusshield');
define('DB_USER', 'campusshield_app');
define('DB_PASS', 'CHANGE_ME_TO_STRONG_APP_DB_PASSWORD');

// External storage outside htdocs (keys, logs, backups, protected grade files)
define('STORAGE_PATH', 'C:/xampp/campusshield_storage');

// Security policy constants
define('SESSION_COOKIE_NAME', 'CAMPUSSHIELD_SID');
define('IDLE_TIMEOUT_SECONDS', 600); // 10 minutes
define('MAX_LOGIN_ATTEMPTS', 5);
define('LOGIN_LOCKOUT_MINUTES', 15);
define('MAX_GRADE_ATTEMPTS', 5);
define('GRADE_LOCKOUT_MINUTES', 15);
define('MIN_PASSWORD_LENGTH', 10);
define('MAX_UPLOAD_BYTES', 2 * 1024 * 1024); // 2 MB
