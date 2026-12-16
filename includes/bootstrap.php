<?php
declare(strict_types=1);

/**
 * Core bootstrap:
 * - Config & crypto loading
 * - Asia/Manila error logging outside htdocs (never leak PHP/SQL errors to users)
 * - Strict security & anti-cache headers
 * - Hardened session setup + 10-minute idle timeout
 * - Least-privilege PDO connection
 */

require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/crypto.php';
require_once __DIR__ . '/icons.php';

date_default_timezone_set('Asia/Manila');

// Log all PHP errors outside htdocs; never display to users
ini_set('display_errors', '0');
ini_set('display_startup_errors', '0');
ini_set('log_errors', '1');
$logDir = ensure_storage_dir('logs');
ini_set('error_log', $logDir . DIRECTORY_SEPARATOR . 'app_errors.log');

function app_log_error(string $message): void
{
    $logDir = ensure_storage_dir('logs');
    $line = '[' . date('Y-m-d H:i:s T') . '] ' . $message . PHP_EOL;
    @file_put_contents($logDir . DIRECTORY_SEPARATOR . 'app_errors.log', $line, FILE_APPEND | LOCK_EX);
}

set_exception_handler(function (Throwable $e): void {
    app_log_error('Uncaught ' . get_class($e) . ': ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());
    if (!headers_sent()) {
        http_response_code(500);
        header('Content-Type: text/html; charset=UTF-8');
        header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    }
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>System Notice</title>'
        . '<link rel="stylesheet" href="' . htmlspecialchars(BASE_URL . 'assets/css/campusshield.css', ENT_QUOTES, 'UTF-8') . '">'
        . '</head><body><div class="cs-content">'
        . '<div class="cs-card cs-mt-md">'
        . '<h2 class="cs-card-title">Unable to Process Request</h2>'
        . '<p>A system error occurred while processing your request. The event has been recorded securely. Please try again.</p>'
        . '<p><a class="cs-btn cs-btn-sm" href="' . htmlspecialchars(BASE_URL, ENT_QUOTES, 'UTF-8') . '">Return to CampusShield</a></p>'
        . '</div></div></body></html>';
    exit;
});

set_error_handler(function (int $severity, string $message, string $file, int $line): bool {
    if (!(error_reporting() & $severity)) {
        return false;
    }
    app_log_error("PHP Error [$severity]: $message in $file:$line");
    return true;
});

function send_security_headers(bool $allowNoStore = true): void
{
    if (headers_sent()) {
        return;
    }
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
    header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'");
    if ($allowNoStore) {
        header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
        header('Pragma: no-cache');
        header('Expires: 0');
    }
}

function start_secure_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    ini_set('session.cookie_httponly', '1');
    ini_set('session.gc_maxlifetime', (string)IDLE_TIMEOUT_SECONDS);

    session_name(SESSION_COOKIE_NAME);
    $isHttps = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => BASE_URL,
        'secure' => $isHttps,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_start();

    // Enforce 10-minute idle timeout for authenticated sessions
    if (!empty($_SESSION['user_id'])) {
        $last = (int)($_SESSION['last_activity'] ?? 0);
        if ($last > 0 && (time() - $last) > IDLE_TIMEOUT_SECONDS) {
            destroy_session_completely();
            session_start();
            set_flash('error', 'Your session expired after 10 minutes of inactivity. Please sign in again.');
            redirect(url('login.php'));
        }
        $_SESSION['last_activity'] = time();
    }
}

function destroy_session_completely(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(
                session_name(),
                '',
                [
                    'expires' => time() - 42000,
                    'path' => $params['path'],
                    'domain' => $params['domain'] ?? '',
                    'secure' => (bool)$params['secure'],
                    'httponly' => (bool)$params['httponly'],
                    'samesite' => $params['samesite'] ?? 'Strict',
                ]
            );
        }
        session_destroy();
    }
}

function db(): PDO
{
    static $pdo = null;
    if ($pdo === null) {
        $dsn = 'mysql:host=' . DB_HOST . ';port=' . DB_PORT . ';dbname=' . DB_NAME . ';charset=utf8mb4';
        $pdo = new PDO($dsn, DB_USER, DB_PASS, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);
        $pdo->exec("SET time_zone = '+08:00'");
    }
    return $pdo;
}

function e(mixed $value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function url(string $path = ''): string
{
    return BASE_URL . ltrim($path, '/');
}

function redirect(string $location): void
{
    header('Location: ' . $location);
    exit;
}

function client_ip(): string
{
    return substr((string)($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1'), 0, 45);
}

function set_flash(string $type, string $message): void
{
    $_SESSION['_flash'] = [
        'type' => $type,
        'message' => $message,
    ];
}

function pop_flash(): ?array
{
    if (empty($_SESSION['_flash']) || !is_array($_SESSION['_flash'])) {
        return null;
    }
    $flash = $_SESSION['_flash'];
    unset($_SESSION['_flash']);
    return $flash;
}

if (PHP_SAPI !== 'cli') {
    send_security_headers(true);
    start_secure_session();
}
