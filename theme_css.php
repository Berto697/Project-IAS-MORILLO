<?php
declare(strict_types=1);

/**
 * Dynamic CSS variables served via same-origin stylesheet so CSP stays strict (no unsafe-inline).
 */
require_once __DIR__ . '/includes/bootstrap.php';
require_once __DIR__ . '/includes/security.php';

header('Content-Type: text/css; charset=UTF-8');
$theme = get_appearance_settings();

$primary = sanitize_hex_color((string)$theme['primary_color'], '#2563EB');
$sidebar = sanitize_hex_color((string)$theme['sidebar_color'], '#1E293B');
$button  = sanitize_hex_color((string)$theme['button_color'], '#1D4ED8');
$bg      = sanitize_hex_color((string)$theme['background_color'], '#F4F7FB');

echo ":root {\n";
echo "  --cs-primary: {$primary};\n";
echo "  --cs-sidebar: {$sidebar};\n";
echo "  --cs-button: {$button};\n";
echo "  --cs-bg: {$bg};\n";
echo "}\n";

$baseDir = __DIR__;
if (!empty($theme['login_bg_path']) && file_exists($baseDir . '/' . $theme['login_bg_path'])) {
    $loginBgUrl = url((string)$theme['login_bg_path']);
    echo ".cs-auth-body.has-custom-bg { background-image: url('" . addslashes($loginBgUrl) . "'); }\n";
}
if (!empty($theme['banner_bg_path']) && file_exists($baseDir . '/' . $theme['banner_bg_path'])) {
    $bannerBgUrl = url((string)$theme['banner_bg_path']);
    echo ".cs-banner.has-custom-bg { background-image: linear-gradient(125deg, rgba(15,23,42,0.72), rgba(37,99,235,0.72)), url('" . addslashes($bannerBgUrl) . "'); }\n";
}
