<?php
declare(strict_types=1);

$envFile = dirname(__DIR__) . '/.env';
if (is_file($envFile)) {
    $lines = file($envFile, FILE_IGNORE_NEW_LINES);
    if ($lines === false) {
        throw new RuntimeException('No se pudo leer el archivo .env de Auth_Page.');
    }

    foreach ($lines as $index => $line) {
        $line = trim($line);
        if ($line === '' || str_starts_with($line, '#')) {
            continue;
        }

        if (preg_match('/^([A-Z_][A-Z0-9_]*)\s*=\s*(.*)$/', $line, $matches) !== 1) {
            throw new RuntimeException(sprintf(
                'Formato no válido en Auth_Page/.env, línea %d. Usa CLAVE=valor.',
                $index + 1
            ));
        }

        $name = $matches[1];
        $value = trim($matches[2]);
        if (
            strlen($value) >= 2
            && (($value[0] === '"' && $value[strlen($value) - 1] === '"')
                || ($value[0] === "'" && $value[strlen($value) - 1] === "'"))
        ) {
            $value = substr($value, 1, -1);
        }

        if (getenv($name) === false) {
            putenv($name . '=' . $value);
        }
    }
}

define('DB_HOST', getenv('DB_HOST') !== false ? (string) getenv('DB_HOST') : '');
define('DB_NAME', getenv('DB_NAME') !== false ? (string) getenv('DB_NAME') : '');
define('DB_USER', getenv('DB_USER') !== false ? (string) getenv('DB_USER') : '');
define('DB_PASS', getenv('DB_PASS') !== false ? (string) getenv('DB_PASS') : '');
define('DB_PORT', getenv('DB_PORT') !== false ? (string) getenv('DB_PORT') : '3306');
define('OIDC_ISSUER', getenv('OIDC_ISSUER') !== false
    ? rtrim((string) getenv('OIDC_ISSUER'), '/')
    : 'https://auth.shalombiladi.com');
define('OIDC_PRIVATE_KEY_PATH', getenv('OIDC_PRIVATE_KEY_PATH') !== false
    ? (string) getenv('OIDC_PRIVATE_KEY_PATH')
    : '');
define('OIDC_KEY_ID', getenv('OIDC_KEY_ID') !== false ? (string) getenv('OIDC_KEY_ID') : '');
define('ADMIN_CREATE_PASSWORD_HASH', getenv('ADMIN_CREATE_PASSWORD_HASH') !== false
    ? (string) getenv('ADMIN_CREATE_PASSWORD_HASH')
    : '');
define('SMTP_HOST', getenv('SMTP_HOST') !== false ? (string) getenv('SMTP_HOST') : 'smtp.hostinger.com');
define('SMTP_PORT', getenv('SMTP_PORT') !== false ? (string) getenv('SMTP_PORT') : '465');
define('SMTP_SECURE', getenv('SMTP_SECURE') !== false
    ? strtolower((string) getenv('SMTP_SECURE'))
    : 'ssl');
define('SMTP_USERNAME', getenv('SMTP_USERNAME') !== false ? (string) getenv('SMTP_USERNAME') : '');
define('SMTP_PASSWORD', getenv('SMTP_PASSWORD') !== false ? (string) getenv('SMTP_PASSWORD') : '');
define('MAIL_FROM', getenv('MAIL_FROM') !== false
    ? (string) getenv('MAIL_FROM')
    : SMTP_USERNAME);
