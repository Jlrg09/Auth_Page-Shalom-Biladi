<?php
declare(strict_types=1);

require_once __DIR__ . '/config.php';

define('DUMMY_PASSWORD_HASH', '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2uheWG/igi.');

if (headers_sent()) {
    throw new RuntimeException('No se pudo iniciar la sesión porque ya se enviaron encabezados.');
}

if (PHP_SAPI !== 'cli') {
    $isHttps = (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off')
        || (string) ($_SERVER['SERVER_PORT'] ?? '') === '443';
    if (!$isHttps) {
        http_response_code(403);
        header('Content-Type: text/plain; charset=utf-8');
        echo 'Se requiere una conexión HTTPS para usar el inicio de sesión.';
        exit(1);
    }

    header('Cache-Control: no-store, private');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: strict-origin-when-cross-origin');

    session_name('SHALOM_SSO');
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'domain' => '.shalombiladi.com',
        'secure' => true,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    ini_set('session.cookie_httponly', '1');
    ini_set('session.cookie_secure', '1');
    ini_set('session.gc_maxlifetime', '28800');
    session_start();

    if (!isset($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
}

function db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    foreach (['DB_HOST', 'DB_NAME', 'DB_USER', 'DB_PASS'] as $setting) {
        if (constant($setting) === '') {
            throw new RuntimeException('Completa DB_HOST, DB_NAME, DB_USER y DB_PASS en Auth_Page/.env.');
        }
    }

    if (
        preg_match('/^[A-Za-z0-9._:-]+$/', DB_HOST) !== 1
        || preg_match('/^[A-Za-z0-9_]+$/', DB_NAME) !== 1
        || preg_match('/^[A-Za-z0-9_-]+$/', DB_USER) !== 1
        || filter_var(DB_PORT, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 65535]]) === false
    ) {
        throw new RuntimeException('La configuración de MySQL en Auth_Page/.env no es válida.');
    }

    $dsn = 'mysql:host=' . DB_HOST . ';port=' . DB_PORT . ';dbname=' . DB_NAME . ';charset=utf8mb4';
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);

    return $pdo;
}

function findClientForRedirect(PDO $pdo, string $redirectUri): ?array
{
    if ($redirectUri === '') {
        return null;
    }

    $query = $pdo->prepare(
        'SELECT id, nombre, dominio, redirect_uri
         FROM clientes_app
         WHERE redirect_uri = :redirect_uri AND estado_activo = 1
         LIMIT 1'
    );
    $query->execute(['redirect_uri' => $redirectUri]);
    $client = $query->fetch();

    if ($client) {
        $parts = parse_url((string) $client['redirect_uri']);
        $origin = is_array($parts) && isset($parts['scheme'], $parts['host'])
            ? strtolower($parts['scheme']) . '://' . strtolower($parts['host'])
                . (isset($parts['port']) ? ':' . $parts['port'] : '')
            : '';
        if (
            !filter_var($client['redirect_uri'], FILTER_VALIDATE_URL)
            || preg_match('/[\r\n]/', (string) $client['redirect_uri'])
            || $origin !== strtolower((string) $client['dominio'])
            || !isset($parts['scheme'])
            || strtolower($parts['scheme']) !== 'https'
            || isset($parts['user'])
            || isset($parts['pass'])
        ) {
            return null;
        }
    }

    return $client ?: null;
}

function authenticatedSessionUser(PDO $pdo): ?array
{
    if (!isset($_SESSION['user_id'])) {
        return null;
    }

    $query = $pdo->prepare(
        'SELECT u.id, u.email, u.nombre, u.rol
         FROM tokens_sesion t
         INNER JOIN usuarios u ON u.id = t.usuario_id
         WHERE t.token_hash = :token_hash
           AND t.usuario_id = :usuario_id
           AND t.revocado = 0
           AND t.fecha_expiracion > UTC_TIMESTAMP()
           AND u.estado_activo = 1
         LIMIT 1'
    );
    $query->execute([
        'token_hash' => hash('sha256', session_id()),
        'usuario_id' => (int) $_SESSION['user_id'],
    ]);
    $user = $query->fetch();

    return $user ?: null;
}

function loginAttemptKey(string $email): string
{
    $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? 'unknown');
    return hash('sha256', strtolower(trim($email)) . "\0" . $ip);
}

function isLoginRateLimited(PDO $pdo, string $key): bool
{
    $query = $pdo->prepare(
        'SELECT intentos, fecha_inicio
         FROM intentos_login
         WHERE clave = :clave
           AND fecha_inicio >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 15 MINUTE)
         LIMIT 1'
    );
    $query->execute(['clave' => $key]);
    $attempt = $query->fetch();

    return $attempt && (int) $attempt['intentos'] >= 5;
}

function recordFailedLogin(PDO $pdo, string $key): void
{
    $query = $pdo->prepare(
        'INSERT INTO intentos_login (clave, intentos, fecha_inicio)
         VALUES (:clave, 1, UTC_TIMESTAMP())
         ON DUPLICATE KEY UPDATE
           intentos = IF(fecha_inicio < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 15 MINUTE), 1, intentos + 1),
           fecha_inicio = IF(fecha_inicio < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 15 MINUTE), UTC_TIMESTAMP(), fecha_inicio)'
    );
    $query->execute(['clave' => $key]);
}

function clearFailedLogins(PDO $pdo, string $key): void
{
    $query = $pdo->prepare('DELETE FROM intentos_login WHERE clave = :clave');
    $query->execute(['clave' => $key]);
}
