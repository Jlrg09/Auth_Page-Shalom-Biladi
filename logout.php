<?php
declare(strict_types=1);

require_once __DIR__ . '/app/bootstrap.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    header('Allow: POST');
    exit('Método no permitido.');
}

$csrfInput = $_POST['csrf_token'] ?? '';
if (!is_string($csrfInput) || !hash_equals($_SESSION['csrf_token'], $csrfInput)) {
    http_response_code(400);
    exit('La solicitud expiró. Recarga la página e inténtalo de nuevo.');
}

if (isset($_SESSION['user_id'])) {
    $query = db()->prepare(
        'UPDATE tokens_sesion SET revocado = 1
         WHERE token_hash = :token_hash AND usuario_id = :usuario_id'
    );
    $query->execute([
        'token_hash' => hash('sha256', session_id()),
        'usuario_id' => (int) $_SESSION['user_id'],
    ]);
    $revokeOidc = db()->prepare(
        'UPDATE oidc_access_tokens SET revocado = 1
         WHERE auth_session_hash = :auth_session_hash'
    );
    $revokeOidc->execute(['auth_session_hash' => hash('sha256', session_id())]);
}

$_SESSION = [];
$params = session_get_cookie_params();
setcookie(session_name(), '', [
    'expires' => time() - 42000,
    'path' => $params['path'],
    'domain' => $params['domain'],
    'secure' => true,
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_destroy();

header('Location: default.php', true, 303);
exit;
