<?php
declare(strict_types=1);

require_once __DIR__ . '/../app/bootstrap.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('Vary: Origin');
header('X-Content-Type-Options: nosniff');

$method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
if (!in_array($method, ['GET', 'POST'], true)) {
    http_response_code(405);
    header('Allow: GET, POST');
    echo json_encode(['error' => 'Método no permitido.']);
    exit;
}

$origin = (string) ($_SERVER['HTTP_ORIGIN'] ?? '');
$requestedRedirect = $_POST['redirect_uri'] ?? $_GET['redirect_uri'] ?? '';
$redirectUri = is_string($requestedRedirect) ? trim($requestedRedirect) : '';
$originParts = parse_url($origin);
$canonicalOrigin = is_array($originParts) && isset($originParts['scheme'], $originParts['host'])
    ? strtolower($originParts['scheme']) . '://' . strtolower($originParts['host'])
        . (isset($originParts['port']) ? ':' . $originParts['port'] : '')
    : '';

try {
    $pdo = db();
    $client = findClientForRedirect($pdo, $redirectUri);
    if (
        $client === null
        || $origin === ''
        || $canonicalOrigin !== strtolower($origin)
        || strtolower((string) ($originParts['scheme'] ?? '')) !== 'https'
        || isset($originParts['user'])
        || isset($originParts['pass'])
        || !hash_equals(strtolower((string) $client['dominio']), strtolower($origin))
    ) {
        http_response_code(403);
        echo json_encode(['error' => 'Aplicación no autorizada.']);
        exit;
    }

    header('Access-Control-Allow-Origin: ' . $origin);
    header('Access-Control-Allow-Credentials: true');
    header('Access-Control-Allow-Methods: GET, POST');
    header('Access-Control-Allow-Headers: Content-Type');

    if ($method === 'GET') {
        if (authenticatedSessionUser($pdo) === null) {
            http_response_code(401);
            echo json_encode(['error' => 'No hay una sesión autenticada.']);
            exit;
        }

        echo json_encode(['csrf_token' => $_SESSION['csrf_token']]);
        exit;
    }

    $csrfInput = $_POST['csrf_token'] ?? '';
    if (!is_string($csrfInput) || !hash_equals($_SESSION['csrf_token'], $csrfInput)) {
        http_response_code(400);
        echo json_encode(['error' => 'La solicitud expiró. Inicia de nuevo el cierre de sesión.']);
        exit;
    }

    if (isset($_SESSION['user_id'])) {
        $query = $pdo->prepare(
            'UPDATE tokens_sesion SET revocado = 1
             WHERE token_hash = :token_hash AND usuario_id = :usuario_id'
        );
        $query->execute([
            'token_hash' => hash('sha256', session_id()),
            'usuario_id' => (int) $_SESSION['user_id'],
        ]);
        $revokeOidc = $pdo->prepare(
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

    echo json_encode(['message' => 'Sesión central cerrada.']);
} catch (PDOException | RuntimeException $exception) {
    error_log('Error al ejecutar api/logout.php: ' . $exception->getMessage());
    http_response_code(503);
    echo json_encode(['error' => 'No se pudo cerrar la sesión central.']);
}
