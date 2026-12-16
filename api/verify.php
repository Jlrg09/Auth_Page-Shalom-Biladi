<?php
declare(strict_types=1);

require_once __DIR__ . '/../app/bootstrap.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('Vary: Origin');

try {
    $pdo = db();
    $origin = (string) ($_SERVER['HTTP_ORIGIN'] ?? '');
    if ($origin !== '') {
        $originParts = parse_url($origin);
        $canonicalOrigin = is_array($originParts) && isset($originParts['scheme'], $originParts['host'])
            ? strtolower($originParts['scheme']) . '://' . strtolower($originParts['host'])
                . (isset($originParts['port']) ? ':' . $originParts['port'] : '')
            : '';
        if (
            $canonicalOrigin !== strtolower($origin)
            || strtolower((string) ($originParts['scheme'] ?? '')) !== 'https'
            || isset($originParts['user'])
            || isset($originParts['pass'])
        ) {
            http_response_code(403);
            echo json_encode(['error' => 'Origen no autorizado.']);
            exit;
        }

        $clientQuery = $pdo->prepare(
            'SELECT id FROM clientes_app
             WHERE dominio = :dominio AND estado_activo = 1 LIMIT 1'
        );
        $clientQuery->execute(['dominio' => $origin]);
        if (!$clientQuery->fetch()) {
            http_response_code(403);
            echo json_encode(['error' => 'Origen no autorizado.']);
            exit;
        }
        header('Access-Control-Allow-Origin: ' . $origin);
        header('Access-Control-Allow-Credentials: true');
        header('Access-Control-Allow-Methods: GET, OPTIONS');
        header('Access-Control-Allow-Headers: Content-Type');
    }

    if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
        http_response_code(204);
        exit;
    }
    if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
        http_response_code(405);
        header('Allow: GET, OPTIONS');
        echo json_encode(['error' => 'Método no permitido.']);
        exit;
    }

    if (!isset($_SESSION['user_id'])) {
        http_response_code(401);
        echo json_encode(['error' => 'No hay una sesión autenticada.']);
        exit;
    }

    $user = authenticatedSessionUser($pdo);
    if (!$user) {
        http_response_code(401);
        echo json_encode(['error' => 'La sesión ya no es válida.']);
        exit;
    }

    $touch = $pdo->prepare(
        'UPDATE tokens_sesion SET ultimo_uso = UTC_TIMESTAMP()
         WHERE token_hash = :token_hash'
    );
    $touch->execute(['token_hash' => hash('sha256', session_id())]);

    echo json_encode([
        'authenticated' => true,
        'user' => [
            'id' => (int) $user['id'],
            'email' => $user['email'],
            'nombre' => $user['nombre'],
            'rol' => $user['rol'],
        ],
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
} catch (PDOException | RuntimeException $exception) {
    error_log('Error al ejecutar api/verify.php: ' . $exception->getMessage());
    http_response_code(503);
    echo json_encode(['error' => 'El servicio no está disponible.']);
}
