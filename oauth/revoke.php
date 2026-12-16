<?php
declare(strict_types=1);

require_once __DIR__ . '/../app/oidc.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    oidc_error('invalid_request', 405, 'Solo se permite POST.');
    exit;
}
if (preg_match('/^application\/x-www-form-urlencoded(?:\s*;|$)/i', (string) ($_SERVER['CONTENT_TYPE'] ?? '')) !== 1) {
    oidc_error('invalid_request', 400, 'Usa application/x-www-form-urlencoded.');
    exit;
}

try {
    $pdo = db();
    $client = oidc_authenticated_client($pdo);
    if (!$client) {
        oidc_error('invalid_client', 401, 'Autenticación de cliente no válida.');
        exit;
    }

    $token = $_POST['token'] ?? '';
    if (!is_string($token) || $token === '') {
        oidc_error('invalid_request', 400, 'Falta el parámetro token.');
        exit;
    }

    $revoke = $pdo->prepare(
        'UPDATE oidc_access_tokens SET revocado = 1
         WHERE token_hash = :token_hash AND cliente_app_id = :cliente_app_id'
    );
    $revoke->execute([
        'token_hash' => hash('sha256', $token),
        'cliente_app_id' => (int) $client['id'],
    ]);
    oidc_json(new stdClass());
} catch (PDOException | RuntimeException $exception) {
    error_log('Error al ejecutar oauth/revoke.php: ' . $exception->getMessage());
    oidc_error('server_error', 503, 'El servicio no está disponible.');
}
