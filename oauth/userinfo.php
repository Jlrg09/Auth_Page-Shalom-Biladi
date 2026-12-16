<?php
declare(strict_types=1);

require_once __DIR__ . '/../app/oidc.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    header('Allow: GET');
    oidc_error('invalid_request', 405, 'Solo se permite GET.');
    exit;
}

try {
    $token = oidc_bearer_token();
    if ($token === null) {
        header('WWW-Authenticate: Bearer');
        oidc_error('invalid_token', 401, 'Se requiere un access token válido.');
        exit;
    }

    $pdo = db();
    $record = oidc_access_token_record($pdo, $token);
    if (!$record) {
        header('WWW-Authenticate: Bearer error="invalid_token"');
        oidc_error('invalid_token', 401, 'El access token expiró o no es válido.');
        exit;
    }

    $user = oidc_user_by_id($pdo, (int) $record['usuario_id']);
    if (!$user) {
        oidc_error('invalid_token', 401, 'El usuario ya no está disponible.');
        exit;
    }

    $scopes = oidc_scope_list((string) $record['scopes']);
    $claims = ['sub' => (string) $user['id']];
    if (in_array('profile', $scopes, true)) {
        $claims['name'] = (string) $user['nombre'];
    }
    if (in_array('email', $scopes, true)) {
        $claims['email'] = (string) $user['email'];
    }
    oidc_json($claims);
} catch (PDOException | RuntimeException $exception) {
    error_log('Error al ejecutar oauth/userinfo.php: ' . $exception->getMessage());
    oidc_error('server_error', 503, 'El servicio no está disponible.');
}
