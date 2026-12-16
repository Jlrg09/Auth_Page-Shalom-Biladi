<?php
declare(strict_types=1);

require_once __DIR__ . '/../app/oidc.php';

header('Cache-Control: no-store');
header('Pragma: no-cache');
header('Content-Type: application/json; charset=utf-8');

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

    $grantType = $_POST['grant_type'] ?? '';
    $bodyClientId = $_POST['client_id'] ?? '';
    $code = $_POST['code'] ?? '';
    $redirectUri = $_POST['redirect_uri'] ?? '';
    $verifier = $_POST['code_verifier'] ?? '';
    if (
        $grantType !== 'authorization_code'
        || ($bodyClientId !== '' && (
            !is_string($bodyClientId)
            || !hash_equals((string) $client['oidc_client_id'], $bodyClientId)
        ))
        || !is_string($code) || $code === '' || strlen($code) > 128
        || !is_string($redirectUri) || $redirectUri === ''
        || !is_string($verifier) || preg_match('/^[A-Za-z0-9._~-]{43,128}$/', $verifier) !== 1
    ) {
        oidc_error('invalid_request', 400, 'Parámetros del intercambio no válidos.');
        exit;
    }

    $pdo->beginTransaction();
    $query = $pdo->prepare(
        'SELECT usuario_id, cliente_app_id, redirect_uri, code_challenge, nonce, scopes,
                auth_session_hash
         FROM oidc_authorization_codes
         WHERE code_hash = :code_hash AND consumido = 0
           AND fecha_expiracion > UTC_TIMESTAMP()
         LIMIT 1 FOR UPDATE'
    );
    $query->execute(['code_hash' => hash('sha256', $code)]);
    $authorization = $query->fetch();
    $challenge = oidc_base64url_encode(hash('sha256', $verifier, true));

    if (
        !$authorization
        || (int) $authorization['cliente_app_id'] !== (int) $client['id']
        || !hash_equals((string) $authorization['redirect_uri'], $redirectUri)
        || !hash_equals((string) $authorization['code_challenge'], $challenge)
    ) {
        $pdo->rollBack();
        oidc_error('invalid_grant', 400, 'El código expiró o no es válido.');
        exit;
    }

    $user = oidc_user_by_id($pdo, (int) $authorization['usuario_id']);
    if (!$user) {
        $pdo->rollBack();
        oidc_error('invalid_grant', 400, 'El usuario ya no está disponible.');
        exit;
    }

    $consume = $pdo->prepare(
        'UPDATE oidc_authorization_codes SET consumido = 1 WHERE code_hash = :code_hash'
    );
    $accessToken = oidc_base64url_encode(random_bytes(32));
    $scopes = oidc_scope_list((string) $authorization['scopes']);
    $insert = $pdo->prepare(
        'INSERT INTO oidc_access_tokens
            (token_hash, cliente_app_id, usuario_id, scopes, auth_session_hash,
             fecha_creacion, fecha_expiracion)
         VALUES (:token_hash, :cliente_app_id, :usuario_id, :scopes, :auth_session_hash, UTC_TIMESTAMP(),
                 DATE_ADD(UTC_TIMESTAMP(), INTERVAL 10 MINUTE))'
    );
    $insert->execute([
        'token_hash' => hash('sha256', $accessToken),
        'cliente_app_id' => (int) $client['id'],
        'usuario_id' => (int) $user['id'],
        'scopes' => implode(' ', $scopes),
        'auth_session_hash' => (string) $authorization['auth_session_hash'],
    ]);
    $idToken = oidc_sign_id_token(
        $user,
        (string) $client['oidc_client_id'],
        (string) $authorization['nonce'],
        $scopes
    );
    $consume->execute(['code_hash' => hash('sha256', $code)]);
    $pdo->commit();

    oidc_json([
        'access_token' => $accessToken,
        'token_type' => 'Bearer',
        'expires_in' => 600,
        'scope' => implode(' ', $scopes),
        'id_token' => $idToken,
    ]);
} catch (PDOException | RuntimeException $exception) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    error_log('Error al ejecutar oauth/token.php: ' . $exception->getMessage());
    oidc_error('server_error', 503, 'El servicio no está disponible.');
}
