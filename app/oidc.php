<?php
declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

function oidc_json(array|object $payload, int $status = 200): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    header('Pragma: no-cache');
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
}

function oidc_error(string $error, int $status = 400, string $description = ''): void
{
    $payload = ['error' => $error];
    if ($description !== '') {
        $payload['error_description'] = $description;
    }
    oidc_json($payload, $status);
}

function oidc_base64url_encode(string $value): string
{
    return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
}

function oidc_validate_config(): void
{
    $issuer = parse_url(OIDC_ISSUER);
    if (
        !is_array($issuer)
        || strtolower((string) ($issuer['scheme'] ?? '')) !== 'https'
        || !isset($issuer['host'])
        || isset($issuer['user'])
        || isset($issuer['pass'])
        || isset($issuer['query'])
        || isset($issuer['fragment'])
        || (isset($issuer['path']) && $issuer['path'] !== '')
    ) {
        throw new RuntimeException('OIDC_ISSUER debe ser el origen HTTPS de Auth, sin ruta ni parámetros.');
    }
}

function oidc_scope_list(string $scope): array
{
    $scopes = preg_split('/\s+/', trim($scope), -1, PREG_SPLIT_NO_EMPTY);
    return $scopes === false ? [] : array_values(array_unique($scopes));
}

function oidc_is_gesdoc_client(array $client): bool
{
    return ($client['dominio'] ?? null) === 'https://gestion.shalombiladi.com'
        && ($client['redirect_uri'] ?? null) === 'https://gestion.shalombiladi.com/oidc-callback.php';
}

function oidc_missing_granted_scopes(array $requestedScopes, array $grantedScopes): array
{
    return array_values(array_diff($requestedScopes, $grantedScopes));
}

function oidc_consent_scopes_to_display(
    array $client,
    array $requestedScopes,
    array $grantedScopes,
    array $prompt
): array {
    return oidc_is_gesdoc_client($client) && !in_array('consent', $prompt, true)
        ? oidc_missing_granted_scopes($requestedScopes, $grantedScopes)
        : $requestedScopes;
}

function oidc_requires_consent(
    array $client,
    array $requestedScopes,
    array $grantedScopes,
    array $prompt
): bool {
    if (in_array('consent', $prompt, true)) {
        return true;
    }

    return !oidc_is_gesdoc_client($client)
        || oidc_missing_granted_scopes($requestedScopes, $grantedScopes) !== [];
}

function oidc_prompt_none_error(bool $authenticated, bool $requiresConsent): ?string
{
    if (!$authenticated) {
        return 'login_required';
    }
    return $requiresConsent ? 'consent_required' : null;
}

function oidc_parse_prompt(string $promptValue): ?array
{
    $prompt = oidc_scope_list($promptValue);
    if (
        count($prompt) !== count(array_intersect($prompt, ['consent', 'none']))
        || count($prompt) !== count(array_unique($prompt))
        || (in_array('none', $prompt, true) && count($prompt) > 1)
    ) {
        return null;
    }

    return $prompt;
}

function oidc_valid_consent_submission(
    ?array $request,
    mixed $csrf,
    mixed $decision,
    string $sessionCsrf
): bool {
    return $request !== null
        && is_string($csrf)
        && hash_equals($sessionCsrf, $csrf)
        && in_array($decision, ['approve', 'deny'], true);
}

function oidc_authorization_location(string $redirectUri, array $parameters): string
{
    $separator = str_contains($redirectUri, '?') ? '&' : '?';
    return $redirectUri . $separator
        . http_build_query($parameters, '', '&', PHP_QUERY_RFC3986);
}

function oidc_authorization_redirect_response(string $redirectUri, array $parameters): array
{
    return [
        'status' => 302,
        'location' => oidc_authorization_location($redirectUri, $parameters),
    ];
}

function oidc_authorization_error_location(array $request, string $error): string
{
    return oidc_authorization_location((string) $request['redirect_uri'], [
        'iss' => OIDC_ISSUER,
        'state' => (string) $request['state'],
        'error' => $error,
    ]);
}

function oidc_authorization_grant(PDO $pdo, int $clientId, int $userId): array
{
    $query = $pdo->prepare(
        'SELECT scopes
         FROM oidc_authorization_grants
         WHERE cliente_app_id = :cliente_app_id
           AND usuario_id = :usuario_id
           AND fecha_revocacion IS NULL
         LIMIT 1'
    );
    $query->execute([
        'cliente_app_id' => $clientId,
        'usuario_id' => $userId,
    ]);
    $grant = $query->fetch();

    return $grant ? oidc_scope_list((string) $grant['scopes']) : [];
}

function oidc_store_authorization_grant(PDO $pdo, int $clientId, int $userId, array $scopes): void
{
    $create = $pdo->prepare(
        'INSERT INTO oidc_authorization_grants
            (cliente_app_id, usuario_id, scopes, fecha_consentimiento)
         VALUES (:cliente_app_id, :usuario_id, :scopes, UTC_TIMESTAMP())
         ON DUPLICATE KEY UPDATE id = id'
    );
    $create->execute([
        'cliente_app_id' => $clientId,
        'usuario_id' => $userId,
        'scopes' => implode(' ', array_values(array_unique($scopes))),
    ]);

    $query = $pdo->prepare(
        'SELECT id, scopes, fecha_revocacion
         FROM oidc_authorization_grants
         WHERE cliente_app_id = :cliente_app_id AND usuario_id = :usuario_id
         LIMIT 1 FOR UPDATE'
    );
    $query->execute([
        'cliente_app_id' => $clientId,
        'usuario_id' => $userId,
    ]);
    $existing = $query->fetch();
    $mergedScopes = $existing && $existing['fecha_revocacion'] === null
        ? array_values(array_unique(array_merge(
            oidc_scope_list((string) $existing['scopes']),
            $scopes
        )))
        : array_values(array_unique($scopes));
    $scopeValue = implode(' ', $mergedScopes);

    if ($existing) {
        $update = $pdo->prepare(
            'UPDATE oidc_authorization_grants
             SET scopes = :scopes, fecha_consentimiento = UTC_TIMESTAMP(),
                 fecha_revocacion = NULL
             WHERE id = :id'
        );
        $update->execute([
            'scopes' => $scopeValue,
            'id' => (int) $existing['id'],
        ]);
    }
}

function oidc_revoke_authorization_grant(PDO $pdo, int $clientId, int $userId): void
{
    $grant = $pdo->prepare(
        'UPDATE oidc_authorization_grants
         SET fecha_revocacion = UTC_TIMESTAMP()
         WHERE cliente_app_id = :cliente_app_id
           AND usuario_id = :usuario_id
           AND fecha_revocacion IS NULL'
    );
    $grant->execute([
        'cliente_app_id' => $clientId,
        'usuario_id' => $userId,
    ]);

    $codes = $pdo->prepare(
        'UPDATE oidc_authorization_codes SET consumido = 1
         WHERE cliente_app_id = :cliente_app_id AND usuario_id = :usuario_id
           AND consumido = 0'
    );
    $codes->execute([
        'cliente_app_id' => $clientId,
        'usuario_id' => $userId,
    ]);

    $tokens = $pdo->prepare(
        'UPDATE oidc_access_tokens SET revocado = 1
         WHERE cliente_app_id = :cliente_app_id AND usuario_id = :usuario_id
           AND revocado = 0'
    );
    $tokens->execute([
        'cliente_app_id' => $clientId,
        'usuario_id' => $userId,
    ]);
}

function oidc_issue_authorization_code(PDO $pdo, array $request, array $user): string
{
    $code = oidc_base64url_encode(random_bytes(32));
    $insert = $pdo->prepare(
        'INSERT INTO oidc_authorization_codes
            (code_hash, cliente_app_id, usuario_id, redirect_uri, code_challenge,
             nonce, scopes, auth_session_hash, fecha_creacion, fecha_expiracion)
         VALUES (:code_hash, :cliente_app_id, :usuario_id, :redirect_uri, :code_challenge,
                 :nonce, :scopes, :auth_session_hash, UTC_TIMESTAMP(),
                 DATE_ADD(UTC_TIMESTAMP(), INTERVAL 5 MINUTE))'
    );
    $insert->execute([
        'code_hash' => hash('sha256', $code),
        'cliente_app_id' => (int) $request['client_app_id'],
        'usuario_id' => (int) $user['id'],
        'redirect_uri' => (string) $request['redirect_uri'],
        'code_challenge' => (string) $request['code_challenge'],
        'nonce' => (string) $request['nonce'],
        'scopes' => implode(' ', $request['scopes']),
        'auth_session_hash' => hash('sha256', session_id()),
    ]);

    return $code;
}

function oidc_approve_authorization_request(PDO $pdo, array $request, array $user): array
{
    $pdo->beginTransaction();
    try {
        oidc_store_authorization_grant(
            $pdo,
            (int) $request['client_app_id'],
            (int) $user['id'],
            $request['scopes']
        );
        $code = oidc_issue_authorization_code($pdo, $request, $user);
        $pdo->commit();
    } catch (Throwable $exception) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $exception;
    }

    return oidc_authorization_redirect_response((string) $request['redirect_uri'], [
        'iss' => OIDC_ISSUER,
        'state' => (string) $request['state'],
        'code' => $code,
    ]);
}

function oidc_client_by_id(PDO $pdo, string $clientId): ?array
{
    $query = $pdo->prepare(
        'SELECT id, nombre, dominio, redirect_uri, oidc_client_id, oidc_client_secret_hash
         FROM clientes_app
         WHERE oidc_client_id = :client_id AND estado_activo = 1
           AND oidc_client_secret_hash IS NOT NULL
         LIMIT 1'
    );
    $query->execute(['client_id' => $clientId]);
    $client = $query->fetch();
    if (!$client) {
        return null;
    }

    $registered = findClientForRedirect($pdo, (string) $client['redirect_uri']);
    if (!$registered || (int) $registered['id'] !== (int) $client['id']) {
        return null;
    }

    return $client;
}

function oidc_authenticated_client(PDO $pdo): ?array
{
    $authorization = (string) ($_SERVER['HTTP_AUTHORIZATION'] ?? '');
    if ($authorization === '' && function_exists('getallheaders')) {
        $headers = getallheaders();
        foreach ($headers as $name => $value) {
            if (strtolower((string) $name) === 'authorization') {
                $authorization = (string) $value;
                break;
            }
        }
    }

    if (preg_match('/^Basic\s+([A-Za-z0-9+\/=]+)$/i', $authorization, $matches) !== 1) {
        header('WWW-Authenticate: Basic realm="OIDC token endpoint"');
        return null;
    }

    $credentials = base64_decode($matches[1], true);
    if ($credentials === false || !str_contains($credentials, ':')) {
        header('WWW-Authenticate: Basic realm="OIDC token endpoint"');
        return null;
    }

    [$clientId, $clientSecret] = explode(':', $credentials, 2);
    $client = oidc_client_by_id($pdo, $clientId);
    if (!$client || !password_verify($clientSecret, (string) $client['oidc_client_secret_hash'])) {
        header('WWW-Authenticate: Basic realm="OIDC token endpoint"');
        return null;
    }

    return $client;
}

function oidc_user_by_id(PDO $pdo, int $userId): ?array
{
    $query = $pdo->prepare(
        'SELECT id, email, nombre, rol
         FROM usuarios
         WHERE id = :id AND estado_activo = 1
         LIMIT 1'
    );
    $query->execute(['id' => $userId]);
    $user = $query->fetch();

    return $user ?: null;
}

function oidc_private_key(): OpenSSLAsymmetricKey
{
    if (OIDC_PRIVATE_KEY_PATH === '' || OIDC_KEY_ID === '') {
        throw new RuntimeException('Configura OIDC_PRIVATE_KEY_PATH y OIDC_KEY_ID.');
    }
    if (preg_match('/^[A-Za-z0-9._-]{1,64}$/', OIDC_KEY_ID) !== 1) {
        throw new RuntimeException('OIDC_KEY_ID tiene un formato no válido.');
    }
    oidc_validate_config();

    $contents = file_get_contents(OIDC_PRIVATE_KEY_PATH);
    if ($contents === false) {
        throw new RuntimeException('No se pudo leer la clave privada OIDC.');
    }

    $key = openssl_pkey_get_private($contents);
    if (!$key instanceof OpenSSLAsymmetricKey) {
        throw new RuntimeException('La clave privada OIDC no es válida.');
    }
    $details = openssl_pkey_get_details($key);
    if (
        !is_array($details)
        || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA
        || (int) ($details['bits'] ?? 0) < 2048
    ) {
        throw new RuntimeException('La clave OIDC debe ser RSA de al menos 2048 bits.');
    }

    return $key;
}

function oidc_sign_id_token(
    array $user,
    string $clientId,
    string $nonce,
    array $scopes
): string {
    $now = time();
    $claims = [
        'iss' => OIDC_ISSUER,
        'sub' => (string) $user['id'],
        'aud' => $clientId,
        'iat' => $now,
        'exp' => $now + 600,
        'nonce' => $nonce,
    ];
    if (in_array('email', $scopes, true)) {
        $claims['email'] = (string) $user['email'];
    }
    if (in_array('profile', $scopes, true)) {
        $claims['name'] = (string) $user['nombre'];
    }

    $header = ['alg' => 'RS256', 'kid' => OIDC_KEY_ID, 'typ' => 'JWT'];
    $input = oidc_base64url_encode((string) json_encode($header))
        . '.' . oidc_base64url_encode((string) json_encode($claims, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    if (!openssl_sign($input, $signature, oidc_private_key(), OPENSSL_ALGO_SHA256)) {
        throw new RuntimeException('No se pudo firmar el id_token OIDC.');
    }

    return $input . '.' . oidc_base64url_encode($signature);
}

function oidc_bearer_token(): ?string
{
    $authorization = (string) ($_SERVER['HTTP_AUTHORIZATION'] ?? '');
    if ($authorization === '' && function_exists('getallheaders')) {
        $headers = getallheaders();
        foreach ($headers as $name => $value) {
            if (strtolower((string) $name) === 'authorization') {
                $authorization = (string) $value;
                break;
            }
        }
    }

    return preg_match('/^Bearer\s+([A-Za-z0-9._~-]+)$/i', $authorization, $matches) === 1
        ? $matches[1]
        : null;
}

function oidc_access_token_record(PDO $pdo, string $token): ?array
{
    $query = $pdo->prepare(
        'SELECT t.cliente_app_id, t.usuario_id, t.scopes
         FROM oidc_access_tokens t
         INNER JOIN clientes_app c ON c.id = t.cliente_app_id AND c.estado_activo = 1
         INNER JOIN usuarios u ON u.id = t.usuario_id AND u.estado_activo = 1
         WHERE t.token_hash = :token_hash AND t.revocado = 0
           AND t.fecha_expiracion > UTC_TIMESTAMP()
         LIMIT 1'
    );
    $query->execute(['token_hash' => hash('sha256', $token)]);
    $record = $query->fetch();

    return $record ?: null;
}

function oidc_public_jwk(): array
{
    $details = openssl_pkey_get_details(oidc_private_key());
    if (!is_array($details) || !isset($details['rsa']['n'], $details['rsa']['e'])) {
        throw new RuntimeException('No se pudieron obtener los parámetros públicos de la clave OIDC.');
    }

    return [
        'kty' => 'RSA',
        'use' => 'sig',
        'alg' => 'RS256',
        'kid' => OIDC_KEY_ID,
        'n' => oidc_base64url_encode($details['rsa']['n']),
        'e' => oidc_base64url_encode($details['rsa']['e']),
    ];
}
