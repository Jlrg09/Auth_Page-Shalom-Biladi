<?php
declare(strict_types=1);

require_once __DIR__ . '/../app/oidc.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    header('Allow: GET');
    oidc_error('invalid_request', 405, 'Solo se permite GET.');
    exit;
}

try {
    oidc_validate_config();
    header('Access-Control-Allow-Origin: *');
    oidc_json([
        'issuer' => OIDC_ISSUER,
        'authorization_endpoint' => OIDC_ISSUER . '/oauth/authorize.php',
        'token_endpoint' => OIDC_ISSUER . '/oauth/token.php',
        'userinfo_endpoint' => OIDC_ISSUER . '/oauth/userinfo.php',
        'jwks_uri' => OIDC_ISSUER . '/oauth/jwks.php',
        'revocation_endpoint' => OIDC_ISSUER . '/oauth/revoke.php',
        'authorization_response_iss_parameter_supported' => true,
        'response_types_supported' => ['code'],
        'response_modes_supported' => ['query'],
        'grant_types_supported' => ['authorization_code'],
        'subject_types_supported' => ['public'],
        'id_token_signing_alg_values_supported' => ['RS256'],
        'scopes_supported' => ['openid', 'profile', 'email'],
        'claims_supported' => ['iss', 'sub', 'aud', 'iat', 'exp', 'nonce', 'name', 'email'],
        'token_endpoint_auth_methods_supported' => ['client_secret_basic'],
        'code_challenge_methods_supported' => ['S256'],
    ]);
} catch (RuntimeException $exception) {
    error_log('Error al publicar OIDC discovery: ' . $exception->getMessage());
    oidc_error('server_error', 503, 'El servicio no está disponible.');
}
