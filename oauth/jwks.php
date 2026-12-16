<?php
declare(strict_types=1);

require_once __DIR__ . '/../app/oidc.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    header('Allow: GET');
    oidc_error('invalid_request', 405, 'Solo se permite GET.');
    exit;
}

try {
    header('Access-Control-Allow-Origin: *');
    oidc_json(['keys' => [oidc_public_jwk()]]);
} catch (RuntimeException $exception) {
    error_log('Error al publicar la clave OIDC: ' . $exception->getMessage());
    oidc_error('server_error', 503, 'El servicio no está disponible.');
}
