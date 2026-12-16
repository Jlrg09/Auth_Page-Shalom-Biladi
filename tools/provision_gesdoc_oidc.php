<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require_once dirname(__DIR__) . '/app/bootstrap.php';

const GESDOC_NAME = 'GesDoc';
const GESDOC_DOMAIN = 'https://gestion.shalombiladi.com';
const GESDOC_REDIRECT_URI = 'https://gestion.shalombiladi.com/oidc-callback.php';

function provision_usage_error(string $message): never
{
    fwrite(STDERR, $message . PHP_EOL);
    exit(2);
}

try {
    $outputPath = getenv('GESDOC_CLIENT_OUTPUT');
    if (!is_string($outputPath) || trim($outputPath) === '') {
        provision_usage_error(
            'Define GESDOC_CLIENT_OUTPUT con una ruta protegida fuera del directorio web.'
        );
    }
    $outputDirectory = dirname($outputPath);
    if (!is_dir($outputDirectory) || !is_writable($outputDirectory)) {
        provision_usage_error('GESDOC_CLIENT_OUTPUT apunta a un directorio no escribible.');
    }

    $pdo = db();
    $pdo->beginTransaction();

    $clientId = 'gesdoc-' . bin2hex(random_bytes(16));
    $clientSecret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');

    $query = $pdo->prepare(
        'SELECT id, oidc_client_id
         FROM clientes_app
         WHERE dominio = :dominio AND redirect_uri = :redirect_uri
         LIMIT 1 FOR UPDATE'
    );
    $query->execute([
        'dominio' => GESDOC_DOMAIN,
        'redirect_uri' => GESDOC_REDIRECT_URI,
    ]);
    $existing = $query->fetch();

    if ($existing) {
        $clientAppId = (int) $existing['id'];
        $update = $pdo->prepare(
            'UPDATE clientes_app
             SET nombre = :nombre,
                 dominio = :dominio,
                 redirect_uri = :redirect_uri,
                 oidc_client_id = :client_id,
                 oidc_client_secret_hash = :secret_hash,
                 estado_activo = 1
             WHERE id = :id'
        );
        $update->execute([
            'nombre' => GESDOC_NAME,
            'dominio' => GESDOC_DOMAIN,
            'redirect_uri' => GESDOC_REDIRECT_URI,
            'client_id' => $clientId,
            'secret_hash' => password_hash($clientSecret, PASSWORD_DEFAULT),
            'id' => (int) $existing['id'],
        ]);
    } else {
        $insert = $pdo->prepare(
            'INSERT INTO clientes_app
                (nombre, dominio, redirect_uri, oidc_client_id,
                 oidc_client_secret_hash, estado_activo)
             VALUES
                (:nombre, :dominio, :redirect_uri, :client_id,
                 :secret_hash, 1)'
        );
        $insert->execute([
            'nombre' => GESDOC_NAME,
            'dominio' => GESDOC_DOMAIN,
            'redirect_uri' => GESDOC_REDIRECT_URI,
            'client_id' => $clientId,
            'secret_hash' => password_hash($clientSecret, PASSWORD_DEFAULT),
        ]);
        $clientAppId = (int) $pdo->lastInsertId();
    }
    $revokeTokens = $pdo->prepare(
        'UPDATE oidc_access_tokens
         SET revocado = 1
         WHERE cliente_app_id = :cliente_app_id AND revocado = 0'
    );
    $revokeTokens->execute(['cliente_app_id' => $clientAppId]);

    $payload = json_encode([
        'client_id' => $clientId,
        'client_secret' => $clientSecret,
        'issuer' => 'https://auth.shalombiladi.com',
        'redirect_uri' => GESDOC_REDIRECT_URI,
        'auth_method' => 'client_secret_basic',
        'scope' => 'openid profile email',
        'code_challenge_method' => 'S256',
    ], JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
    if ($payload === false || file_put_contents($outputPath, $payload . PHP_EOL, LOCK_EX) === false) {
        throw new RuntimeException('No se pudo escribir el archivo protegido de credenciales.');
    }
    @chmod($outputPath, 0600);
    $pdo->commit();

    echo 'GesDoc fue registrado como cliente OIDC; las credenciales no se muestran por terminal.' . PHP_EOL;
    echo 'Archivo protegido: ' . $outputPath . PHP_EOL;
} catch (Throwable $error) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    if (isset($outputPath) && is_string($outputPath) && is_file($outputPath)) {
        @unlink($outputPath);
    }
    error_log('Error al aprovisionar GesDoc: ' . $error->getMessage());
    provision_usage_error('No se pudo registrar GesDoc; revisa la configuración y la migración OIDC.');
}
