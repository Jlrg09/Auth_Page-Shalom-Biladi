<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require_once dirname(__DIR__) . '/app/bootstrap.php';

const PLANEACION_NAME = 'OrgaSprint';
const PLANEACION_DOMAIN = 'https://planeacion.shalombiladi.com';
const PLANEACION_REDIRECT_URI = 'https://planeacion.shalombiladi.com/auth/oidc/callback';

function planeacion_provision_error(string $message): never
{
    fwrite(STDERR, $message . PHP_EOL);
    exit(2);
}

$outputPath = getenv('PLANEACION_CLIENT_OUTPUT');
$outputCreated = false;
$pdo = null;

try {
    if (!is_string($outputPath) || $outputPath === '' || $outputPath[0] !== DIRECTORY_SEPARATOR) {
        planeacion_provision_error(
            'Define PLANEACION_CLIENT_OUTPUT con una ruta absoluta protegida fuera del directorio web.'
        );
    }

    $applicationRoot = realpath(dirname(__DIR__));
    $outputDirectory = realpath(dirname($outputPath));
    if (
        $applicationRoot === false
        || $outputDirectory === false
        || !is_writable($outputDirectory)
        || $outputPath === $outputDirectory
    ) {
        planeacion_provision_error('PLANEACION_CLIENT_OUTPUT no apunta a un archivo escribible válido.');
    }

    $applicationPrefix = rtrim($applicationRoot, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    $outputDirectoryPrefix = rtrim($outputDirectory, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    if (
        $outputDirectory === $applicationRoot
        || str_starts_with($outputDirectoryPrefix, $applicationPrefix)
        || file_exists($outputPath)
    ) {
        planeacion_provision_error(
            'El archivo debe ser nuevo y estar fuera del directorio Auth; no se sobrescribió nada.'
        );
    }

    $redirectParts = parse_url(PLANEACION_REDIRECT_URI);
    $redirectOrigin = is_array($redirectParts)
        ? strtolower((string) ($redirectParts['scheme'] ?? '')) . '://'
            . strtolower((string) ($redirectParts['host'] ?? ''))
            . (isset($redirectParts['port']) ? ':' . $redirectParts['port'] : '')
        : '';
    if (
        $redirectOrigin !== PLANEACION_DOMAIN
        || strtolower((string) ($redirectParts['scheme'] ?? '')) !== 'https'
        || isset($redirectParts['user'])
        || isset($redirectParts['pass'])
        || isset($redirectParts['fragment'])
    ) {
        throw new RuntimeException('La URI de retorno de Planeación no es válida.');
    }

    $pdo = db();
    $pdo->beginTransaction();

    $existing = $pdo->prepare(
        'SELECT id
         FROM clientes_app
         WHERE redirect_uri = :redirect_uri
         LIMIT 1 FOR UPDATE'
    );
    $existing->execute(['redirect_uri' => PLANEACION_REDIRECT_URI]);
    if ($existing->fetch()) {
        throw new RuntimeException(
            'Ya existe un cliente con ese callback; no se rotaron ni reemplazaron sus credenciales.'
        );
    }

    $clientId = 'orgasprint-' . bin2hex(random_bytes(16));
    $clientSecret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    $secretHash = password_hash($clientSecret, PASSWORD_DEFAULT);
    if (!is_string($secretHash)) {
        throw new RuntimeException('No se pudo proteger el secreto del cliente.');
    }

    $insert = $pdo->prepare(
        'INSERT INTO clientes_app
            (nombre, dominio, redirect_uri, oidc_client_id,
             oidc_client_secret_hash, estado_activo)
         VALUES
            (:nombre, :dominio, :redirect_uri, :client_id, :secret_hash, 1)'
    );
    $insert->execute([
        'nombre' => PLANEACION_NAME,
        'dominio' => PLANEACION_DOMAIN,
        'redirect_uri' => PLANEACION_REDIRECT_URI,
        'client_id' => $clientId,
        'secret_hash' => $secretHash,
    ]);

    $payload = json_encode([
        'client_id' => $clientId,
        'client_secret' => $clientSecret,
        'issuer' => 'https://auth.shalombiladi.com',
        'redirect_uri' => PLANEACION_REDIRECT_URI,
        'auth_method' => 'client_secret_basic',
        'scope' => 'openid profile email',
        'code_challenge_method' => 'S256',
    ], JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR);

    $previousUmask = umask(0077);
    try {
        $handle = fopen($outputPath, 'x');
        if ($handle === false) {
            throw new RuntimeException('No se pudo crear el archivo protegido de credenciales.');
        }
        $outputCreated = true;

        try {
            if (fwrite($handle, $payload . PHP_EOL) !== strlen($payload . PHP_EOL) || !fflush($handle)) {
                throw new RuntimeException('No se pudo escribir el archivo protegido de credenciales.');
            }
        } finally {
            fclose($handle);
        }

        if (!chmod($outputPath, 0600)) {
            throw new RuntimeException('No se pudieron limitar los permisos del archivo de credenciales.');
        }
    } finally {
        umask($previousUmask);
    }

    $pdo->commit();
    echo 'Planeación fue registrada como cliente OIDC.' . PHP_EOL;
    echo 'Credenciales guardadas fuera del directorio Auth: ' . $outputPath . PHP_EOL;
    echo 'Transfiere el archivo por un canal seguro y elimínalo del servidor después de configurar Planeación.' . PHP_EOL;
} catch (Throwable $error) {
    if ($pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    if ($outputCreated && is_file((string) $outputPath) && !unlink((string) $outputPath)) {
        error_log('No se pudo eliminar el archivo temporal de credenciales de Planeación.');
    }
    error_log('Error al aprovisionar Planeación OIDC: ' . $error->getMessage());
    planeacion_provision_error('No se pudo registrar Planeación; revisa la configuración y los permisos.');
}
