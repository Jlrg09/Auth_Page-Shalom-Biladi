<?php
declare(strict_types=1);

require_once __DIR__ . '/app/oidc.php';

function authorized_apps_h(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

try {
    $pdo = db();
    $user = authenticatedSessionUser($pdo);
    if ($user === null) {
        unset($_SESSION['user_id']);
        header('Location: /default.php', true, 302);
        exit;
    }

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $clientId = $_POST['client_id'] ?? '';
        $csrf = $_POST['csrf_token'] ?? '';
        if (
            !is_string($clientId)
            || preg_match('/^[1-9][0-9]*$/', $clientId) !== 1
            || !is_string($csrf)
            || !hash_equals((string) $_SESSION['csrf_token'], $csrf)
        ) {
            http_response_code(400);
            throw new RuntimeException('La solicitud expiró o no es válida.');
        }

        $clientQuery = $pdo->prepare(
            'SELECT id FROM clientes_app
             WHERE id = :id AND estado_activo = 1
               AND oidc_client_id IS NOT NULL
               AND oidc_client_secret_hash IS NOT NULL
             LIMIT 1'
        );
        $clientQuery->execute(['id' => (int) $clientId]);
        if (!$clientQuery->fetch()) {
            http_response_code(404);
            throw new RuntimeException('La aplicación autorizada ya no está disponible.');
        }

        $pdo->beginTransaction();
        try {
            oidc_revoke_authorization_grant($pdo, (int) $clientId, (int) $user['id']);
            $pdo->commit();
        } catch (Throwable $exception) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $exception;
        }

        header('Location: /authorized-apps.php', true, 303);
        exit;
    }

    if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
        header('Allow: GET, POST');
        http_response_code(405);
        throw new RuntimeException('Método no permitido.');
    }

    $query = $pdo->prepare(
        'SELECT c.id, c.nombre, g.scopes, g.fecha_consentimiento
         FROM oidc_authorization_grants g
         INNER JOIN clientes_app c ON c.id = g.cliente_app_id
         WHERE g.usuario_id = :usuario_id
           AND g.fecha_revocacion IS NULL
           AND c.estado_activo = 1
           AND c.oidc_client_id IS NOT NULL
         ORDER BY g.fecha_consentimiento DESC, c.nombre ASC'
    );
    $query->execute(['usuario_id' => (int) $user['id']]);
    $grants = $query->fetchAll();
    $csrf = (string) $_SESSION['csrf_token'];
} catch (PDOException | RuntimeException $exception) {
    error_log('Error al consultar autorizaciones OIDC: ' . $exception->getMessage());
    if (http_response_code() < 400) {
        http_response_code(503);
    }
    $error = 'No fue posible consultar o actualizar las aplicaciones autorizadas.';
}
?>
<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Aplicaciones autorizadas · Shalom Biladi</title>
</head>
<body>
<main>
  <h1>Aplicaciones autorizadas</h1>
  <?php if (isset($error)): ?>
    <p role="alert"><?= authorized_apps_h($error) ?></p>
  <?php elseif ($grants === []): ?>
    <p>No tienes aplicaciones OIDC autorizadas.</p>
  <?php else: ?>
    <ul>
      <?php foreach ($grants as $grant): ?>
        <li>
          <strong><?= authorized_apps_h((string) $grant['nombre']) ?></strong>
          <span>Permisos: <?= authorized_apps_h((string) $grant['scopes']) ?></span>
          <span>Autorizada: <?= authorized_apps_h((string) $grant['fecha_consentimiento']) ?> UTC</span>
          <form method="post">
            <input type="hidden" name="csrf_token" value="<?= authorized_apps_h($csrf) ?>">
            <input type="hidden" name="client_id" value="<?= (int) $grant['id'] ?>">
            <button type="submit">Revocar autorización</button>
          </form>
        </li>
      <?php endforeach; ?>
    </ul>
  <?php endif; ?>
  <p><a href="/default.php">Volver a Auth</a></p>
</main>
</body>
</html>
