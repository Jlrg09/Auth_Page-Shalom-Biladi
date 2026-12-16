<?php
declare(strict_types=1);

require_once __DIR__ . '/app/bootstrap.php';

header('Referrer-Policy: no-referrer');
header('X-Robots-Tag: noindex, nofollow');

$error = '';
$success = '';
$tokenInput = $_POST['token'] ?? $_GET['token'] ?? '';
$token = is_string($tokenInput) ? $tokenInput : '';
$tokenValid = preg_match('/^[a-f0-9]{64}$/', $token) === 1;

function reset_password_h(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

try {
    $pdo = db();
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $passwordInput = $_POST['password'] ?? '';
        $confirmInput = $_POST['password_confirm'] ?? '';
        $csrfInput = $_POST['csrf_token'] ?? '';
        $password = is_string($passwordInput) ? $passwordInput : '';
        $passwordConfirm = is_string($confirmInput) ? $confirmInput : '';
        $postedCsrf = is_string($csrfInput) ? $csrfInput : '';

        if (!hash_equals((string) $_SESSION['csrf_token'], $postedCsrf)) {
            http_response_code(400);
            $error = 'La solicitud expiró. Recarga la página e inténtalo de nuevo.';
        } elseif (
            !$tokenValid
            || strlen($password) < 12
            || strlen($password) > 4096
            || !hash_equals($password, $passwordConfirm)
        ) {
            if (!$tokenValid) {
                http_response_code(400);
            }
            $error = 'El enlace, la contraseña o la confirmación no son válidos. La contraseña debe tener al menos 12 caracteres.';
        } else {
            $passwordHash = password_hash($password, PASSWORD_DEFAULT);
            $pdo->beginTransaction();
            try {
                $findToken = $pdo->prepare(
                    'SELECT usuario_id FROM password_reset_tokens
                     WHERE token_hash = :token_hash
                       AND fecha_expiracion > UTC_TIMESTAMP()
                       AND consumido_en IS NULL
                     LIMIT 1 FOR UPDATE'
                );
                $findToken->execute(['token_hash' => hash('sha256', $token)]);
                $resetToken = $findToken->fetch();
                if (!$resetToken) {
                    $pdo->rollBack();
                    http_response_code(400);
                    $error = 'El enlace ya no es válido. Pide al administrador que cree un nuevo enlace.';
                } else {
                    $userId = (int) $resetToken['usuario_id'];
                    $updatePassword = $pdo->prepare(
                        'UPDATE usuarios SET password_hash = :password_hash WHERE id = :usuario_id'
                    );
                    $updatePassword->execute([
                        'password_hash' => $passwordHash,
                        'usuario_id' => $userId,
                    ]);

                    $revokeSessions = $pdo->prepare(
                        'UPDATE tokens_sesion SET revocado = 1
                         WHERE usuario_id = :usuario_id AND revocado = 0'
                    );
                    $revokeSessions->execute(['usuario_id' => $userId]);

                    $consumeTokens = $pdo->prepare(
                        'UPDATE password_reset_tokens SET consumido_en = UTC_TIMESTAMP()
                         WHERE usuario_id = :usuario_id AND consumido_en IS NULL'
                    );
                    $consumeTokens->execute(['usuario_id' => $userId]);
                    $pdo->commit();
                    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
                    $tokenValid = false;
                    $success = 'Tu contraseña fue restablecida. Ya puedes iniciar sesión.';
                }
            } catch (Throwable $exception) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }
                throw $exception;
            }
        }
    } elseif ($tokenValid) {
        $findToken = $pdo->prepare(
            'SELECT 1 FROM password_reset_tokens
             WHERE token_hash = :token_hash
               AND fecha_expiracion > UTC_TIMESTAMP()
               AND consumido_en IS NULL
             LIMIT 1'
        );
        $findToken->execute(['token_hash' => hash('sha256', $token)]);
        $tokenValid = (bool) $findToken->fetchColumn();
        if (!$tokenValid) {
            http_response_code(400);
            $error = 'El enlace ya no es válido. Pide al administrador que cree un nuevo enlace.';
        }
    } else {
        http_response_code(400);
        $error = 'El enlace de restablecimiento no es válido.';
    }
} catch (PDOException | RuntimeException $exception) {
    error_log('Error al restablecer una contraseña en Auth_Page: ' . $exception->getMessage());
    http_response_code(503);
    $error = 'El servicio no está disponible en este momento. Inténtalo más tarde.';
    $tokenValid = false;
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf-token" content="<?= reset_password_h((string) $_SESSION['csrf_token']) ?>">
<title>Restablecer contraseña · Shalom Biladi Auth</title>
<style>
body{margin:0;padding:32px;font:16px system-ui,sans-serif;background:#f5f5f5;color:#111}
main{max-width:480px;margin:6vh auto;padding:32px;background:#fff;border-radius:12px}
label{display:block;margin:18px 0 6px;font-weight:600}
input{box-sizing:border-box;width:100%;padding:12px;border:1px solid #999;border-radius:6px;font:inherit}
button{width:100%;margin-top:24px;padding:13px;border:0;border-radius:6px;background:#1e1e1e;color:white;font:inherit;font-weight:700;cursor:pointer}
.message{padding:12px;border-radius:6px;background:#fff0e0;color:#7a3100}
.success{background:#e8f5e9;color:#1b5e20}
</style>
</head>
<body>
<main>
<h1>Restablecer contraseña</h1>
<?php if ($error !== ''): ?><p class="message" role="alert"><?= reset_password_h($error) ?></p><?php endif; ?>
<?php if ($success !== ''): ?><p class="message success" role="status"><?= reset_password_h($success) ?></p><p><a href="default.php">Ir a iniciar sesión</a></p><?php endif; ?>
<?php if ($tokenValid && $success === ''): ?>
<p>Usa una contraseña de al menos 12 caracteres.</p>
<form method="post" action="reset-password.php" autocomplete="off">
<input type="hidden" name="csrf_token" value="<?= reset_password_h((string) $_SESSION['csrf_token']) ?>">
<input type="hidden" name="token" value="<?= reset_password_h($token) ?>">
<label for="password">Nueva contraseña</label>
<input id="password" name="password" type="password" minlength="12" maxlength="4096" autocomplete="new-password" required>
<label for="password_confirm">Confirma la contraseña</label>
<input id="password_confirm" name="password_confirm" type="password" minlength="12" maxlength="4096" autocomplete="new-password" required>
<button type="submit">Guardar contraseña</button>
</form>
<?php endif; ?>
</main>
</body>
</html>
