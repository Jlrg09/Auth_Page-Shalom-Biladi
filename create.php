<?php
declare(strict_types=1);

require_once __DIR__ . '/app/bootstrap.php';
require_once __DIR__ . '/app/mail.php';

$error = '';
$success = '';
$email = '';
$name = '';
$pdo = null;

function create_h(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

if (ADMIN_CREATE_PASSWORD_HASH === '' || SMTP_USERNAME === '' || SMTP_PASSWORD === '') {
    http_response_code(503);
    $error = 'La creación de cuentas no está configurada. Contacta al administrador del sistema.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $error === '') {
    $emailInput = $_POST['email'] ?? '';
    $nameInput = $_POST['nombre'] ?? '';
    $adminPasswordInput = $_POST['admin_password'] ?? '';
    $csrfInput = $_POST['csrf_token'] ?? '';
    $email = is_string($emailInput) ? strtolower(trim($emailInput)) : '';
    $name = is_string($nameInput) ? trim($nameInput) : '';
    $adminPassword = is_string($adminPasswordInput) ? $adminPasswordInput : '';
    $postedCsrf = is_string($csrfInput) ? $csrfInput : '';
    $attemptKey = hash('sha256', "admin-create\0" . (string) ($_SERVER['REMOTE_ADDR'] ?? 'unknown'));

    try {
        $pdo = db();
        if (!hash_equals((string) $_SESSION['csrf_token'], $postedCsrf)) {
            http_response_code(400);
            $error = 'La solicitud expiró. Recarga la página e inténtalo de nuevo.';
        } elseif (isLoginRateLimited($pdo, $attemptKey)) {
            http_response_code(429);
            $error = 'Demasiados intentos. Espera 15 minutos antes de volver a intentarlo.';
        } elseif (!password_verify($adminPassword, ADMIN_CREATE_PASSWORD_HASH)) {
            recordFailedLogin($pdo, $attemptKey);
            http_response_code(403);
            $error = 'No se pudo autorizar la creación de la cuenta.';
        } elseif (
            !filter_var($email, FILTER_VALIDATE_EMAIL)
            || strlen($email) > 254
            || $name === ''
            || strlen($name) > 150
        ) {
            clearFailedLogins($pdo, $attemptKey);
            $error = 'Ingresa un nombre y un correo electrónico válidos.';
        } else {
            clearFailedLogins($pdo, $attemptKey);
            $token = bin2hex(random_bytes(32));
            $resetUrl = rtrim(OIDC_ISSUER, '/') . '/reset-password.php?token=' . rawurlencode($token);
            if (
                filter_var($resetUrl, FILTER_VALIDATE_URL) === false
                || strtolower((string) parse_url($resetUrl, PHP_URL_SCHEME)) !== 'https'
            ) {
                throw new RuntimeException('La configuración del emisor no es válida.');
            }

            $pdo->beginTransaction();
            try {
                $insertUser = $pdo->prepare(
                    'INSERT INTO usuarios (email, nombre, password_hash, rol)
                     VALUES (:email, :nombre, :password_hash, \'usuario\')'
                );
                $insertUser->execute([
                    'email' => $email,
                    'nombre' => $name,
                    'password_hash' => password_hash(bin2hex(random_bytes(32)), PASSWORD_DEFAULT),
                ]);
                $userId = (int) $pdo->lastInsertId();

                $insertToken = $pdo->prepare(
                    'INSERT INTO password_reset_tokens
                        (token_hash, usuario_id, fecha_creacion, fecha_expiracion)
                     VALUES (:token_hash, :usuario_id, UTC_TIMESTAMP(),
                             DATE_ADD(UTC_TIMESTAMP(), INTERVAL 72 HOUR))'
                );
                $insertToken->execute([
                    'token_hash' => hash('sha256', $token),
                    'usuario_id' => $userId,
                ]);

                sendPasswordResetEmail($email, $name, $resetUrl);

                $pdo->commit();
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
                $email = '';
                $name = '';
                $success = 'Cuenta creada. Se envió al usuario un enlace válido por 72 horas.';
            } catch (Throwable $exception) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }
                throw $exception;
            }
        }
    } catch (PDOException $exception) {
        if ($exception->getCode() === '23000') {
            http_response_code(409);
            $error = 'Ya existe una cuenta con ese correo electrónico.';
        } else {
            error_log('Error al crear una cuenta de Auth_Page: ' . $exception->getMessage());
            http_response_code(503);
            $error = 'No se pudo crear la cuenta. Inténtalo más tarde.';
        }
    } catch (RuntimeException $exception) {
        error_log('Error al crear una cuenta de Auth_Page: ' . $exception->getMessage());
        http_response_code(503);
        $error = 'No se pudo crear la cuenta ni enviar el correo. Inténtalo más tarde.';
    }
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf-token" content="<?= create_h((string) $_SESSION['csrf_token']) ?>">
<title>Crear cuenta · Shalom Biladi Auth</title>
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
<h1>Crear cuenta</h1>
<p>El usuario recibirá un enlace único para definir su contraseña. Vence en 72 horas.</p>
<?php if ($error !== ''): ?><p class="message" role="alert"><?= create_h($error) ?></p><?php endif; ?>
<?php if ($success !== ''): ?><p class="message success" role="status"><?= create_h($success) ?></p><?php endif; ?>
<?php if (ADMIN_CREATE_PASSWORD_HASH !== '' && SMTP_USERNAME !== '' && SMTP_PASSWORD !== ''): ?>
<form method="post" action="create.php" autocomplete="off">
<input type="hidden" name="csrf_token" value="<?= create_h((string) $_SESSION['csrf_token']) ?>">
<label for="nombre">Nombre</label>
<input id="nombre" name="nombre" type="text" maxlength="150" value="<?= create_h($name) ?>" required>
<label for="email">Correo electrónico</label>
<input id="email" name="email" type="email" maxlength="254" value="<?= create_h($email) ?>" required>
<label for="admin_password">Contraseña administrativa</label>
<input id="admin_password" name="admin_password" type="password" maxlength="4096" autocomplete="current-password" required>
<button type="submit">Crear cuenta y enviar enlace</button>
</form>
<?php endif; ?>
</main>
</body>
</html>
