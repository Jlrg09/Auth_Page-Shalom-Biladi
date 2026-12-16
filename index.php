<?php
declare(strict_types=1);

require_once __DIR__ . '/app/bootstrap.php';

$error = '';
$email = '';
$userEmail = '';
$requestedRedirect = $_POST['redirect_uri'] ?? $_GET['redirect_uri'] ?? '';
$redirectUri = is_string($requestedRedirect) ? trim($requestedRedirect) : '';
$loggedIn = false;

try {
    $pdo = db();
    $client = findClientForRedirect($pdo, $redirectUri);

    if ($redirectUri !== '' && $client === null) {
        http_response_code(400);
        $error = 'La aplicación solicitada no está registrada para iniciar sesión.';
    }

    $currentUser = authenticatedSessionUser($pdo);
    if (isset($_SESSION['user_id']) && $currentUser === null) {
        unset($_SESSION['user_id']);
    }
    if ($currentUser !== null) {
        $loggedIn = true;
        $userEmail = (string) $currentUser['email'];
    }

    if ($currentUser !== null && $client !== null && $error === '') {
        header('Location: ' . $client['redirect_uri'], true, 302);
        exit;
    }

    if ($_SERVER['REQUEST_METHOD'] === 'POST' && $error === '') {
        $emailInput = $_POST['email'] ?? '';
        $passwordInput = $_POST['password'] ?? '';
        $csrfInput = $_POST['csrf_token'] ?? '';
        $email = is_string($emailInput) ? strtolower(trim($emailInput)) : '';
        $password = is_string($passwordInput) ? $passwordInput : '';
        $postedCsrf = is_string($csrfInput) ? $csrfInput : '';

        if (!hash_equals($_SESSION['csrf_token'], $postedCsrf)) {
            http_response_code(400);
            $error = 'La solicitud expiró. Recarga la página e inténtalo de nuevo.';
        } elseif (
            !filter_var($email, FILTER_VALIDATE_EMAIL)
            || strlen($email) > 254
            || $password === ''
            || strlen($password) > 4096
        ) {
            $error = 'Verifica el correo electrónico y la contraseña.';
        } else {
            $attemptKey = loginAttemptKey($email);
            if (isLoginRateLimited($pdo, $attemptKey)) {
                http_response_code(429);
                $error = 'Demasiados intentos. Espera 15 minutos antes de volver a intentarlo.';
            } else {
                $query = $pdo->prepare(
                    'SELECT id, email, nombre, rol, password_hash, estado_activo
                     FROM usuarios WHERE email = :email LIMIT 1'
                );
                $query->execute(['email' => $email]);
                $user = $query->fetch();

                $passwordValid = password_verify(
                    $password,
                    $user ? $user['password_hash'] : DUMMY_PASSWORD_HASH
                );
                if (!$user || !$passwordValid) {
                    recordFailedLogin($pdo, $attemptKey);
                    $error = 'El correo electrónico o la contraseña no son correctos.';
                } elseif (!(bool) $user['estado_activo']) {
                    clearFailedLogins($pdo, $attemptKey);
                    $error = 'Esta cuenta está inactiva. Contacta al administrador.';
                } else {
                    clearFailedLogins($pdo, $attemptKey);
                    session_regenerate_id(true);
                    $sessionHash = hash('sha256', session_id());
                    $pdo->beginTransaction();
                    try {
                        $insert = $pdo->prepare(
                            'INSERT INTO tokens_sesion
                                (token_hash, usuario_id, cliente_app_id, fecha_creacion, fecha_expiracion)
                             VALUES (:token_hash, :usuario_id, :cliente_app_id, UTC_TIMESTAMP(),
                                     DATE_ADD(UTC_TIMESTAMP(), INTERVAL 8 HOUR))'
                        );
                        $insert->execute([
                            'token_hash' => $sessionHash,
                            'usuario_id' => (int) $user['id'],
                            'cliente_app_id' => $client['id'] ?? null,
                        ]);
                        $hash = $user['password_hash'];
                        if (password_needs_rehash($hash, PASSWORD_DEFAULT)) {
                            $hash = password_hash($password, PASSWORD_DEFAULT);
                        }
                        $update = $pdo->prepare(
                            'UPDATE usuarios
                             SET ultimo_login = UTC_TIMESTAMP(), password_hash = :password_hash
                             WHERE id = :id'
                        );
                        $update->execute(['password_hash' => $hash, 'id' => (int) $user['id']]);
                        $pdo->commit();
                    } catch (PDOException $exception) {
                        if ($pdo->inTransaction()) {
                            $pdo->rollBack();
                        }
                        throw $exception;
                    }

                    $_SESSION['user_id'] = (int) $user['id'];
                    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

                    if (isset($_SESSION['oidc_pending'])) {
                        header('Location: /oauth/authorize.php?resume=1', true, 302);
                    } elseif ($client !== null) {
                        header('Location: ' . $client['redirect_uri'], true, 302);
                    } else {
                        header('Location: default.php', true, 303);
                    }
                    exit;
                }
            }
        }
    }
} catch (PDOException | RuntimeException $exception) {
    error_log('Error al iniciar Auth_Page: ' . $exception->getMessage());
    http_response_code(503);
    $error = 'El servicio no está disponible en este momento. Inténtalo más tarde.';
    $loggedIn = false;
}

function h(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="csrf-token" content="<?= h($_SESSION['csrf_token']) ?>">
<title>Ingresar · Shalom Biladi</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Cal+Sans&family=Hanken+Grotesk:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
:root{
  --orange:#FF8800; --black:#080808; --carbon:#1E1E1E; --white:#FFFFFF;
  --bg:#FFFFFF; --text:#080808; --muted:#5b5b5b; --line:#dcdcdc; --field:#FFFFFF; --danger:#c62828;
  --btn-bg:#1E1E1E; --btn-text:#FFFFFF;
  --f-title:"Cal Sans","Hanken Grotesk",system-ui,sans-serif;
  --f-body:"Hanken Grotesk","HK Grotesk",system-ui,-apple-system,"Segoe UI",sans-serif;
  box-sizing:border-box;
  padding-top:env(safe-area-inset-top,0px);
  padding-bottom:env(safe-area-inset-bottom,0px);
}
@media (prefers-color-scheme:dark){
  :root:not([data-theme="light"]){
    --bg:#1E1E1E; --text:#FFFFFF; --muted:#b5b5b5; --line:#3d3d3d; --field:#111111;
    --btn-bg:#FF8800; --btn-text:#080808; --danger:#ff6b6b;
  }
}
:root[data-theme="dark"]{
  --bg:#1E1E1E; --text:#FFFFFF; --muted:#b5b5b5; --line:#3d3d3d; --field:#111111;
  --btn-bg:#FF8800; --btn-text:#080808; --danger:#ff6b6b;
}
*,*::before,*::after{box-sizing:inherit}
html{height:100%;scroll-padding-top:env(safe-area-inset-top,0px)}
body{margin:0;min-height:100%;background:var(--bg);color:var(--text);font-family:var(--f-body);-webkit-font-smoothing:antialiased}
.page{min-height:100vh;display:grid;grid-template-columns:1.05fr 1fr}
.brand{
  position:relative;overflow:hidden;background:var(--orange);color:var(--black);
  padding:clamp(32px,5vw,64px);display:flex;flex-direction:column;justify-content:space-between;
}
.brand::before{
  content:"";position:absolute;inset:0;opacity:.9;
  background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='72' height='72' viewBox='0 0 72 72'%3E%3Cpath d='M18 6c10 4 14 14 8 24-3 5-8 8-8 16 0 6 3 12 8 18-12-3-20-12-20-24 0-8 5-12 8-18 2-4 3-10 4-16z' fill='%23ffffff' fill-opacity='.17'/%3E%3C/svg%3E");
  background-size:72px 72px;
}
.brand::after{
  content:"";position:absolute;inset:0;
  background:radial-gradient(120% 90% at 0% 100%,rgba(255,136,0,.0) 0%,rgba(255,136,0,.85) 70%);
}
.brand > *{position:relative;z-index:1}
.brand h2{font-family:var(--f-title);font-weight:400;font-size:clamp(2rem,3.6vw,3.25rem);line-height:1.08;margin:0 0 16px;max-width:15ch;letter-spacing:-.01em}
.brand p{font-size:1.125rem;line-height:1.5;font-weight:500;margin:0;max-width:40ch;color:var(--carbon)}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:28px;padding:0;list-style:none}
.chips li{background:var(--black);color:var(--white);font-weight:600;font-size:.875rem;padding:8px 16px;border-radius:999px}
.brand small{font-weight:500;color:var(--carbon);font-size:.875rem}
.panel{display:flex;align-items:center;justify-content:center;padding:clamp(24px,5vw,64px)}
.card{width:100%;max-width:400px}
.logo{display:flex;align-items:center;gap:10px;margin-bottom:48px;font-family:var(--f-title);font-size:1.75rem;line-height:1}
.logo svg{width:40px;height:40px;flex:none}
.card h1{font-family:var(--f-title);font-weight:400;font-size:2rem;margin:0 0 8px;letter-spacing:-.01em}
.card .sub{margin:0 0 32px;color:var(--muted);line-height:1.5}
.card .sub::after{content:"";display:block;width:48px;height:3px;border-radius:3px;background:var(--orange);margin-top:20px}
.field{margin-bottom:20px}
label{display:block;font-weight:600;font-size:.9rem;margin-bottom:8px}
.control{position:relative}
input[type=email],input[type=password],input[type=text]{
  width:100%;height:50px;padding:0 16px;border:1.5px solid var(--line);border-radius:12px;
  background:var(--field);color:var(--text);font:500 1rem var(--f-body);transition:border-color .15s,box-shadow .15s
}
input::placeholder{color:#9a9a9a}
input:focus{outline:none;border-color:var(--orange);box-shadow:0 0 0 4px rgba(255,136,0,.22)}
.field.err input{border-color:var(--danger)}
.msg{display:none;color:var(--danger);font-size:.85rem;margin-top:6px}
.field.err .msg{display:block}
.eye{position:absolute;right:6px;top:50%;transform:translateY(-50%);height:38px;padding:0 12px;border:0;background:none;color:var(--muted);font:600 .85rem var(--f-body);cursor:pointer;border-radius:8px}
.eye:hover{color:var(--text)}
.row{display:flex;justify-content:flex-end;align-items:center;gap:12px;margin:4px 0 28px;font-size:.9rem}
a{color:var(--text);font-weight:600;text-decoration-color:var(--orange);text-decoration-thickness:2px;text-underline-offset:3px}
a:hover{color:var(--orange)}
.btn{width:100%;height:52px;border:0;border-radius:12px;background:var(--btn-bg);color:var(--btn-text);font:700 1rem var(--f-body);cursor:pointer;transition:background .15s,color .15s,transform .05s}
.btn:hover{background:var(--orange);color:var(--black)}
.btn:active{transform:translateY(1px)}
.btn:focus-visible,.eye:focus-visible{outline:3px solid var(--orange);outline-offset:2px}
.help{margin:28px 0 0;text-align:center;color:var(--muted);font-size:.9rem}
.alert{padding:12px 14px;margin:0 0 22px;border:1px solid var(--danger);border-radius:10px;color:var(--danger);font-size:.92rem;line-height:1.45}
@media (max-width:860px){
  .page{grid-template-columns:1fr}
  .brand{padding:28px 24px;min-height:0}
  .brand p,.chips,.brand small{display:none}
  .brand h2{font-size:1.6rem;margin:0;max-width:none}
  .logo{margin-bottom:32px}
  .panel{align-items:flex-start}
}
</style>
</head>
<body>
<main class="page">
  <section class="brand" aria-label="Shalom Biladi">
    <div></div>
    <div>
      <h2>Acabados con calidez, entregas con confianza.</h2>
      <p>Drywall, pintura, electricidad y más para constructoras que valoran el orden y el cumplimiento.</p>
      <ul class="chips"><li>Drywall</li><li>Pintura</li><li>Electricidad</li><li>Acabados</li></ul>
    </div>
    <small>© 2026 Shalom Biladi</small>
  </section>
  <section class="panel">
    <div class="card">
      <div class="logo" aria-label="Shalom Biladi">
        <svg viewBox="0 0 40 40" aria-hidden="true"><path d="M13 3c8 3 11 11 6 19-2 4-6 6-6 12 0 3 1 5 3 7C8 40 3 33 3 25c0-6 4-9 6-14 1-3 3-6 4-8z" fill="#FF8800"/></svg>
        <span>Shalom Biladi</span>
      </div>
      <?php if ($loggedIn && $userEmail !== ''): ?>
        <?php if ($error !== ''): ?>
          <div class="alert" role="alert" aria-live="polite"><?= h($error) ?></div>
        <?php endif; ?>
        <h1>Sesión iniciada</h1>
        <p class="sub">Has iniciado sesión como <?= h($userEmail) ?>.</p>
        <p><a href="authorized-apps.php">Administrar aplicaciones autorizadas</a></p>
        <form action="logout.php" method="post">
          <input type="hidden" name="csrf_token" value="<?= h($_SESSION['csrf_token']) ?>">
          <button class="btn" type="submit">Cerrar sesión</button>
        </form>
      <?php else: ?>
        <h1>Bienvenido de nuevo</h1>
        <p class="sub">Ingresa para consultar tus proyectos, avances y cotizaciones.</p>
        <?php if ($error !== ''): ?>
          <div class="alert" role="alert" aria-live="polite"><?= h($error) ?></div>
        <?php endif; ?>
        <form id="f" method="post" action="default.php" autocomplete="on">
          <input type="hidden" name="csrf_token" value="<?= h($_SESSION['csrf_token']) ?>">
          <input type="hidden" name="redirect_uri" value="<?= h($redirectUri) ?>">
          <div class="field<?= $error !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL) ? ' err' : '' ?>">
            <label for="email">Correo electrónico</label>
            <input id="email" name="email" type="email" autocomplete="username" placeholder="nombre@constructora.com" value="<?= h($email) ?>" maxlength="254" required>
            <div class="msg">Ingresa un correo válido.</div>
          </div>
          <div class="field">
            <label for="pass">Contraseña</label>
            <div class="control">
              <input id="pass" name="password" type="password" autocomplete="current-password" placeholder="••••••••" maxlength="4096" required>
              <button class="eye" type="button" id="eye" aria-label="Mostrar contraseña">Mostrar</button>
            </div>
          </div>
          <div class="row"><span>¿Olvidaste tu contraseña? Contacta al administrador para recibir otro enlace.</span></div>
          <button class="btn" type="submit">Ingresar</button>
        </form>
        <p class="help">¿Necesitas acceso? Contacta al administrador del sistema.</p>
      <?php endif; ?>
    </div>
  </section>
</main>
<script>
const pass=document.getElementById('pass'),eye=document.getElementById('eye');
if(eye&&pass){eye.addEventListener('click',()=>{const show=pass.type==='password';pass.type=show?'text':'password';eye.textContent=show?'Ocultar':'Mostrar';eye.setAttribute('aria-label',show?'Ocultar contraseña':'Mostrar contraseña')});}
</script>
</body>
</html>
