<?php
declare(strict_types=1);

require_once __DIR__ . '/../app/oidc.php';

function oidc_h(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function oidc_authorization_failure(string $message, int $status = 400): void
{
    http_response_code($status);
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    echo '<!doctype html><html lang="es"><meta charset="utf-8"><title>Error de autorización</title>'
        . '<main><h1>No se pudo continuar</h1><p>' . oidc_h($message) . '</p></main></html>';
}

function oidc_pending_request(): ?array
{
    $pending = $_SESSION['oidc_pending'] ?? null;
    if (
        !is_array($pending)
        || !isset(
            $pending['started_at'],
            $pending['client_id'],
            $pending['client_app_id'],
            $pending['redirect_uri'],
            $pending['state'],
            $pending['nonce'],
            $pending['code_challenge'],
            $pending['scopes'],
            $pending['prompt']
        )
        || !is_array($pending['scopes'])
        || !is_array($pending['prompt'])
        || (int) $pending['started_at'] < time() - 900
    ) {
        unset($_SESSION['oidc_pending']);
        return null;
    }

    return $pending;
}

function oidc_authorization_redirect(string $redirectUri, array $parameters): never
{
    $response = oidc_authorization_redirect_response($redirectUri, $parameters);
    header('Location: ' . $response['location'], true, $response['status']);
    exit;
}

function oidc_authorization_error(array $request, string $error): never
{
    unset($_SESSION['oidc_pending']);
    $location = oidc_authorization_error_location($request, $error);
    $response = ['status' => 302, 'location' => $location];
    header('Location: ' . $response['location'], true, $response['status']);
    exit;
}

function oidc_authorization_success(PDO $pdo, array $request, array $user): never
{
    $code = oidc_issue_authorization_code($pdo, $request, $user);
    unset($_SESSION['oidc_pending']);
    oidc_authorization_redirect((string) $request['redirect_uri'], [
        'iss' => OIDC_ISSUER,
        'state' => (string) $request['state'],
        'code' => $code,
    ]);
}

try {
    oidc_validate_config();
    $pdo = db();
    $method = (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET');

    if ($method === 'GET') {
        if (isset($_GET['resume'])) {
            $request = oidc_pending_request();
            if ($request === null) {
                oidc_authorization_failure('La solicitud expiró. Inicia el proceso de acceso de nuevo.', 400);
                exit;
            }
        } else {
            $clientId = $_GET['client_id'] ?? '';
            $redirectUri = $_GET['redirect_uri'] ?? '';
            $responseType = $_GET['response_type'] ?? '';
            $scopeValue = $_GET['scope'] ?? '';
            $state = $_GET['state'] ?? '';
            $nonce = $_GET['nonce'] ?? '';
            $challenge = $_GET['code_challenge'] ?? '';
            $challengeMethod = $_GET['code_challenge_method'] ?? '';
            $promptValue = $_GET['prompt'] ?? '';

            if (
                !is_string($clientId) || !is_string($redirectUri)
                || !is_string($responseType) || !is_string($scopeValue)
                || !is_string($state) || !is_string($nonce)
                || !is_string($challenge) || !is_string($challengeMethod)
                || !is_string($promptValue)
                || $responseType !== 'code'
                || $state === '' || strlen($state) > 512
                || $nonce === '' || strlen($nonce) > 255
                || preg_match('/[\r\n]/', $state . $nonce)
                || $challengeMethod !== 'S256'
                || preg_match('/^[A-Za-z0-9_-]{43}$/', $challenge) !== 1
                || (isset($_GET['response_mode']) && $_GET['response_mode'] !== 'query')
                || isset($_GET['max_age'])
            ) {
                oidc_authorization_failure('Los parámetros de autorización no son válidos.');
                exit;
            }

            $prompt = oidc_parse_prompt($promptValue);
            if ($prompt === null) {
                oidc_authorization_failure('El parámetro prompt no es compatible.');
                exit;
            }

            $client = oidc_client_by_id($pdo, $clientId);
            $registeredRedirect = findClientForRedirect($pdo, $redirectUri);
            $redirectParts = parse_url($redirectUri);
            if (
                !$client
                || !$registeredRedirect
                || (int) $registeredRedirect['id'] !== (int) $client['id']
                || !is_array($redirectParts)
                || isset($redirectParts['fragment'])
            ) {
                oidc_authorization_failure('El cliente o la dirección de retorno no están registrados.');
                exit;
            }

            $scopes = oidc_scope_list($scopeValue);
            if (
                !in_array('openid', $scopes, true)
                || count($scopes) !== count(array_intersect($scopes, ['openid', 'profile', 'email']))
                || strlen($scopeValue) > 120
            ) {
                oidc_authorization_failure('Los permisos solicitados no son compatibles.');
                exit;
            }

            $request = [
                'client_id' => $clientId,
                'client_app_id' => (int) $client['id'],
                'redirect_uri' => $redirectUri,
                'state' => $state,
                'nonce' => $nonce,
                'code_challenge' => $challenge,
                'scopes' => $scopes,
                'prompt' => $prompt,
                'started_at' => time(),
            ];
            $_SESSION['oidc_pending'] = $request;
        }
    } elseif ($method === 'POST') {
        $request = oidc_pending_request();
        $csrf = $_POST['csrf_token'] ?? '';
        $decision = $_POST['decision'] ?? '';
        if (!oidc_valid_consent_submission(
            $request,
            $csrf,
            $decision,
            (string) $_SESSION['csrf_token']
        )) {
            oidc_authorization_failure('La solicitud expiró o no es válida.', 400);
            exit;
        }

        $client = oidc_client_by_id($pdo, (string) $request['client_id']);
        $registeredRedirect = findClientForRedirect($pdo, (string) $request['redirect_uri']);
        $user = authenticatedSessionUser($pdo);
        if (
            !$client || !$registeredRedirect || !$user
            || (int) $client['id'] !== (int) $registeredRedirect['id']
            || (int) $client['id'] !== (int) $request['client_app_id']
        ) {
            unset($_SESSION['oidc_pending']);
            oidc_authorization_failure('La sesión o el cliente ya no están disponibles.', 401);
            exit;
        }

        if ($decision === 'deny') {
            oidc_authorization_error($request, 'access_denied');
        }

        $response = oidc_approve_authorization_request($pdo, $request, $user);
        unset($_SESSION['oidc_pending']);
        header('Location: ' . $response['location'], true, $response['status']);
        exit;
    } else {
        header('Allow: GET, POST');
        oidc_authorization_failure('Método no permitido.', 405);
        exit;
    }

    $client = oidc_client_by_id($pdo, (string) $request['client_id']);
    $registeredRedirect = findClientForRedirect($pdo, (string) $request['redirect_uri']);
    if (
        !$client
        || !$registeredRedirect
        || (int) $client['id'] !== (int) $request['client_app_id']
        || (int) $registeredRedirect['id'] !== (int) $client['id']
    ) {
        unset($_SESSION['oidc_pending']);
        oidc_authorization_failure('El cliente ya no está habilitado.', 400);
        exit;
    }

    $user = authenticatedSessionUser($pdo);
    if ($user === null) {
        unset($_SESSION['user_id']);
        if (in_array('none', $request['prompt'], true)) {
            oidc_authorization_error($request, oidc_prompt_none_error(false, true));
        }
        header('Location: /default.php', true, 302);
        exit;
    }

    $grantedScopes = oidc_authorization_grant(
        $pdo,
        (int) $client['id'],
        (int) $user['id']
    );
    $requiresConsent = oidc_requires_consent(
        $client,
        $request['scopes'],
        $grantedScopes,
        $request['prompt']
    );
    if (in_array('none', $request['prompt'], true)) {
        $promptError = oidc_prompt_none_error(true, $requiresConsent);
        if ($promptError !== null) {
            oidc_authorization_error($request, $promptError);
        }
        oidc_authorization_success($pdo, $request, $user);
    }
    if (!$requiresConsent) {
        oidc_authorization_success($pdo, $request, $user);
    }

    $displayScopes = oidc_consent_scopes_to_display(
        $client,
        $request['scopes'],
        $grantedScopes,
        $request['prompt']
    );
    $scopeLabels = [
        'openid' => 'Identificar tu cuenta',
        'profile' => 'Consultar tu nombre',
        'email' => 'Consultar tu correo electrónico',
    ];
    $csrf = (string) $_SESSION['csrf_token'];
} catch (PDOException | RuntimeException $exception) {
    error_log('Error al ejecutar oauth/authorize.php: ' . $exception->getMessage());
    oidc_authorization_failure('El servicio no está disponible en este momento.', 503);
    exit;
}
?>
<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Autorizar aplicación · Shalom Biladi</title>
</head>
<body>
<main>
  <h1>Autorizar aplicación</h1>
  <p><strong><?= oidc_h((string) $client['nombre']) ?></strong> solicita acceso a tu cuenta.</p>
  <ul>
    <?php foreach ($displayScopes as $scope): ?>
      <li><?= oidc_h($scopeLabels[$scope]) ?></li>
    <?php endforeach; ?>
  </ul>
  <form method="post" action="/oauth/authorize.php">
    <input type="hidden" name="csrf_token" value="<?= oidc_h($csrf) ?>">
    <button type="submit" name="decision" value="approve">Continuar</button>
    <button type="submit" name="decision" value="deny">Cancelar</button>
  </form>
</main>
</body>
</html>
