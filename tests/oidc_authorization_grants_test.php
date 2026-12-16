<?php
declare(strict_types=1);

require_once __DIR__ . '/../app/oidc.php';

final class OIDCGrantTestPDO extends PDO
{
    public array $grants = [];
    public array $codes = [];
    public array $tokens = [];
    private bool $transaction = false;
    private array $snapshot = [];
    private int $nextGrantId = 1;

    public function __construct()
    {
    }

    public function prepare(string $query, array $options = []): PDOStatement|false
    {
        return new OIDCGrantTestStatement($this, $query);
    }

    public function beginTransaction(): bool
    {
        $this->transaction = true;
        $this->snapshot = [$this->grants, $this->codes, $this->tokens, $this->nextGrantId];
        return true;
    }

    public function commit(): bool
    {
        $this->transaction = false;
        $this->snapshot = [];
        return true;
    }

    public function rollBack(): bool
    {
        if ($this->transaction) {
            [$this->grants, $this->codes, $this->tokens, $this->nextGrantId] = $this->snapshot;
        }
        $this->transaction = false;
        $this->snapshot = [];
        return true;
    }

    public function inTransaction(): bool
    {
        return $this->transaction;
    }

    public function executeTestQuery(string $sql, array $params): array|false
    {
        $sql = strtolower(preg_replace('/\s+/', ' ', trim($sql)) ?? '');
        if (str_starts_with($sql, 'insert into oidc_authorization_grants')) {
            foreach ($this->grants as $grant) {
                if (
                    $grant['cliente_app_id'] === (int) $params['cliente_app_id']
                    && $grant['usuario_id'] === (int) $params['usuario_id']
                ) {
                    return false;
                }
            }
            $this->grants[] = [
                'id' => $this->nextGrantId++,
                'cliente_app_id' => (int) $params['cliente_app_id'],
                'usuario_id' => (int) $params['usuario_id'],
                'scopes' => (string) $params['scopes'],
                'fecha_consentimiento' => '2026-11-30 00:00:00',
                'fecha_revocacion' => null,
            ];
            return false;
        }
        if (str_starts_with($sql, 'select scopes from oidc_authorization_grants')) {
            foreach ($this->grants as $grant) {
                if (
                    $grant['cliente_app_id'] === (int) $params['cliente_app_id']
                    && $grant['usuario_id'] === (int) $params['usuario_id']
                    && $grant['fecha_revocacion'] === null
                ) {
                    return ['scopes' => $grant['scopes']];
                }
            }
            return false;
        }
        if (str_starts_with($sql, 'select id, scopes, fecha_revocacion from oidc_authorization_grants')) {
            foreach ($this->grants as $grant) {
                if (
                    $grant['cliente_app_id'] === (int) $params['cliente_app_id']
                    && $grant['usuario_id'] === (int) $params['usuario_id']
                ) {
                    return $grant;
                }
            }
            return false;
        }
        if (str_starts_with($sql, 'update oidc_authorization_grants set scopes =')) {
            foreach ($this->grants as &$grant) {
                if ($grant['id'] === (int) $params['id']) {
                    $grant['scopes'] = (string) $params['scopes'];
                    $grant['fecha_consentimiento'] = '2026-11-30 00:01:00';
                    $grant['fecha_revocacion'] = null;
                }
            }
            unset($grant);
            return false;
        }
        if (str_starts_with($sql, 'update oidc_authorization_grants set fecha_revocacion =')) {
            foreach ($this->grants as &$grant) {
                if (
                    $grant['cliente_app_id'] === (int) $params['cliente_app_id']
                    && $grant['usuario_id'] === (int) $params['usuario_id']
                    && $grant['fecha_revocacion'] === null
                ) {
                    $grant['fecha_revocacion'] = '2026-11-30 00:02:00';
                }
            }
            unset($grant);
            return false;
        }
        if (str_starts_with($sql, 'insert into oidc_authorization_codes')) {
            $this->codes[] = $params + ['consumido' => 0];
            return false;
        }
        if (str_starts_with($sql, 'update oidc_authorization_codes set consumido = 1')) {
            foreach ($this->codes as &$code) {
                if (
                    ($code['cliente_app_id'] ?? null) === (int) $params['cliente_app_id']
                    && ($code['usuario_id'] ?? null) === (int) $params['usuario_id']
                    && $code['consumido'] === 0
                ) {
                    $code['consumido'] = 1;
                }
            }
            unset($code);
            return false;
        }
        if (str_starts_with($sql, 'update oidc_access_tokens set revocado = 1')) {
            foreach ($this->tokens as &$token) {
                if (
                    $token['cliente_app_id'] === (int) $params['cliente_app_id']
                    && $token['usuario_id'] === (int) $params['usuario_id']
                    && $token['revocado'] === 0
                ) {
                    $token['revocado'] = 1;
                }
            }
            unset($token);
            return false;
        }

        throw new RuntimeException('Unexpected SQL in OIDC grant test: ' . $sql);
    }
}

final class OIDCGrantTestStatement extends PDOStatement
{
    private array|false $result = false;

    public function __construct(
        private OIDCGrantTestPDO $database,
        private string $sql
    ) {
    }

    public function execute(?array $params = null): bool
    {
        $this->result = $this->database->executeTestQuery($this->sql, $params ?? []);
        return true;
    }

    public function fetch(
        int $mode = PDO::FETCH_DEFAULT,
        int $cursorOrientation = PDO::FETCH_ORI_NEXT,
        int $cursorOffset = 0
    ): mixed {
        $result = $this->result;
        $this->result = false;
        return $result;
    }
}

function assert_oidc_test(bool $condition, string $case): void
{
    if (!$condition) {
        throw new RuntimeException('FAILED: ' . $case);
    }
    echo "PASS: {$case}" . PHP_EOL;
}

$gesdoc = [
    'id' => 21,
    'dominio' => 'https://gestion.shalombiladi.com',
    'redirect_uri' => 'https://gestion.shalombiladi.com/oidc-callback.php',
];
$otherClient = [
    'id' => 22,
    'dominio' => 'https://portal.example.test',
    'redirect_uri' => 'https://portal.example.test/callback',
];
$request = [
    'client_app_id' => 21,
    'redirect_uri' => $gesdoc['redirect_uri'],
    'state' => 'state-test',
    'nonce' => 'nonce-test',
    'code_challenge' => str_repeat('A', 43),
    'scopes' => ['openid', 'email'],
];
$user = ['id' => 314];
$db = new OIDCGrantTestPDO();

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_start();
}

assert_oidc_test(
    oidc_requires_consent($gesdoc, $request['scopes'], [], []),
    'first GesDoc request requires consent'
);
assert_oidc_test(
    oidc_parse_prompt('consent') === ['consent']
        && oidc_parse_prompt('none') === ['none']
        && oidc_parse_prompt('none consent') === null
        && oidc_valid_consent_submission(['state' => 'ok'], 'csrf-ok', 'approve', 'csrf-ok')
        && !oidc_valid_consent_submission(['state' => 'ok'], 'csrf-bad', 'approve', 'csrf-ok')
        && !oidc_valid_consent_submission(null, 'csrf-ok', 'approve', 'csrf-ok')
        && oidc_prompt_none_error(false, false) === 'login_required'
        && oidc_prompt_none_error(true, true) === 'consent_required'
        && oidc_prompt_none_error(true, false) === null,
    'prompt consent and none parsing'
);

$response = oidc_approve_authorization_request($db, $request, $user);
$parts = parse_url($response['location']);
parse_str((string) ($parts['query'] ?? ''), $redirectParams);
$storedGrant = oidc_authorization_grant($db, 21, 314);
assert_oidc_test(
    $storedGrant === ['openid', 'email']
        && isset($db->grants[0]['fecha_consentimiento']),
    'explicit acceptance persists scopes and consent date'
);
assert_oidc_test(
    $response['status'] === 302
        && ($parts['path'] ?? '') === '/oidc-callback.php'
        && ($redirectParams['iss'] ?? '') === OIDC_ISSUER
        && ($redirectParams['state'] ?? '') === 'state-test'
        && isset($redirectParams['code'])
        && count($db->codes) === 1,
    'acceptance issues a one-time code and redirects to the registered URI'
);
assert_oidc_test(
    !oidc_requires_consent($gesdoc, $request['scopes'], $storedGrant, []),
    'subsequent request with granted scopes skips consent'
);
assert_oidc_test(
    oidc_requires_consent($gesdoc, $request['scopes'], $storedGrant, ['consent']),
    'prompt=consent forces another explicit consent'
);

$additionalScopes = ['openid', 'profile', 'email'];
assert_oidc_test(
    oidc_requires_consent($gesdoc, $additionalScopes, $storedGrant, [])
        && oidc_consent_scopes_to_display($gesdoc, $additionalScopes, $storedGrant, []) === ['profile'],
    'new scopes require consent only for missing scopes'
);
$request['scopes'] = $additionalScopes;
$response = oidc_approve_authorization_request($db, $request, $user);
$mergedGrant = oidc_authorization_grant($db, 21, 314);
sort($mergedGrant);
$expectedMergedGrant = $additionalScopes;
sort($expectedMergedGrant);
assert_oidc_test(
    $mergedGrant === $expectedMergedGrant,
    'accepted additional scopes are merged into the persistent grant'
);

$beforeCancel = count($db->codes);
$grantBeforeCancel = oidc_authorization_grant($db, 21, 314);
$denialLocation = oidc_authorization_error_location($request, 'access_denied');
parse_str((string) parse_url($denialLocation, PHP_URL_QUERY), $denialParams);
$firstRequestDenial = oidc_authorization_error_location($request, 'access_denied');
assert_oidc_test(
    ($denialParams['error'] ?? '') === 'access_denied'
        && count($db->codes) === $beforeCancel
        && oidc_authorization_grant($db, 21, 314) === $grantBeforeCancel
        && oidc_authorization_grant($db, 315, 21) === []
        && str_contains($firstRequestDenial, 'error=access_denied')
        && count($db->grants) === 1,
    'cancellation returns access_denied without creating a grant or code'
);

$db->tokens[] = ['cliente_app_id' => 21, 'usuario_id' => 314, 'revocado' => 0];
$db->codes[] = ['cliente_app_id' => 21, 'usuario_id' => 314, 'consumido' => 0];
oidc_revoke_authorization_grant($db, 21, 314);
assert_oidc_test(
    oidc_authorization_grant($db, 21, 314) === []
        && $db->grants[0]['fecha_revocacion'] !== null
        && $db->tokens[0]['revocado'] === 1
        && $db->codes[2]['consumido'] === 1,
    'revocation disables the grant and associated tokens and unused codes'
);
assert_oidc_test(
    oidc_requires_consent($gesdoc, $request['scopes'], [], []),
    'revoked grant requires consent again'
);
$request['scopes'] = ['openid'];
oidc_approve_authorization_request($db, $request, $user);
assert_oidc_test(
    oidc_authorization_grant($db, 21, 314) === ['openid'],
    'reauthorization after revocation does not restore previously revoked scopes'
);
assert_oidc_test(
    oidc_requires_consent($otherClient, $request['scopes'], $request['scopes'], []),
    'other OIDC clients continue to require normal consent'
);

session_write_close();
