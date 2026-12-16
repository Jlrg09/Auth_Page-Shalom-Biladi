# Autenticación centralizada Shalom Biladi

Aplicación PHP 8.x y MySQL para instalar en `auth.shalombiladi.com`. Admite el flujo heredado de sesión de navegador y OpenID Connect para plataformas web con backend: Authorization Code con PKCE obligatorio, cliente confidencial, tokens de acceso opacos y `id_token` RS256.

## Instalación en Hostinger

1. Asigna el subdominio `auth.shalombiladi.com` a la carpeta de este proyecto y habilita SSL antes de usarlo.
2. Crea una base MySQL y un usuario con permisos sobre ella en hPanel; importa `schema.sql`.
3. Copia `.env.example` como `.env` dentro de `Auth_Page` y completa los valores de la base y el usuario que muestra hPanel, en especial `DB_PASS`. Instala las dependencias de PHP con `composer install --no-dev --optimize-autoloader` y despliega también la carpeta `vendor/`. La aplicación carga `.env` y permite que las variables del entorno PHP las sobrescriban. No subas ni compartas el `.env` con contraseñas: está excluido de Git y el acceso web a `.env`, `.env.example`, `schema.sql` y `app/` está bloqueado por `.htaccess`. La contraseña anterior estuvo escrita en un archivo de configuración, así que cámbiala en hPanel y guarda la nueva solo en `.env`; eliminarla del archivo actual no la elimina de copias o historial previos.
4. El archivo principal es `default.php`; `.htaccess` lo configura como entrada del directorio. Usa HTTPS en todos los subdominios. La cookie `SHALOM_SSO` se establece para `.shalombiladi.com` con `Secure`, `HttpOnly` y `SameSite=Lax`; por diseño no funciona sobre HTTP.
5. Inserta cada aplicación autorizada en `clientes_app`. `dominio` debe ser el origen completo (por ejemplo, `https://portal.shalombiladi.com`) y `redirect_uri` la URL HTTPS exacta de retorno registrada por la aplicación. La aplicación no debe aceptar direcciones de retorno arbitrarias:

   ```sql
   INSERT INTO clientes_app (nombre, dominio, redirect_uri)
   VALUES ('Portal', 'https://portal.shalombiladi.com',
           'https://portal.shalombiladi.com/auth/callback.php');
   ```

6. Crea usuarios con `password_hash($password, PASSWORD_DEFAULT)`; nunca guardes contraseñas en texto plano. Puedes generar hashes ejecutando `php -r "echo password_hash('cambia-esta-clave', PASSWORD_DEFAULT), PHP_EOL;"` en un entorno PHP confiable y guardar el resultado:

   ```sql
   INSERT INTO usuarios (email, nombre, password_hash, rol)
   VALUES ('usuario@shalombiladi.com', 'Nombre del usuario', '<hash-generado>', 'usuario');
   ```

7. Crea un buzón de correo en hPanel y configura en `.env` `SMTP_USERNAME` con la dirección completa del buzón y `SMTP_PASSWORD` con su contraseña. Para Hostinger Email usa `SMTP_HOST=smtp.hostinger.com`, `SMTP_PORT=465` y `SMTP_SECURE=ssl`; la alternativa es el puerto `587` con `SMTP_SECURE=tls`. Configura `MAIL_FROM` con la dirección del mismo buzón o un remitente permitido por Hostinger. Configura además `ADMIN_CREATE_PASSWORD_HASH` con el hash de una contraseña administrativa única. Genéralo localmente con `php -r "echo password_hash('una-clave-administrativa-larga', PASSWORD_DEFAULT), PHP_EOL;"`; no guardes la contraseña administrativa ni la del correo en el código. Abre `https://auth.shalombiladi.com/create.php` para crear cuentas. El enlace enviado al nuevo usuario es único, se almacena como hash, solo se puede usar una vez y vence en 72 horas. El usuario define su contraseña en `reset-password.php`; al restablecerla se revocan sus sesiones existentes.
8. Para una instalación existente importa una sola vez `migrations/003_password_reset.sql`. Para una instalación nueva, `schema.sql` ya crea la tabla necesaria. Si la instalación aún no tiene OIDC, importa primero `migrations/001_oidc.sql` y luego `migrations/002_oidc_authorization_grants.sql`; si ya tiene OIDC, importa solo la nueva migración 003.

GesDoc puede registrarse sin escribir secretos en SQL ni mostrar los valores en consola. Con la migración aplicada y las variables de base configuradas en el servidor Auth, ejecuta:

```sh
GESDOC_CLIENT_OUTPUT=/ruta-protegida/fuera-del-web/gesdoc-oidc.json php tools/provision_gesdoc_oidc.php
chmod 600 /ruta-protegida/fuera-del-web/gesdoc-oidc.json
```

El script usa exactamente el dominio y callback de GesDoc indicados arriba, genera el `client_id` y el secreto, almacena solo el hash del secreto y escribe ambos valores en el archivo protegido. No se imprimen ni se registran en logs. Transfiere ese archivo mediante el canal seguro de configuración de Hostinger y bórralo del servidor cuando GesDoc haya aplicado los valores.

Planeación (OrgaSprint) tiene un aprovisionador separado para no modificar accidentalmente el cliente de GesDoc. El callback debe existir en la aplicación Planeación antes de registrar el cliente. Por SSH, crea un directorio privado fuera de `public_html` y ejecuta:

```sh
mkdir -p "$HOME/private"
chmod 700 "$HOME/private"
PLANEACION_CLIENT_OUTPUT="$HOME/private/planeacion-oidc.json" php tools/provision_planeacion_oidc.php
```

El script registra `https://planeacion.shalombiladi.com` con el callback exacto `https://planeacion.shalombiladi.com/auth/oidc/callback`. Solo crea el cliente si ese callback aún no está registrado; no reemplaza credenciales existentes. Guarda el secreto en la base únicamente como hash y lo escribe una sola vez en el archivo nuevo con permisos `0600`, que debe mantenerse fuera del directorio web, transferirse de forma segura al entorno privado de Planeación y eliminarse del servidor después de configurar el cliente. Configura allí `ORGASPRINT_OIDC_CLIENT_ID` y `ORGASPRINT_OIDC_CLIENT_SECRET`; no añadas esos valores al `.env` de Auth.

### Consentimiento y autorizaciones

Las aceptaciones explícitas se guardan por usuario y cliente en `oidc_authorization_grants`, incluyendo scopes y fecha UTC. Para GesDoc únicamente, una solicitud posterior con scopes ya concedidos emite un código sin volver a mostrar consentimiento; los scopes nuevos se muestran para aprobación. `prompt=consent` fuerza la pantalla y `prompt=none` devuelve `login_required` o `consent_required` en vez de mostrar UI cuando no se puede continuar silenciosamente. Otros clientes siguen viendo consentimiento en cada solicitud.

El usuario puede consultar y revocar autorizaciones desde `authorized-apps.php`, disponible desde su página de sesión de Auth. La revocación invalida el grant, los códigos aún no consumidos y los access tokens de ese cliente para el usuario; la próxima autorización requerirá consentimiento. Cancelar nunca persiste un grant.

Pruebas locales: `php tests/oidc_authorization_grants_test.php`.

### Configuración OIDC

OIDC necesita una clave privada RSA de al menos 2048 bits. Genera una clave de 3072 bits y guárdala fuera del directorio público web, con permisos de lectura solo para el usuario PHP:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out /ruta-privada/oidc-private.pem
```

Configura en el `.env` del servidor (usa rutas y permisos propios del hosting):

```dotenv
OIDC_ISSUER=https://auth.shalombiladi.com
OIDC_PRIVATE_KEY_PATH=/ruta-privada/oidc-private.pem
OIDC_KEY_ID=shalom-rsa-2026-01
```

El `issuer` debe coincidir exactamente con el dominio público de Auth. Protege la clave privada como una credencial; publica solo la clave pública mediante el JWKS. Planifica la rotación de claves con los clientes antes de sustituir la clave activa.

Registra cada cliente confidencial con un identificador y secreto únicos. Genera ambos localmente en un entorno PHP confiable; guarda el secreto solo en el gestor de secretos/backend de esa plataforma y guarda en la base de Auth únicamente su hash:

```sh
php -r '$id="sb_".bin2hex(random_bytes(16)); $secret=rtrim(strtr(base64_encode(random_bytes(32)),"+/","-_"),"="); echo "CLIENT_ID=$id\nCLIENT_SECRET=$secret\nCLIENT_SECRET_HASH=".password_hash($secret, PASSWORD_DEFAULT)."\n";'
```

Usa los valores generados en este `INSERT` (no copies los marcadores literalmente):

```sql
INSERT INTO clientes_app
    (nombre, dominio, redirect_uri, oidc_client_id, oidc_client_secret_hash)
VALUES
    ('Portal', 'https://portal.ejemplo.com',
     'https://portal.ejemplo.com/auth/oidc/callback',
     '<CLIENT_ID>', '<CLIENT_SECRET_HASH>');
```

`dominio` es el origen HTTPS exacto y `redirect_uri` debe ser HTTPS y coincidir exactamente en cada solicitud. La cuenta de hosting debe tener OpenSSL habilitado y acceso de lectura a la clave privada.

### Contrato OpenID Connect

Discovery: `https://auth.shalombiladi.com/.well-known/openid-configuration`. El servidor publica:

- `authorization_endpoint`: `/oauth/authorize.php`
- `token_endpoint`: `/oauth/token.php`
- `userinfo_endpoint`: `/oauth/userinfo.php`
- `jwks_uri`: `/oauth/jwks.php`
- `revocation_endpoint`: `/oauth/revoke.php`
- Authorization Code, `client_secret_basic`, PKCE `S256` y firma de ID tokens `RS256`.

El endpoint discovery requiere que `.htaccess` y `mod_rewrite` estén activos para servir la URL estándar sin extensión. Los endpoints PHP también están disponibles directamente en las rutas indicadas.

En la plataforma cliente, usa una biblioteca OIDC mantenida y configura el discovery URL, `client_id`, secreto, callback exacto, issuer y scopes. El backend debe:

1. Generar y guardar en su sesión local valores aleatorios `state`, `nonce` y `code_verifier`; calcular `code_challenge = BASE64URL(SHA256(code_verifier))` sin padding. No aceptes un callback sin validar el `state` guardado.
2. Redirigir el navegador a `/oauth/authorize.php` con `response_type=code`, `client_id`, `redirect_uri`, `scope=openid profile email`, `state`, `nonce`, `code_challenge` y `code_challenge_method=S256`. `openid` es obligatorio; `profile` y `email` son opcionales. La persona inicia sesión si hace falta y confirma el consentimiento.
3. En el callback, verificar `state` e `iss` (debe ser exactamente `https://auth.shalombiladi.com`). El callback recibe `code`, `state` e `iss`; no recibe un access token en la URL.
4. Desde el backend, intercambiar el código con un `POST` `application/x-www-form-urlencoded` al token endpoint. Envía `grant_type=authorization_code`, `client_id`, `code`, la misma `redirect_uri` y `code_verifier`; autentica con HTTP Basic usando `client_id:client_secret`. El código dura 5 minutos, es de un solo uso y PKCE es obligatorio.
5. Validar el `id_token` con una biblioteca OIDC: firma RS256 usando JWKS, `iss`, `aud`, `exp` y el `nonce` original. Crea la sesión local del usuario en el backend. Nunca confíes en datos de identidad enviados por JavaScript ni expongas el secreto o los tokens al navegador.

La respuesta correcta del token endpoint tiene esta forma (valores ficticios):

```json
{
  "access_token": "token_opaco_ficticio",
  "token_type": "Bearer",
  "expires_in": 600,
  "scope": "openid profile email",
  "id_token": "eyJ...firma_ficticia"
}
```

El access token dura 10 minutos y puede enviarse como `Authorization: Bearer ...` a UserInfo, que devuelve `sub` y solo los claims autorizados por scopes (`name` y `email`). No se emiten refresh tokens; cuando expire el access token, la aplicación puede iniciar de nuevo el flujo OIDC usando la sesión de Auth. No se publica `email_verified` ni el rol interno. El endpoint de revocación acepta `POST` form-urlencoded con `token`, autenticación Basic y revoca access tokens emitidos para ese cliente.

### Flujo heredado de sesión

Las integraciones existentes pueden seguir usando `api/verify.php` con `credentials: 'include'` y `api/logout.php`. Este flujo se basa en la cookie `SHALOM_SSO` de `.shalombiladi.com`; requiere HTTPS, origen registrado y almacenamiento PHP de sesiones compartido si la plataforma necesita leer esa misma sesión. No es OAuth/OIDC y no entrega tokens a un backend externo.

Para el flujo heredado, después de iniciar sesión con `?redirect_uri=` igual a una URL HTTPS registrada, el navegador vuelve a esa URL con la cookie de autenticación. La aplicación puede llamar a `https://auth.shalombiladi.com/api/verify.php` con credenciales incluidas:

```js
fetch('https://auth.shalombiladi.com/api/verify.php', { credentials: 'include' })
```

Las aplicaciones registradas pueden cerrar la sesión central del navegador mediante `api/logout.php`: primero solicitan un token CSRF con `GET` y `credentials: 'include'`, enviando el `redirect_uri` registrado; después envían ese token y el mismo `redirect_uri` mediante `POST` con `Content-Type: application/x-www-form-urlencoded`. El endpoint exige que `Origin` coincida con el dominio de la aplicación asociada a esa URI, revoca la sesión central y los access tokens OIDC asociados a esa sesión, y elimina la cookie central. La aplicación cliente debe cerrar también su propia sesión; no hay endpoint OIDC de cierre de sesión RP-initiated ni back-channel logout. Para permitir este flujo, despliega `api/logout.php` en `auth.shalombiladi.com/api/`.

Para solicitudes heredadas desde navegador, el origen de la aplicación debe coincidir exactamente con `clientes_app.dominio`. El endpoint solo acepta `GET` (y preflight `OPTIONS`) y valida que la sesión no esté revocada, expirada ni asociada a un usuario inactivo. Los subdominios son mismo sitio, pero distintos orígenes: CORS y `credentials: 'include'` son necesarios para `fetch`.

El límite de intentos es de cinco contraseñas incorrectas por combinación de correo e IP durante 15 minutos. `tokens_sesion.token_hash` almacena un hash de la sesión, nunca el ID de sesión sin proteger.
