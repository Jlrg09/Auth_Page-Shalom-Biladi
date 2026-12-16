# Auth Shalom Biladi

<div align="center">

**Plataforma centralizada de autenticación y autorización para el ecosistema Shalom Biladi**

![Versión](https://img.shields.io/badge/versión-1.0.0-blue)
![PHP](https://img.shields.io/badge/PHP-8.x-777BB4?logo=php&logoColor=white)
![MySQL](https://img.shields.io/badge/MySQL-8.x-4479A1?logo=mysql&logoColor=white)
![OpenID Connect](https://img.shields.io/badge/OpenID_Connect-1.0-F78C40)
![Licencia](https://img.shields.io/badge/licencia-Privada-red)

</div>

`Auth Shalom Biladi` proporciona inicio de sesión único y administración de identidad para las aplicaciones del ecosistema. La versión **1.0** admite una sesión central heredada para navegadores y el protocolo OpenID Connect (OIDC) mediante Authorization Code con PKCE.

## Contenido

- [Características](#características)
- [Arquitectura](#arquitectura)
- [Requisitos](#requisitos)
- [Inicio rápido](#inicio-rápido)
- [Configuración](#configuración)
- [Registro de aplicaciones](#registro-de-aplicaciones)
- [OpenID Connect](#openid-connect)
- [Flujo heredado](#flujo-heredado)
- [Restablecimiento de contraseñas](#restablecimiento-de-contraseñas)
- [Pruebas](#pruebas)
- [Seguridad](#seguridad)
- [Estructura del proyecto](#estructura-del-proyecto)

## Características

- Inicio de sesión único con cookie central `SHALOM_SSO`.
- OpenID Connect 1.0 compatible con Authorization Code + PKCE.
- Tokens de acceso opacos con expiración y revocación.
- ID tokens firmados con `RS256` y claves RSA.
- Consentimiento por usuario y aplicación.
- Gestión de aplicaciones autorizadas desde el portal.
- Creación segura de usuarios por administradores.
- Restablecimiento de contraseña mediante enlaces de un solo uso.
- Protección contra intentos repetidos de inicio de sesión.
- Entrega de correo mediante SMTP y PHPMailer.
- CORS y validación estricta de orígenes y callback URIs.

## Arquitectura

```text
Navegador
   │
   ├──► auth.shalombiladi.com ──► PHP + MySQL
   │         │
   │         ├── Sesión central SHALOM_SSO
   │         ├── Usuario, roles y sesiones
   │         ├── Clientes y redirecciones
   │         ├── Códigos y tokens OIDC
   │         └── Consentimientos y solicitudes SMTP
   │
   ├──► GesDoc
   └──► Planeación (OrgaSprint)
```

El servidor Auth pertenece al dominio `.shalombiladi.com`. Los usuarios mantienen una sesión central compartida y las aplicaciones pueden integrarse mediante sesión heredada u OpenID Connect.

## Requisitos

- PHP 8.x con OpenSSL.
- MySQL 8.x o una versión compatible.
- Composer.
- Apache con `mod_rewrite` y soporte para `.htaccess`.
- Certificado TLS válido.
- Cuenta SMTP y acceso a la configuración de hPanel.

## Inicio rápido

### 1. Preparar la base de datos

Crea una base de datos MySQL y un usuario con acceso limitado a esa base. Importa el esquema completo:

```sql
SOURCE schema.sql;
```

Desde hPanel, phpMyAdmin, SSH o cualquier cliente compatible, puedes importar directamente el archivo [schema.sql](schema.sql).

### 2. Instalar las dependencias

Desde la raíz del proyecto:

```sh
composer install --no-dev --optimize-autoloader
```

Despliega la carpeta `vendor/` junto con el código de la aplicación.

### 3. Configurar el entorno

Copia el ejemplo de configuración:

```sh
cp .env.example .env
```

Completa las variables necesarias y limita el acceso al archivo `.env`.

| Variable | Descripción |
|---|---|
| `DB_HOST` | Servidor de MySQL |
| `DB_PORT` | Puerto de MySQL |
| `DB_NAME` | Nombre de la base de datos |
| `DB_USER` | Usuario de MySQL |
| `DB_PASS` | Contraseña de MySQL |
| `OIDC_ISSUER` | URL pública exacta de Auth |
| `OIDC_PRIVATE_KEY_PATH` | Ruta privada a la clave RSA |
| `OIDC_KEY_ID` | Identificador público de la clave activa |
| `ADMIN_CREATE_PASSWORD_HASH` | Hash de la contraseña administrativa |
| `SMTP_HOST` | Servidor SMTP |
| `SMTP_PORT` | Puerto SMTP |
| `SMTP_SECURE` | `ssl` o `tls` |
| `SMTP_USERNAME` | Cuenta SMTP completa |
| `SMTP_PASSWORD` | Contraseña SMTP |
| `MAIL_FROM` | Remitente permitido |

> ⚠️ Nunca publiques contraseñas, secretos privados ni archivos `.env`. Las variables del entorno PHP tienen prioridad sobre los valores del archivo `.env`.

### 4. Configurar el hosting

1. Asigna `auth.shalombiladi.com` a la raíz de este proyecto.
2. Habilita HTTPS y redirecciones HTTP → HTTPS.
3. Configura [default.php](default.php) como página principal mediante [.htaccess](.htaccess).
4. Mantén fuera del directorio web las claves privadas y los archivos de credenciales.
5. Verifica que los archivos sensibles estén bloqueados por el servidor.

## Configuración

### Base de datos

Las tablas principales son:

| Tabla | Propósito |
|---|---|
| `usuarios` | Credenciales y perfil básico |
| `clientes_app` | Aplicaciones y callbacks registrados |
| `tokens_sesion` | Sesiones centrales |
| `oidc_authorization_codes` | Códigos de autorización temporales |
| `oidc_authorization_grants` | Consentimientos persistidos |
| `oidc_access_tokens` | Tokens opacos OIDC |
| `intentos_login` | Protección contra fuerza bruta |
| `password_reset_tokens` | Solicitudes de restablecimiento |

### Correo SMTP

Ejemplo de configuración para Hostinger Email:

```dotenv
SMTP_HOST=smtp.hostinger.com
SMTP_PORT=465
SMTP_SECURE=ssl
SMTP_USERNAME=cuenta@shalombiladi.com
SMTP_PASSWORD=tu_contrasena_smtp
MAIL_FROM=cuenta@shalombiladi.com
```

El puerto `587` puede utilizarse con `SMTP_SECURE=tls`.

### Clave RSA de OIDC

Genera una clave privada RSA de 3072 bits fuera del directorio público:

```sh
openssl genpkey -algorithm RSA \
  -pkeyopt rsa_keygen_bits:3072 \
  -out /ruta-privada/oidc-private.pem
```

Protege el archivo para que solo pueda leerlo el usuario PHP:

```sh
chmod 600 /ruta-privada/oidc-private.pem
```

Después configura:

```dotenv
OIDC_ISSUER=https://auth.shalombiladi.com
OIDC_PRIVATE_KEY_PATH=/ruta-privada/oidc-private.pem
OIDC_KEY_ID=shalom-rsa-2026-01
```

El `issuer` debe coincidir exactamente con el dominio público. Planifica la rotación y actualización de JWKS antes de reemplazar la clave activa.

## Registro de aplicaciones

Cada aplicación debe registrar un origen HTTPS exacto y una URI de retorno precisa.

```sql
INSERT INTO clientes_app (nombre, dominio, redirect_uri)
VALUES (
  'Portal',
  'https://portal.shalombiladi.com',
  'https://portal.shalombiladi.com/auth/callback.php'
);
```

Reglas importantes:

- `dominio` debe ser el origen completo, por ejemplo `https://portal.shalombiladi.com`.
- `redirect_uri` debe ser una URL HTTPS exacta.
- El servidor rechaza URIs no registradas.
- Un cliente confidencial requiere un `oidc_client_id` y un hash del secreto.
- El secreto real nunca debe guardarse en SQL ni mostrarse en logs.

Para generar un identificador y secreto seguro:

```sh
php -r '$id="sb_".bin2hex(random_bytes(16)); $secret=rtrim(strtr(base64_encode(random_bytes(32)), "+/", "-_"), "="); echo "CLIENT_ID=$id\nCLIENT_SECRET=$secret\nCLIENT_SECRET_HASH=".password_hash($secret, PASSWORD_DEFAULT)."\n";'
```

Ejemplo de registro confidencial:

```sql
INSERT INTO clientes_app
  (nombre, dominio, redirect_uri, oidc_client_id, oidc_client_secret_hash)
VALUES
  (
    'Portal',
    'https://portal.ejemplo.com',
    'https://portal.ejemplo.com/auth/oidc/callback',
    '<CLIENT_ID>',
    '<CLIENT_SECRET_HASH>'
  );
```

### GesDoc

GesDoc puede aprovisionarse sin escribir el secreto directamente en SQL:

```sh
GESDOC_CLIENT_OUTPUT=/ruta-privada/fuera-del-web/gesdoc-oidc.json \
  php tools/provision_gesdoc_oidc.php

chmod 600 /ruta-privada/fuera-del-web/gesdoc-oidc.json
```

El aprovisionador genera las credenciales, guarda solo el hash del secreto y escribe el secreto una sola vez en el archivo protegido.

### Planeación (OrgaSprint)

La aplicación Planeación utiliza un aprovisionador independiente:

```sh
mkdir -p "$HOME/private"
chmod 700 "$HOME/private"

PLANEACION_CLIENT_OUTPUT="$HOME/private/planeacion-oidc.json" \
  php tools/provision_planeacion_oidc.php
```

El callback registrado debe ser:

```text
https://planeacion.shalombiladi.com/auth/oidc/callback
```

El archivo generado debe transferirse por un canal seguro, mantenerse fuera del directorio web y eliminarse después de configurar Planeación.

## OpenID Connect

### Endpoints publicados

| Operación | Ruta |
|---|---|
| Discovery | `/.well-known/openid-configuration` |
| Authorization | `/oauth/authorize.php` |
| Token | `/oauth/token.php` |
| UserInfo | `/oauth/userinfo.php` |
| JWKS | `/oauth/jwks.php` |
| Revocación | `/oauth/revoke.php` |

Discovery completo:

```text
https://auth.shalombiladi.com/.well-known/openid-configuration
```

El servidor admite:

- Authorization Code.
- PKCE obligatorio con `S256`.
- Autenticación básica de cliente confidencial.
- ID tokens `RS256`.
- Access tokens opacos.
- Scopes `openid`, `profile` y `email`.

### Flujo de integración

1. Genera `state`, `nonce` y `code_verifier` aleatorios.
2. Calcula `code_challenge = BASE64URL(SHA256(code_verifier))`.
3. Redirige al authorization endpoint con `response_type=code`.
4. Valida `state` e `iss` al recibir el callback.
5. Intercambia el código desde el backend por un POST al token endpoint.
6. Valida la firma, `iss`, `aud`, `exp` y `nonce` del `id_token`.
7. Crea la sesión local del backend con la identidad autenticada.

Ejemplo de solicitud inicial:

```text
/oauth/authorize.php
  ?response_type=code
  &client_id=<CLIENT_ID>
  &redirect_uri=<REDIRECT_URI>
  &scope=openid%20profile%20email
  &state=<STATE>
  &nonce=<NONCE>
  &code_challenge=<CODE_CHALLENGE>
  &code_challenge_method=S256
```

Ejemplo de canje de código:

```sh
curl -u "$CLIENT_ID:$CLIENT_SECRET" \
  -X POST https://auth.shalombiladi.com/oauth/token.php \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=authorization_code" \
  --data-urlencode "client_id=$CLIENT_ID" \
  --data-urlencode "code=$AUTHORIZATION_CODE" \
  --data-urlencode "redirect_uri=$REDIRECT_URI" \
  --data-urlencode "code_verifier=$CODE_VERIFIER"
```

Respuesta típica:

```json
{
  "access_token": "token_opaco",
  "token_type": "Bearer",
  "expires_in": 600,
  "scope": "openid profile email",
  "id_token": "eyJ..."
}
```

- Los códigos duran 5 minutos y son de un solo uso.
- Los access tokens duran 10 minutos.
- No se emiten refresh tokens.
- El backend debe conservar y proteger los secretos y tokens.
- El navegador no debe recibir el secreto del cliente.

### Consentimiento

Las aprobaciones se guardan por usuario y cliente en `oidc_authorization_grants`.

- GesDoc puede reutilizar scopes previamente aprobados.
- Los scopes nuevos requieren una nueva aprobación.
- `prompt=consent` fuerza la pantalla de consentimiento.
- `prompt=none` permite continuar silenciosamente o devuelve `login_required` o `consent_required`.
- Los demás clientes muestran consentimiento en cada solicitud.

Desde [authorized-apps.php](authorized-apps.php), el usuario puede consultar y revocar aplicaciones.

## Flujo heredado

Las integraciones existentes pueden utilizar los endpoints:

| Acción | Endpoint |
|---|---|
| Verificar sesión | `/api/verify.php` |
| Cerrar sesión | `/api/logout.php` |

Ejemplo de verificación desde el navegador:

```js
fetch("https://auth.shalombiladi.com/api/verify.php", {
  credentials: "include"
});
```

Este flujo utiliza la cookie central `SHALOM_SSO`, por lo que requiere:

- HTTPS en Auth y en las aplicaciones.
- Un origen registrado en `clientes_app.dominio`.
- Uso de `credentials: "include"`.
- Sesiones PHP compartidas si varias plataformas deben leer la misma sesión.

La cookie central se configura para `.shalombiladi.com` con:

- `Secure`
- `HttpOnly`
- `SameSite=Lax`

El flujo heredado no entrega access tokens ni reemplaza una integración OIDC.

## Restablecimiento de contraseñas

Desde [create.php](create.php), un administrador autenticado puede crear nuevas cuentas. El sistema:

1. Genera un enlace único.
2. Guarda únicamente el hash del token.
3. Envía el enlace por correo.
4. Establece una validez de 72 horas.
5. Permite usar el enlace una sola vez.
6. Revoca las sesiones existentes al restablecer la contraseña.

Antes de una instalación nueva, configura `ADMIN_CREATE_PASSWORD_HASH` con el hash de una contraseña administrativa larga.

Para generar el hash:

```sh
php -r "echo password_hash('una-clave-administrativa-larga', PASSWORD_DEFAULT), PHP_EOL;"
```

No guardes la contraseña original en el código ni la compartas en archivos de documentación.

## Pruebas

Ejecuta las pruebas disponibles desde la raíz del proyecto:

```sh
php tests/oidc_authorization_grants_test.php
php tests/smtp_config_test.php
```

Antes de publicar cambios en autenticación o OIDC, verifica además:

- Registro y rechazo de callbacks.
- Flujo PKCE completo.
- Validación de firmas y claims.
- Expiración y revocación de tokens.
- Configuración SMTP.
- Bloqueo de archivos sensibles.

## Seguridad

- Utiliza siempre HTTPS.
- Protege `.env`, `.env.example`, claves privadas, migraciones y directorios internos.
- Hashea todas las contraseñas con `PASSWORD_DEFAULT`.
- Nunca almacenes contraseñas SMTP, secretos OIDC o claves privadas en SQL.
- Usa secretos independientes para cada aplicación.
- Mantén fuera del repositorio las credenciales de producción.
- Valida estrictamente `Origin`, `issuer`, `state`, `nonce`, dominios y callback URIs.
- Limita los intentos de inicio de sesión: cinco errores por correo e IP durante 15 minutos.
- Rota regularmente claves RSA, secretos SMTP y contraseñas administrativas.
- Revisa los logs sin registrar secretos, tokens o claves privadas.

## Estructura del proyecto

```text
Auth_Page/
├── api/                 # Verificación y cierre de sesión heredado
├── app/                 # Bootstrap, configuración, correo y OIDC
├── migrations/          # Migraciones incrementales de base de datos
├── oauth/               # Endpoints de autorización, tokens y JWKS
├── tests/               # Pruebas unitarias o funcionales locales
├── tools/               # Aprovisionamiento seguro de clientes
├── vendor/              # Dependencias instaladas por Composer
├── .env.example         # Plantilla de variables
├── .htaccess            # Índices, rewrites y protección web
├── authorized-apps.php  # Gestión de autorizaciones del usuario
├── create.php           # Alta de usuarios
├── default.php          # Entrada principal
├── index.php            # Inicio de sesión
├── reset-password.php   # Restablecimiento de contraseña
└── schema.sql           # Esquema inicial completo
```

---

<div align="center">

**Auth Shalom Biladi · Versión 1.0**

Plataforma privada de identidad para GesDoc, Planeación y aplicaciones del ecosistema.

</div>
