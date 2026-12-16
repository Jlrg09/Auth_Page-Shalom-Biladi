CREATE TABLE usuarios (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    email VARCHAR(254) NOT NULL,
    nombre VARCHAR(150) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    rol VARCHAR(50) NOT NULL DEFAULT 'usuario',
    fecha_creacion DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    ultimo_login DATETIME NULL,
    estado_activo TINYINT(1) NOT NULL DEFAULT 1,
    PRIMARY KEY (id),
    UNIQUE KEY uq_usuarios_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE clientes_app (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    nombre VARCHAR(120) NOT NULL,
    dominio VARCHAR(255) NOT NULL,
    redirect_uri VARCHAR(2048) NOT NULL,
    oidc_client_id VARCHAR(80) NULL,
    oidc_client_secret_hash VARCHAR(255) NULL,
    estado_activo TINYINT(1) NOT NULL DEFAULT 1,
    fecha_creacion DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_clientes_app_redirect_uri (redirect_uri(512)),
    UNIQUE KEY uq_clientes_app_oidc_client_id (oidc_client_id),
    KEY idx_clientes_app_dominio (dominio),
    CONSTRAINT chk_clientes_app_https CHECK (redirect_uri LIKE 'https://%')
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE tokens_sesion (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    usuario_id BIGINT UNSIGNED NOT NULL,
    cliente_app_id BIGINT UNSIGNED NULL,
    fecha_creacion DATETIME NOT NULL,
    fecha_expiracion DATETIME NOT NULL,
    ultimo_uso DATETIME NULL,
    revocado TINYINT(1) NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uq_tokens_sesion_hash (token_hash),
    KEY idx_tokens_sesion_usuario (usuario_id),
    CONSTRAINT fk_tokens_sesion_usuario FOREIGN KEY (usuario_id) REFERENCES usuarios (id) ON DELETE CASCADE,
    CONSTRAINT fk_tokens_sesion_cliente FOREIGN KEY (cliente_app_id) REFERENCES clientes_app (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE oidc_authorization_codes (
    code_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    cliente_app_id BIGINT UNSIGNED NOT NULL,
    usuario_id BIGINT UNSIGNED NOT NULL,
    redirect_uri VARCHAR(2048) NOT NULL,
    code_challenge CHAR(43) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    nonce VARCHAR(255) NOT NULL,
    scopes VARCHAR(120) NOT NULL,
    auth_session_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    fecha_creacion DATETIME NOT NULL,
    fecha_expiracion DATETIME NOT NULL,
    consumido TINYINT(1) NOT NULL DEFAULT 0,
    PRIMARY KEY (code_hash),
    KEY idx_oidc_codes_expiracion (fecha_expiracion),
    CONSTRAINT fk_oidc_codes_cliente FOREIGN KEY (cliente_app_id) REFERENCES clientes_app (id) ON DELETE CASCADE,
    CONSTRAINT fk_oidc_codes_usuario FOREIGN KEY (usuario_id) REFERENCES usuarios (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE oidc_authorization_grants (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    cliente_app_id BIGINT UNSIGNED NOT NULL,
    usuario_id BIGINT UNSIGNED NOT NULL,
    scopes VARCHAR(120) NOT NULL,
    fecha_consentimiento DATETIME NOT NULL,
    fecha_revocacion DATETIME NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_oidc_grants_cliente_usuario (cliente_app_id, usuario_id),
    KEY idx_oidc_grants_usuario (usuario_id),
    CONSTRAINT fk_oidc_grants_cliente FOREIGN KEY (cliente_app_id) REFERENCES clientes_app (id) ON DELETE CASCADE,
    CONSTRAINT fk_oidc_grants_usuario FOREIGN KEY (usuario_id) REFERENCES usuarios (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE oidc_access_tokens (
    token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    cliente_app_id BIGINT UNSIGNED NOT NULL,
    usuario_id BIGINT UNSIGNED NOT NULL,
    scopes VARCHAR(120) NOT NULL,
    auth_session_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    fecha_creacion DATETIME NOT NULL,
    fecha_expiracion DATETIME NOT NULL,
    revocado TINYINT(1) NOT NULL DEFAULT 0,
    PRIMARY KEY (token_hash),
    KEY idx_oidc_tokens_expiracion (fecha_expiracion),
    KEY idx_oidc_tokens_cliente (cliente_app_id),
    CONSTRAINT fk_oidc_tokens_cliente FOREIGN KEY (cliente_app_id) REFERENCES clientes_app (id) ON DELETE CASCADE,
    CONSTRAINT fk_oidc_tokens_usuario FOREIGN KEY (usuario_id) REFERENCES usuarios (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE intentos_login (
    clave CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    intentos SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    fecha_inicio DATETIME NOT NULL,
    PRIMARY KEY (clave),
    KEY idx_intentos_login_fecha (fecha_inicio)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE password_reset_tokens (
    token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    usuario_id BIGINT UNSIGNED NOT NULL,
    fecha_creacion DATETIME NOT NULL,
    fecha_expiracion DATETIME NOT NULL,
    consumido_en DATETIME NULL,
    PRIMARY KEY (token_hash),
    KEY idx_password_reset_usuario (usuario_id),
    KEY idx_password_reset_expiracion (fecha_expiracion),
    CONSTRAINT fk_password_reset_usuario
        FOREIGN KEY (usuario_id) REFERENCES usuarios (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
