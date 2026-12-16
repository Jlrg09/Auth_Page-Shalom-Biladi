ALTER TABLE clientes_app
    ADD COLUMN oidc_client_id VARCHAR(80) NULL AFTER redirect_uri,
    ADD COLUMN oidc_client_secret_hash VARCHAR(255) NULL AFTER oidc_client_id,
    ADD UNIQUE KEY uq_clientes_app_oidc_client_id (oidc_client_id);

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
