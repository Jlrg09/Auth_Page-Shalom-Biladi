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
