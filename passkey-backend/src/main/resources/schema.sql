-- Spring Security JDBC uses Base64URL strings for these identifiers.
CREATE TABLE IF NOT EXISTS user_entities (
    id VARCHAR(1000) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    name VARCHAR(100) NOT NULL UNIQUE,
    display_name VARCHAR(200)
);

CREATE TABLE IF NOT EXISTS user_credentials (
    credential_id VARCHAR(1000) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    user_entity_user_id VARCHAR(1000) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    public_key BLOB NOT NULL,
    signature_count BIGINT,
    uv_initialized BOOLEAN,
    backup_eligible BOOLEAN NOT NULL,
    authenticator_transports VARCHAR(1000),
    public_key_credential_type VARCHAR(100),
    backup_state BOOLEAN NOT NULL,
    attestation_object BLOB,
    attestation_client_data_json BLOB,
    created TIMESTAMP NULL,
    last_used TIMESTAMP NULL,
    label VARCHAR(1000) NOT NULL,
    FOREIGN KEY (user_entity_user_id) REFERENCES user_entities (id)
);

CREATE TABLE IF NOT EXISTS api_keys (
    user_entity_user_id VARCHAR(1000) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    ciphertext VARBINARY(128) NOT NULL,
    nonce BINARY(12) NOT NULL,
    last_four CHAR(4) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    FOREIGN KEY (user_entity_user_id) REFERENCES user_entities (id)
);
