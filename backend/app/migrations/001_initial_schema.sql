-- Locomo KeyLocker v1.0 — Initial Schema (AD-017)
-- Zero-Knowledge at Rest: all secret payloads stored as AES-256-GCM ciphertext with AAD.
-- Strictly isolated in database `locomo_keylocker` owned by least-privilege role `keylocker_user`.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version      VARCHAR(64) PRIMARY KEY,
    applied_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 1. Vault Master Metadata (singleton row id=1)
CREATE TABLE IF NOT EXISTS vault_meta (
    id                 SMALLINT PRIMARY KEY CHECK (id = 1),
    kdf_algo           VARCHAR(32) NOT NULL DEFAULT 'argon2id',
    kdf_params         JSONB NOT NULL,
    kdf_salt           BYTEA NOT NULL,
    wrapped_vrk        BYTEA NOT NULL,
    vrk_nonce          BYTEA NOT NULL,
    key_version        INTEGER NOT NULL DEFAULT 1,
    auto_lock_minutes  INTEGER NOT NULL DEFAULT 120 CHECK (auto_lock_minutes BETWEEN 1 AND 1440),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Hierarchical Vault Sections / Categories
CREATE TABLE IF NOT EXISTS vault_sections (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    parent_id            UUID REFERENCES vault_sections(id) ON DELETE RESTRICT,
    slug                 VARCHAR(128) NOT NULL UNIQUE,
    name                 VARCHAR(200) NOT NULL,
    project_code         VARCHAR(100),
    icon                 VARCHAR(64) NOT NULL DEFAULT 'folder',
    wrapped_section_key  BYTEA NOT NULL,
    key_nonce            BYTEA NOT NULL,
    key_version          INTEGER NOT NULL DEFAULT 1,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_vault_sections_project ON vault_sections(project_code);

-- 3. Vault Items (8 supported secret types; ciphertext holds encrypted JSON payload)
CREATE TABLE IF NOT EXISTS vault_items (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    section_id            UUID NOT NULL REFERENCES vault_sections(id) ON DELETE RESTRICT,
    item_type             VARCHAR(32) NOT NULL CHECK (
        item_type IN (
            'credential', 'api_key', 'env_bundle', 'ssh_key',
            'pii', 'contact', 'secure_file', 'secure_note'
        )
    ),
    handle                VARCHAR(255) NOT NULL UNIQUE,
    title                 VARCHAR(255) NOT NULL,
    service_name          VARCHAR(150),
    environment           VARCHAR(32) NOT NULL DEFAULT 'personal' CHECK (
        environment IN ('dev', 'staging', 'prod', 'personal')
    ),
    tags                  JSONB NOT NULL DEFAULT '[]'::jsonb,
    meta_public           JSONB NOT NULL DEFAULT '{}'::jsonb,
    wrapped_dek           BYTEA NOT NULL,
    dek_nonce             BYTEA NOT NULL,
    ciphertext            BYTEA NOT NULL,
    data_nonce            BYTEA NOT NULL,
    key_version           INTEGER NOT NULL DEFAULT 1,
    rotation_interval_days INTEGER,
    last_rotated_at       TIMESTAMPTZ,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_vault_items_section ON vault_items(section_id);
CREATE INDEX IF NOT EXISTS idx_vault_items_env ON vault_items(environment);
CREATE INDEX IF NOT EXISTS idx_vault_items_type ON vault_items(item_type);

-- 4. Encrypted Binary File Attachments (chunked AES-256-GCM blobs stored outside web root)
CREATE TABLE IF NOT EXISTS vault_files (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    item_id           UUID NOT NULL REFERENCES vault_items(id) ON DELETE CASCADE,
    filename_enc      BYTEA NOT NULL,
    filename_nonce    BYTEA NOT NULL,
    mime_type         VARCHAR(150) NOT NULL DEFAULT 'application/octet-stream',
    size_bytes        BIGINT NOT NULL CHECK (size_bytes >= 0),
    sha256_plaintext  VARCHAR(64) NOT NULL,
    blob_path         VARCHAR(255) NOT NULL UNIQUE,
    wrapped_file_dek  BYTEA NOT NULL,
    dek_nonce         BYTEA NOT NULL,
    chunk_size        INTEGER NOT NULL DEFAULT 65536,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_vault_files_item ON vault_files(item_id);

-- 5. Scoped Agent Capability Tokens (never stored plaintext)
CREATE TABLE IF NOT EXISTS agent_tokens (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name                  VARCHAR(150) NOT NULL,
    agent_harness         VARCHAR(64) NOT NULL,
    token_prefix          VARCHAR(32) NOT NULL UNIQUE,
    auth_secret_hash      TEXT NOT NULL,
    allowed_section_ids   JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_handles       JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_modes         JSONB NOT NULL DEFAULT '["metadata"]'::jsonb,
    require_hitl_for_prod BOOLEAN NOT NULL DEFAULT TRUE,
    rotation_policy       VARCHAR(32) NOT NULL DEFAULT 'manual' CHECK (
        rotation_policy IN ('manual', 'auto_7d', 'auto_30d', 'single_shot')
    ),
    expires_at            TIMESTAMPTZ NOT NULL,
    revoked_at            TIMESTAMPTZ,
    last_used_at          TIMESTAMPTZ,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_agent_tokens_active ON agent_tokens(token_prefix) WHERE revoked_at IS NULL;

-- 6. OpenSSH CA Keys (for Ubuntu VPS short-lived certificates)
CREATE TABLE IF NOT EXISTS ssh_ca_keys (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ca_name              VARCHAR(128) NOT NULL UNIQUE,
    key_type             VARCHAR(32) NOT NULL DEFAULT 'ed25519',
    public_key_openssh   TEXT NOT NULL,
    wrapped_private_key  BYTEA NOT NULL,
    key_nonce            BYTEA NOT NULL,
    default_ttl_seconds  INTEGER NOT NULL DEFAULT 3600 CHECK (default_ttl_seconds BETWEEN 60 AND 14400),
    max_ttl_seconds      INTEGER NOT NULL DEFAULT 14400 CHECK (max_ttl_seconds BETWEEN 60 AND 28800),
    allowed_principals   JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    rotated_at           TIMESTAMPTZ
);

-- 7. Active & Historical SSH Sessions (Pola 1 Broker Token & Pola 2 OpenSSH CA Cert)
CREATE TABLE IF NOT EXISTS ssh_sessions (
    session_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_id            UUID NOT NULL REFERENCES agent_tokens(id) ON DELETE RESTRICT,
    target_item_id      UUID NOT NULL REFERENCES vault_items(id) ON DELETE RESTRICT,
    mode                VARCHAR(32) NOT NULL CHECK (mode IN ('broker_token', 'openssh_ca_cert')),
    session_secret_hash TEXT,
    cert_serial         BIGINT,
    principals          JSONB NOT NULL DEFAULT '[]'::jsonb,
    policy_profile      VARCHAR(32) NOT NULL DEFAULT 'guarded_prod' CHECK (
        policy_profile IN ('free_dev', 'guarded_prod', 'readonly_diag')
    ),
    command_denylist    JSONB NOT NULL DEFAULT '[]'::jsonb,
    status              VARCHAR(32) NOT NULL DEFAULT 'PENDING_HITL' CHECK (
        status IN ('PENDING_HITL', 'ACTIVE', 'REVOKED', 'EXPIRED')
    ),
    expires_at          TIMESTAMPTZ NOT NULL,
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ssh_sessions_status ON ssh_sessions(status, expires_at);

-- 8. Zero-Mount Sealed Deployment Artifacts
CREATE TABLE IF NOT EXISTS deployment_artifacts (
    artifact_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_id        UUID NOT NULL REFERENCES agent_tokens(id) ON DELETE RESTRICT,
    project_code    VARCHAR(100) NOT NULL,
    archive_format  VARCHAR(16) NOT NULL CHECK (archive_format IN ('tar.gz', 'zip')),
    sha256_archive  VARCHAR(64) NOT NULL,
    size_bytes      BIGINT NOT NULL CHECK (size_bytes >= 0),
    file_count      INTEGER NOT NULL DEFAULT 0,
    manifest_json   JSONB NOT NULL DEFAULT '{}'::jsonb,
    staging_path    VARCHAR(255),
    status          VARCHAR(32) NOT NULL DEFAULT 'VERIFIED' CHECK (
        status IN ('VERIFIED', 'REJECTED', 'DEPLOYED', 'PURGED')
    ),
    expires_at      TIMESTAMPTZ NOT NULL,
    purged_at       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_deploy_artifacts_status ON deployment_artifacts(status, expires_at);

-- 9. Deployment Jobs (4 strategies + sanitized logs only)
CREATE TABLE IF NOT EXISTS deployment_jobs (
    job_id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    artifact_id           UUID NOT NULL REFERENCES deployment_artifacts(artifact_id) ON DELETE RESTRICT,
    target_item_id        UUID NOT NULL REFERENCES vault_items(id) ON DELETE RESTRICT,
    strategy              VARCHAR(32) NOT NULL CHECK (
        strategy IN ('remote_ssh_extract', 'atomic_ssh', 'remote_panel_extract', 'stream_direct_ftp')
    ),
    injected_secret_refs  JSONB NOT NULL DEFAULT '[]'::jsonb,
    post_deploy_commands  JSONB NOT NULL DEFAULT '[]'::jsonb,
    status                VARCHAR(32) NOT NULL DEFAULT 'PENDING_HITL' CHECK (
        status IN ('PENDING_HITL', 'RUNNING', 'SUCCESS', 'FAILED', 'REJECTED')
    ),
    sanitized_log         TEXT NOT NULL DEFAULT '',
    started_at            TIMESTAMPTZ,
    finished_at           TIMESTAMPTZ,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_deploy_jobs_status ON deployment_jobs(status);

-- 10. Ephemeral RAM-Only tmpfs Leases (TTL Reaper enforced)
CREATE TABLE IF NOT EXISTS ephemeral_leases (
    lease_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_id        UUID NOT NULL REFERENCES agent_tokens(id) ON DELETE RESTRICT,
    item_id         UUID NOT NULL REFERENCES vault_items(id) ON DELETE RESTRICT,
    lease_type      VARCHAR(32) NOT NULL CHECK (lease_type IN ('tmpfs_file', 'exec_env')),
    ephemeral_path  VARCHAR(255),
    status          VARCHAR(32) NOT NULL DEFAULT 'PENDING_HITL' CHECK (
        status IN ('PENDING_HITL', 'ACTIVE', 'REVOKED', 'EXPIRED', 'PURGED')
    ),
    ttl_seconds     INTEGER NOT NULL DEFAULT 180 CHECK (ttl_seconds BETWEEN 10 AND 900),
    expires_at      TIMESTAMPTZ NOT NULL,
    purged_at       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ephemeral_leases_active ON ephemeral_leases(status, expires_at);

-- 11. Human-in-the-Loop (HITL) Approval Queue
CREATE TABLE IF NOT EXISTS hitl_approvals (
    approval_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    action_type   VARCHAR(64) NOT NULL,
    actor_agent   VARCHAR(100) NOT NULL,
    target_ref    VARCHAR(255),
    summary_json  JSONB NOT NULL DEFAULT '{}'::jsonb,
    status        VARCHAR(32) NOT NULL DEFAULT 'PENDING' CHECK (
        status IN ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED')
    ),
    expires_at    TIMESTAMPTZ NOT NULL,
    decided_at    TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_hitl_approvals_pending ON hitl_approvals(status, expires_at);

-- 12. Append-Only SHA-256 Hash-Chained Audit Log (structurally incapable of storing secret values)
CREATE TABLE IF NOT EXISTS audit_logs (
    seq_id         BIGSERIAL PRIMARY KEY,
    timestamp      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_type     VARCHAR(32) NOT NULL CHECK (actor_type IN ('human', 'agent', 'system', 'reaper')),
    actor_id       VARCHAR(150) NOT NULL,
    action         VARCHAR(64) NOT NULL,
    target_handle  VARCHAR(255),
    result         VARCHAR(32) NOT NULL CHECK (result IN ('OK', 'DENIED', 'ERROR', 'PENDING')),
    metadata_safe  JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash      VARCHAR(64) NOT NULL,
    entry_hash     VARCHAR(64) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);
