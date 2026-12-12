"""The Postgres store's tables and each role's grants (tracekit.storage.postgres), without psycopg: `tracekit deploy
compose` writes them into the stack's init script."""
VERSION = 2   # 2: the content vault's tables
SCHEMA = """
CREATE TABLE IF NOT EXISTS tracekit_schema (version int NOT NULL);
CREATE TABLE IF NOT EXISTS tracekit_records (seq bigint PRIMARY KEY, tenant text NOT NULL, run_id text NOT NULL,
    run_seq bigint NOT NULL, hash text NOT NULL, record json NOT NULL, UNIQUE (tenant, run_id, run_seq));
CREATE TABLE IF NOT EXISTS tracekit_registry (tenant text, idx bigint, leaf bytea NOT NULL, PRIMARY KEY (tenant, idx));
CREATE TABLE IF NOT EXISTS tracekit_notes (id bigserial PRIMARY KEY, tree text NOT NULL, size bigint NOT NULL,
    note text NOT NULL);
CREATE INDEX IF NOT EXISTS tracekit_notes_tree ON tracekit_notes (tree, id);
CREATE TABLE IF NOT EXISTS tracekit_anchors (id bigserial PRIMARY KEY, size bigint NOT NULL, anchor text NOT NULL);
CREATE TABLE IF NOT EXISTS tracekit_witness_queue (id int PRIMARY KEY CHECK (id = 1), state text NOT NULL);
CREATE TABLE IF NOT EXISTS tracekit_tiles (tree text, level int, idx bigint, width int, data bytea NOT NULL,
    PRIMARY KEY (tree, level, idx, width));
CREATE TABLE IF NOT EXISTS tracekit_snapshots (size bigint PRIMARY KEY, mac text NOT NULL, body text NOT NULL);
CREATE TABLE IF NOT EXISTS tracekit_meta (key text PRIMARY KEY, value text NOT NULL);
CREATE TABLE IF NOT EXISTS tracekit_content_keys (log_id text, tenant text, run_id text, wrapped bytea NOT NULL,
    stored double precision NOT NULL, erased_through bigint, PRIMARY KEY (log_id, tenant, run_id));
ALTER TABLE tracekit_content_keys ADD COLUMN IF NOT EXISTS erased_through bigint;
CREATE INDEX IF NOT EXISTS tracekit_content_keys_stored ON tracekit_content_keys (stored) WHERE wrapped <> ''::bytea;
CREATE TABLE IF NOT EXISTS tracekit_content (log_id text, tenant text, run_id text, seq bigint, blob bytea NOT NULL,
    stored double precision, PRIMARY KEY (log_id, tenant, run_id, seq));
ALTER TABLE tracekit_content ADD COLUMN IF NOT EXISTS stored double precision;
CREATE INDEX IF NOT EXISTS tracekit_content_stored ON tracekit_content (log_id, tenant, run_id, stored);
"""
GRANTS = """
GRANT USAGE ON SCHEMA {schema} TO {role};
GRANT SELECT ON tracekit_schema TO {role};
GRANT SELECT, INSERT ON tracekit_records, tracekit_registry, tracekit_notes, tracekit_anchors TO {role};
GRANT USAGE ON SEQUENCE tracekit_notes_id_seq, tracekit_anchors_id_seq TO {role};
GRANT SELECT, INSERT, UPDATE ON tracekit_witness_queue, tracekit_tiles, tracekit_meta TO {role};
GRANT SELECT, INSERT, UPDATE, DELETE ON tracekit_snapshots, tracekit_content_keys, tracekit_content TO {role};
"""
VAULT_GRANTS = next(g for g in GRANTS.splitlines() if "tracekit_content" in g)   # GRANTS' line for the vault's tables
READ_GRANTS = """
GRANT USAGE ON SCHEMA {schema} TO {role};
GRANT SELECT ON tracekit_schema, tracekit_records, tracekit_registry, tracekit_notes, tracekit_anchors, tracekit_tiles,
    tracekit_meta TO {role};
"""
