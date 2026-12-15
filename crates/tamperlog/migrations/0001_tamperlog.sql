-- tamperlog schema, version 1. Requires PostgreSQL 14 or newer.
-- Safe to run more than once.

CREATE TABLE IF NOT EXISTS tamperlog_events (
    chain_id          text        NOT NULL,
    row_id            bigint      NOT NULL CHECK (row_id >= 1),
    event_time        text        NOT NULL,
    event_type        text        NOT NULL,
    actor_type        text        NOT NULL,
    action            text        NOT NULL,
    payload_canonical text        NOT NULL,
    payload_hash      text        NOT NULL,
    prev_hash         text,
    event_hash        text        NOT NULL,
    key_epoch         integer     NOT NULL CHECK (key_epoch >= 0),
    inserted_at       timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (chain_id, row_id),
    CHECK ((row_id = 1) = (prev_hash IS NULL))
);

-- Append-only guard. This stops mistakes and casual edits by application
-- roles. It is NOT a security boundary: a table owner or superuser can disable
-- it. Detection of such changes is the job of the hash chain and anchors.
CREATE OR REPLACE FUNCTION tamperlog_reject_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'tamperlog_events is append-only (% rejected)', TG_OP;
END
$$;

CREATE OR REPLACE TRIGGER tamperlog_no_mutation
    BEFORE UPDATE OR DELETE OR TRUNCATE ON tamperlog_events
    FOR EACH STATEMENT EXECUTE FUNCTION tamperlog_reject_mutation();
