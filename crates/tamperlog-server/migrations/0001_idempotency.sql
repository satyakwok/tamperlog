-- Responses stored for POST requests that carried an Idempotency-Key.
-- Released migrations never change; changes come as new files.
CREATE TABLE IF NOT EXISTS tamperlog_server_idempotency (
    chain_id       text        NOT NULL,
    key            text        NOT NULL,
    request_sha256 text        NOT NULL,
    response       text,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (chain_id, key)
);
