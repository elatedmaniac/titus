-- The ticket store's PostgreSQL schema (docs/ticket-storage-roadmap.md). Applied by
-- `control-plane ticket-pg-migrate` as tickets_owner, with search_path set to the target
-- schema. Every statement can run again: the migration is the same file each time.
--
-- work_events is the record. Everything else is a projection of it, written in the same
-- transaction as each event and rebuilt from it by `rebuild_projection`.

CREATE TABLE IF NOT EXISTS work_events(
  seq BIGINT PRIMARY KEY,
  item TEXT NOT NULL,
  kind TEXT NOT NULL,
  at TEXT NOT NULL,
  at_ts TIMESTAMPTZ NOT NULL,
  actor TEXT NOT NULL,
  actor_principal TEXT NOT NULL,
  workload TEXT NOT NULL,
  task_id TEXT NOT NULL,
  -- The exact text that was hashed. The hash is never recomputed from the JSONB column:
  -- JSONB reorders keys and reformats numbers.
  payload_text TEXT NOT NULL,
  payload JSONB GENERATED ALWAYS AS (payload_text::jsonb) STORED,
  imported BOOLEAN NOT NULL,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL UNIQUE);
CREATE INDEX IF NOT EXISTS work_events_item ON work_events(item, seq);
CREATE INDEX IF NOT EXISTS work_events_kind ON work_events(kind, at_ts);

-- When a row reached this database and which role sent it. `at` is the control plane's
-- clock and is part of the hash; these are the server's own record and are not. A row
-- that was here before the columns were carries the time they were added.
ALTER TABLE work_events
  ADD COLUMN IF NOT EXISTS recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
  ADD COLUMN IF NOT EXISTS recorded_by TEXT NOT NULL DEFAULT session_user;
-- Set by the server on every insert, whatever the statement supplied.
CREATE OR REPLACE FUNCTION tickets_stamp() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  NEW.recorded_at := clock_timestamp();
  NEW.recorded_by := session_user;
  RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER work_events_stamp BEFORE INSERT ON work_events
  FOR EACH ROW EXECUTE FUNCTION tickets_stamp();

-- An event is accepted only as the next link: the next sequence number, pointing at the
-- current head's hash. The writer computes the hash; this refuses a row that does not
-- extend the chain, whoever inserts it. The head is read from the table the trigger fired
-- on, named by schema: an unqualified name would find a temporary table of the same name
-- first, and a session could then show the guard a head of its own choosing.
CREATE OR REPLACE FUNCTION work_events_chain_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE
  head_seq BIGINT;
  head_hash TEXT;
BEGIN
  EXECUTE format('SELECT seq, hash FROM %I.%I ORDER BY seq DESC LIMIT 1',
                 TG_TABLE_SCHEMA, TG_TABLE_NAME)
    INTO head_seq, head_hash;
  IF head_seq IS NULL THEN
    head_seq := 0;
    head_hash := repeat('0', 64);
  END IF;
  IF NEW.seq <> head_seq + 1 OR NEW.prev_hash <> head_hash THEN
    RAISE EXCEPTION 'work_events: event % does not extend the chain at %', NEW.seq, head_seq
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER work_events_chain BEFORE INSERT ON work_events
  FOR EACH ROW EXECUTE FUNCTION work_events_chain_guard();

CREATE OR REPLACE FUNCTION work_events_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME
    USING ERRCODE = 'integrity_constraint_violation';
END $$;
CREATE OR REPLACE TRIGGER work_events_no_change BEFORE UPDATE OR DELETE ON work_events
  FOR EACH ROW EXECUTE FUNCTION work_events_append_only();
CREATE OR REPLACE TRIGGER work_events_no_truncate BEFORE TRUNCATE ON work_events
  FOR EACH STATEMENT EXECUTE FUNCTION work_events_append_only();

-- One row per ticket. state_text is the ticket exactly as the control plane encoded it;
-- the columns beside it are copies for filtering and ordering.
CREATE TABLE IF NOT EXISTS work_items(
  id TEXT PRIMARY KEY,
  num BIGINT NOT NULL UNIQUE,
  status TEXT NOT NULL,
  category TEXT NOT NULL,
  owner_principal TEXT NOT NULL,
  thread TEXT NOT NULL,
  -- Null when the stored text is not a timestamp (possible for imported tickets).
  opened_at TIMESTAMPTZ,
  close_proposed_at TIMESTAMPTZ,
  last_event_seq BIGINT NOT NULL,
  last_event_at TIMESTAMPTZ NOT NULL,
  summary TEXT NOT NULL,
  state_text TEXT NOT NULL,
  state JSONB GENERATED ALWAYS AS (state_text::jsonb) STORED);
CREATE INDEX IF NOT EXISTS work_items_status ON work_items(status, num DESC);
CREATE INDEX IF NOT EXISTS work_items_thread ON work_items(thread, status);

-- Every thread a ticket was opened in or attached to; the newest binding wins.
CREATE TABLE IF NOT EXISTS ticket_threads(
  thread TEXT NOT NULL,
  item TEXT NOT NULL,
  seq BIGINT NOT NULL);
CREATE INDEX IF NOT EXISTS ticket_threads_thread ON ticket_threads(thread, seq);

-- The searchable text of each event. weight: A the summary and done-when, B handoffs,
-- C everything else in the log.
CREATE TABLE IF NOT EXISTS ticket_search(
  item TEXT NOT NULL,
  seq BIGINT NOT NULL,
  kind TEXT NOT NULL,
  at TEXT NOT NULL,
  body TEXT NOT NULL,
  weight "char" NOT NULL,
  tsv tsvector GENERATED ALWAYS AS (setweight(to_tsvector('english', body), weight)) STORED,
  PRIMARY KEY(item, seq));
CREATE INDEX IF NOT EXISTS ticket_search_tsv ON ticket_search USING GIN(tsv);

-- Every feedback record, read or not. The ticket's state keeps only unread feedback.
CREATE TABLE IF NOT EXISTS feedback(
  item TEXT NOT NULL,
  fid TEXT NOT NULL,
  seq BIGINT NOT NULL,
  at TIMESTAMPTZ NOT NULL,
  author_principal TEXT NOT NULL,
  category TEXT NOT NULL,
  target_rid TEXT,
  target_claim INT,
  target_milestone TEXT,
  target_seq BIGINT,
  body TEXT NOT NULL,
  consumed_seq BIGINT,
  consumed_at TIMESTAMPTZ,
  consumed_rid TEXT,
  PRIMARY KEY(item, fid));
CREATE INDEX IF NOT EXISTS feedback_category ON feedback(category, at DESC);
CREATE INDEX IF NOT EXISTS feedback_target ON feedback(target_rid, target_claim);
CREATE INDEX IF NOT EXISTS feedback_milestone ON feedback(item, target_milestone);
CREATE INDEX IF NOT EXISTS feedback_unread ON feedback(at) WHERE consumed_seq IS NULL;

-- result is the response body as text, so a replayed request answers byte for byte.
CREATE TABLE IF NOT EXISTS work_idempotency(
  principal TEXT NOT NULL,
  key TEXT NOT NULL,
  digest TEXT NOT NULL,
  status INT NOT NULL,
  result TEXT NOT NULL,
  PRIMARY KEY(principal, key));

CREATE TABLE IF NOT EXISTS goal_deliveries(
  ticket TEXT NOT NULL,
  wakeup TEXT NOT NULL,
  delivered BIGINT NOT NULL,
  PRIMARY KEY(ticket, wakeup));

CREATE TABLE IF NOT EXISTS ticket_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);

-- What was run against the store that the event log does not show: each migration (with
-- the digest of this file) and each import (with its report). Append-only like the log,
-- stamped by the server like the log.
CREATE TABLE IF NOT EXISTS ticket_operations(
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
  recorded_by TEXT NOT NULL DEFAULT session_user,
  action TEXT NOT NULL,
  detail TEXT NOT NULL);
CREATE OR REPLACE TRIGGER ticket_operations_stamp BEFORE INSERT ON ticket_operations
  FOR EACH ROW EXECUTE FUNCTION tickets_stamp();
CREATE OR REPLACE TRIGGER ticket_operations_no_change BEFORE UPDATE OR DELETE ON ticket_operations
  FOR EACH ROW EXECUTE FUNCTION work_events_append_only();
CREATE OR REPLACE TRIGGER ticket_operations_no_truncate BEFORE TRUNCATE ON ticket_operations
  FOR EACH STATEMENT EXECUTE FUNCTION work_events_append_only();

-- The control plane appends and reads events and can never change one. It rewrites
-- projections, and only adds idempotency and delivery rows.
GRANT SELECT, INSERT ON work_events TO tickets_app;
GRANT SELECT, INSERT, UPDATE, DELETE
  ON work_items, ticket_threads, ticket_search, feedback, ticket_meta TO tickets_app;
GRANT SELECT, INSERT ON work_idempotency, goal_deliveries, ticket_operations TO tickets_app;
