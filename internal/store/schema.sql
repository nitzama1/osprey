-- osprey local state. Every statement is IF NOT EXISTS so applying the schema
-- to an existing database is a no-op and never touches persisted rows.
--
-- Timestamps are TEXT, never DATETIME/TIMESTAMP: the driver reinterprets
-- date-typed columns, and osprey needs the exact bytes it wrote back so that
-- fixed-width UTC strings keep sorting chronologically inside SQLite.

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target      TEXT    NOT NULL,
    started_at  TEXT    NOT NULL,
    finished_at TEXT    NOT NULL,
    partial     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS scans_recent ON scans (started_at DESC, id DESC);

-- Why a scan is partial. The partial flag alone tells a reader that results are
-- incomplete but not what failed, which is the one thing they need in order to
-- decide whether the gap matters: a denied ecs:ListClusters and a Trivy that
-- timed out are very different scans. ord preserves the order they were
-- recorded in, which is the order the pass hit them.
CREATE TABLE IF NOT EXISTS scan_errors (
    scan_id INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    ord     INTEGER NOT NULL,
    scanner TEXT    NOT NULL,
    stage   TEXT    NOT NULL,
    error   TEXT    NOT NULL,
    stderr  TEXT    NOT NULL,
    PRIMARY KEY (scan_id, ord)
);

-- seq, not (scan_id, finding_id), is the primary key: a scan may legitimately
-- carry two findings that hash to the same identity, and rows must reload in
-- the order the scanner emitted them.
CREATE TABLE IF NOT EXISTS findings (
    seq                     INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id                 INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    finding_id              TEXT    NOT NULL,
    source                  TEXT    NOT NULL,
    rule_id                 TEXT    NOT NULL,
    severity                TEXT    NOT NULL,
    resource_arn            TEXT    NOT NULL,
    resource_type           TEXT    NOT NULL,
    region                  TEXT    NOT NULL,
    title                   TEXT    NOT NULL,
    description             TEXT    NOT NULL,
    remediation_template_id TEXT    NOT NULL,
    raw                     BLOB,
    first_seen              TEXT    NOT NULL,
    last_seen               TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS findings_by_scan ON findings (scan_id, seq);

-- Carry-forward of FirstSeen looks up every prior sighting of an identity, so
-- finding_id needs its own index independent of the scan.
CREATE INDEX IF NOT EXISTS findings_by_identity ON findings (finding_id);

CREATE TABLE IF NOT EXISTS graph_nodes (
    scan_id INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    node_id TEXT    NOT NULL,
    kind    TEXT    NOT NULL,
    type    TEXT    NOT NULL,
    name    TEXT    NOT NULL,
    region  TEXT    NOT NULL,
    attrs   BLOB,
    PRIMARY KEY (scan_id, node_id)
);

-- ord preserves the graph's edge insertion order across a round trip.
CREATE TABLE IF NOT EXISTS graph_edges (
    scan_id INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    ord     INTEGER NOT NULL,
    from_id TEXT    NOT NULL,
    to_id   TEXT    NOT NULL,
    kind    TEXT    NOT NULL,
    actions BLOB,
    attrs   BLOB,
    PRIMARY KEY (scan_id, ord)
);

CREATE TABLE IF NOT EXISTS pseudonyms (
    pseudonym  TEXT PRIMARY KEY,
    real_value TEXT NOT NULL
);

-- What an AI review of a scan produced. An AI account operates osprey
-- unattended, so the only way a user can later judge a verdict is if the run
-- that produced it is on record: which account, which model, how much of the
-- scan it was shown, and what it cost.
--
-- account_id/account_name/provider/model are denormalised copies rather than a
-- reference to the configured account: accounts get renamed, re-pointed at a
-- different model and deleted, and a review that cannot say who wrote it is
-- worthless as an audit record.
--
-- verdict holds the model's schema-constrained JSON verbatim. It is NULL, and
-- error non-empty, when the run failed — a failed review is still recorded,
-- because "the AI said nothing worth reporting" and "the AI could not be
-- reached" are different facts and the second one must not read as the first.
CREATE TABLE IF NOT EXISTS ai_reviews (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    account_id    TEXT    NOT NULL,
    account_name  TEXT    NOT NULL,
    provider      TEXT    NOT NULL,
    model         TEXT    NOT NULL,
    created_at    TEXT    NOT NULL,
    unit_count    INTEGER NOT NULL,
    input_tokens  INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    verdict       BLOB,
    error         TEXT    NOT NULL
);

-- The read path is "the reviews of this scan, newest first", which this index
-- serves end to end. id breaks ties: two accounts reviewing the same scan in
-- one autopilot pass can land on the same millisecond, and without the tie
-- break their order would be whatever the b-tree felt like.
CREATE INDEX IF NOT EXISTS ai_reviews_by_scan ON ai_reviews (scan_id, created_at DESC, id DESC);

-- The spend budget sums tokens over a trailing time window, which the
-- scan-scoped index above cannot serve because it is keyed on scan_id first.
-- Without this the budget check degrades to a full table scan on every
-- autopilot tick.
CREATE INDEX IF NOT EXISTS ai_reviews_recent ON ai_reviews (created_at);

-- Cached per-unit AI verdicts (docs/03-ai-llm-strategy.md §2 step 5). Most of an
-- account is unchanged between two scans, so re-reviewing every unit every time
-- would bill the user for answers already given. The key is (hash, model)
-- because the same unit reviewed by a different model is a different answer,
-- and attributing one model's verdict to another would make the audit wrong.
CREATE TABLE IF NOT EXISTS ai_unit_cache (
    hash       TEXT NOT NULL,
    model      TEXT NOT NULL,
    verdict    BLOB NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (hash, model)
);

-- Pruning deletes by age, which the primary key cannot serve.
CREATE INDEX IF NOT EXISTS ai_unit_cache_age ON ai_unit_cache (created_at);
