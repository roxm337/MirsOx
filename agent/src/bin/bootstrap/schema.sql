CREATE TABLE IF NOT EXISTS revisions (
    site text NOT NULL,
    revision bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    policy jsonb NOT NULL,
    PRIMARY KEY(site, revision)
);
CREATE TABLE IF NOT EXISTS traffic (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    site text NOT NULL, request_id text UNIQUE NOT NULL, at timestamptz NOT NULL,
    client text NOT NULL, method text NOT NULL, route text NOT NULL,
    status smallint NOT NULL, action text NOT NULL, reason text NOT NULL, ms bigint NOT NULL
);
ALTER TABLE traffic ADD COLUMN IF NOT EXISTS endpoint smallint;
ALTER TABLE traffic ADD COLUMN IF NOT EXISTS country text;
ALTER TABLE traffic ADD COLUMN IF NOT EXISTS sent bigint;
ALTER TABLE traffic ADD COLUMN IF NOT EXISTS risk jsonb;
ALTER TABLE traffic ADD COLUMN IF NOT EXISTS bot_source text;
ALTER TABLE traffic ADD COLUMN IF NOT EXISTS rule_id text;
ALTER TABLE traffic ADD COLUMN IF NOT EXISTS crs jsonb;
-- What decided the request. Rows from before 0.2 keep nulls.
ALTER TABLE traffic ADD COLUMN IF NOT EXISTS revision bigint;
ALTER TABLE traffic ADD COLUMN IF NOT EXISTS generation text;
ALTER TABLE traffic ADD COLUMN IF NOT EXISTS engine text;
CREATE INDEX IF NOT EXISTS traffic_crs_seq ON traffic(seq)
    WHERE crs IS NOT NULL AND action='blocked' AND reason='inspection';
CREATE INDEX IF NOT EXISTS traffic_crs_client_at ON traffic(site,client,at,seq)
    WHERE crs IS NOT NULL AND action='blocked' AND reason='inspection';
CREATE INDEX IF NOT EXISTS traffic_crs_site_at ON traffic(site,at) WHERE crs IS NOT NULL;
CREATE INDEX IF NOT EXISTS traffic_site_at ON traffic(site, at DESC);
CREATE INDEX IF NOT EXISTS traffic_site_seq ON traffic(site, seq DESC);
CREATE INDEX IF NOT EXISTS traffic_bots ON traffic(site,at DESC)
    WHERE bot_source IS NOT NULL OR reason='bots';
CREATE INDEX IF NOT EXISTS traffic_site_client ON traffic(site, client);
CREATE UNLOGGED TABLE IF NOT EXISTS recent_clients (
    site text NOT NULL, client text NOT NULL, address inet NOT NULL,
    seen timestamptz NOT NULL, PRIMARY KEY(site,client)
);
CREATE TABLE IF NOT EXISTS traffic_cutoffs (
    site text PRIMARY KEY, discarded_through timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS traffic_at ON traffic(at);
CREATE TABLE IF NOT EXISTS alert_rules (
    site text PRIMARY KEY, denied integer NOT NULL, errors integer NOT NULL
);
CREATE TABLE IF NOT EXISTS alert_times (
    site text NOT NULL, signal text NOT NULL, fired timestamptz NOT NULL,
    PRIMARY KEY(site,signal)
);
CREATE TABLE IF NOT EXISTS receiver (
    id int PRIMARY KEY, beat timestamptz NOT NULL, probe timestamptz,
    ready boolean, invalid bigint NOT NULL
);
ALTER TABLE receiver ADD COLUMN IF NOT EXISTS resources jsonb;
CREATE TABLE IF NOT EXISTS investigations (
    site text NOT NULL, request_id text NOT NULL, state text NOT NULL,
    note text NOT NULL, updated timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(site,request_id)
);
CREATE TABLE IF NOT EXISTS audit (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    site text NOT NULL, at timestamptz NOT NULL DEFAULT now(), operation text NOT NULL,
    subject text NOT NULL, detail text NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_automatic ON audit(seq) WHERE operation='Automatic incident';
CREATE INDEX IF NOT EXISTS audit_site_seq ON audit(site,seq DESC);

CREATE TABLE IF NOT EXISTS report_schedule (
    site text PRIMARY KEY, cadence text NOT NULL CHECK(cadence IN ('daily','weekly')),
    due timestamptz NOT NULL, deliver boolean NOT NULL
);
CREATE TABLE IF NOT EXISTS report_archive (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    site text NOT NULL, created timestamptz NOT NULL DEFAULT now(),
    cadence text NOT NULL, snapshot jsonb NOT NULL, delivery text NOT NULL
);
CREATE INDEX IF NOT EXISTS report_site_seq ON report_archive(site,seq DESC);

CREATE TABLE IF NOT EXISTS site_profiles (
    site text PRIMARY KEY, name text NOT NULL, team text NOT NULL, revision bigint NOT NULL
);

-- Store only endpoint fingerprints. Never replay old events to a new receiver.
CREATE TABLE IF NOT EXISTS hook_targets(kind text PRIMARY KEY, target bytea NOT NULL);
CREATE TABLE IF NOT EXISTS deliveries(
    kind text NOT NULL, event_id bigint NOT NULL, site text NOT NULL, target bytea NOT NULL,
    due timestamptz NOT NULL DEFAULT now(), attempts integer NOT NULL DEFAULT 0,
    PRIMARY KEY(kind,event_id)
);
CREATE INDEX IF NOT EXISTS deliveries_due ON deliveries(kind,due);
CREATE OR REPLACE FUNCTION queue_incident() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO deliveries(kind,event_id,site,target)
        SELECT kind,NEW.seq,NEW.site,target FROM hook_targets WHERE kind='incident';
    RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER queue_incident AFTER INSERT ON audit
    FOR EACH ROW WHEN (NEW.operation='Automatic incident') EXECUTE FUNCTION queue_incident();

-- Store counts for (second - 1s, second]. The raw rows remain authoritative
-- for the two partial seconds at each end of a moving window.
CREATE TABLE IF NOT EXISTS traffic_seconds(
    site text NOT NULL, bucket timestamptz NOT NULL, action text NOT NULL, reason text NOT NULL,
    n bigint NOT NULL, bytes bigint NOT NULL, known bigint NOT NULL,
    PRIMARY KEY(site,bucket,action,reason)
);
CREATE OR REPLACE FUNCTION rollup_traffic() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='TRUNCATE' THEN
        TRUNCATE traffic_seconds;
        RETURN NULL;
    END IF;
    IF TG_OP='INSERT' THEN
        INSERT INTO traffic_seconds
        SELECT site,date_trunc('second',at-interval '1 microsecond')+interval '1 second',action,reason,
               count(*),coalesce(sum(sent),0),count(sent)
        FROM changed GROUP BY 1,2,3,4 ORDER BY 1,2,3,4
        ON CONFLICT(site,bucket,action,reason) DO UPDATE SET n=traffic_seconds.n+excluded.n,
            bytes=traffic_seconds.bytes+excluded.bytes,known=traffic_seconds.known+excluded.known;
    ELSE
        WITH removed AS (
            SELECT site,date_trunc('second',at-interval '1 microsecond')+interval '1 second' AS bucket,
                   action,reason,count(*) AS n,coalesce(sum(sent),0) AS bytes,count(sent) AS known
            FROM changed GROUP BY 1,2,3,4
        )
        UPDATE traffic_seconds t SET n=t.n-r.n,bytes=t.bytes-r.bytes,known=t.known-r.known
        FROM removed r WHERE (t.site,t.bucket,t.action,t.reason)=(r.site,r.bucket,r.action,r.reason);
        DELETE FROM traffic_seconds WHERE n=0;
    END IF;
    RETURN NULL;
END $$;
CREATE INDEX IF NOT EXISTS traffic_seconds_empty ON traffic_seconds(n) WHERE n=0;
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid='traffic'::regclass AND tgname='traffic_added') THEN
        LOCK traffic IN SHARE ROW EXCLUSIVE MODE;
        INSERT INTO traffic_seconds
        SELECT site,date_trunc('second',at-interval '1 microsecond')+interval '1 second',action,reason,
               count(*),coalesce(sum(sent),0),count(sent)
        FROM traffic GROUP BY 1,2,3,4;
        CREATE TRIGGER traffic_added AFTER INSERT ON traffic REFERENCING NEW TABLE AS changed
            FOR EACH STATEMENT EXECUTE FUNCTION rollup_traffic();
        CREATE TRIGGER traffic_removed AFTER DELETE ON traffic REFERENCING OLD TABLE AS changed
            FOR EACH STATEMENT EXECUTE FUNCTION rollup_traffic();
        CREATE TRIGGER traffic_cleared AFTER TRUNCATE ON traffic
            FOR EACH STATEMENT EXECUTE FUNCTION rollup_traffic();
    END IF;
END $$;

ALTER TABLE audit ADD COLUMN IF NOT EXISTS actor text;
CREATE TABLE IF NOT EXISTS console_accounts (
    name text PRIMARY KEY,
    password_hash text NOT NULL,
    secret bytea NOT NULL,
    grants jsonb NOT NULL,
    last_step bigint NOT NULL DEFAULT -1,
    attempts integer NOT NULL DEFAULT 0,
    window_start timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS console_sessions (
    digest bytea PRIMARY KEY,
    name text NOT NULL REFERENCES console_accounts(name) ON DELETE CASCADE,
    expires timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS console_expiry ON console_sessions(expires);
CREATE INDEX IF NOT EXISTS console_owner ON console_sessions(name);

-- Sign-ins and account changes for the whole installation. Failed sign-ins share one row
-- per account, reason and hour, so guessing cannot fill the table.
CREATE TABLE IF NOT EXISTS access_log (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at timestamptz NOT NULL DEFAULT now(), operation text NOT NULL,
    account text, detail text NOT NULL DEFAULT '',
    hour timestamptz, attempts bigint NOT NULL DEFAULT 1, latest timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS access_failures
    ON access_log(hour,detail,coalesce(account,'')) WHERE hour IS NOT NULL;
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS revision bigint NOT NULL DEFAULT 1;

-- One short-lived addition to a site's rules, bound to the policy and deployment.
CREATE TABLE IF NOT EXISTS rule_trials (
    site text PRIMARY KEY, generation text NOT NULL, base bigint NOT NULL,
    token text NOT NULL, ends bigint NOT NULL, rules jsonb NOT NULL
);
ALTER TABLE rule_trials ADD COLUMN IF NOT EXISTS canary boolean NOT NULL DEFAULT false;

-- Legitimate clients that an IP list named. The address stays out, as in traffic.
CREATE TABLE IF NOT EXISTS feed_reports (
    site text NOT NULL, source text NOT NULL, at timestamptz NOT NULL DEFAULT now(), client text
);
CREATE UNIQUE INDEX IF NOT EXISTS feed_reports_client ON feed_reports(site,source,client);

-- Only expired records may be pruned by the collection service.
CREATE OR REPLACE FUNCTION guard_log_retention() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF current_user = 'waf_collector' AND OLD.at >= now() - interval '90 days' THEN
        RAISE EXCEPTION 'Log retention period has not expired' USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
END $$;
CREATE OR REPLACE TRIGGER audit_retention BEFORE DELETE ON audit
    FOR EACH ROW EXECUTE FUNCTION guard_log_retention();
CREATE OR REPLACE TRIGGER access_retention BEFORE DELETE ON access_log
    FOR EACH ROW EXECUTE FUNCTION guard_log_retention();
