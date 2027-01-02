-- Passwords arrive as bound, transaction-local settings, never as SQL literals.
DO $$
DECLARE
    service text;
BEGIN
    FOREACH service IN ARRAY ARRAY['waf_control','waf_collector'] LOOP
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname=service) THEN
            EXECUTE format('CREATE ROLE %I', service);
        END IF;
        EXECUTE format('ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L',
            service, current_setting('waf.' || service));
    END LOOP;
END $$;
ALTER ROLE waf_control SET idle_in_transaction_session_timeout = '60s';
ALTER ROLE waf_collector SET idle_in_transaction_session_timeout = '60s';
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE TEMPORARY ON DATABASE waf FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM waf_control, waf_collector;
GRANT USAGE ON SCHEMA public TO waf_control, waf_collector;

GRANT SELECT ON traffic, traffic_seconds, traffic_cutoffs, recent_clients, receiver, alert_times TO waf_control;
GRANT SELECT, INSERT ON revisions, audit, access_log TO waf_control;
GRANT UPDATE (attempts, latest) ON access_log TO waf_control;
GRANT SELECT, INSERT, UPDATE ON alert_rules, investigations, report_archive, site_profiles TO waf_control;
GRANT SELECT, INSERT, UPDATE, DELETE ON report_schedule, deliveries, hook_targets, console_sessions TO waf_control;
GRANT SELECT, INSERT, DELETE ON console_accounts TO waf_control;
GRANT UPDATE (grants, last_step, attempts, window_start) ON console_accounts TO waf_control;

-- Retention and statement triggers run as the collector.
GRANT SELECT ON alert_rules, hook_targets TO waf_collector;
GRANT SELECT, INSERT, DELETE ON traffic, audit, investigations, deliveries TO waf_collector;
GRANT SELECT, INSERT, UPDATE, DELETE ON recent_clients, traffic_seconds TO waf_collector;
GRANT SELECT, INSERT, UPDATE ON receiver, alert_times, traffic_cutoffs TO waf_collector;
GRANT SELECT, DELETE ON report_archive TO waf_collector;
GRANT SELECT (at), DELETE ON access_log TO waf_collector;
GRANT SELECT, INSERT, DELETE ON rule_trials TO waf_control;
GRANT UPDATE (token, canary, ends) ON rule_trials TO waf_control;
GRANT SELECT, INSERT ON feed_reports TO waf_control;
GRANT SELECT (at), DELETE ON feed_reports TO waf_collector;
