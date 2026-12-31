WITH old_deliveries AS (
    DELETE FROM deliveries d WHERE (kind='report' AND NOT EXISTS
        (SELECT FROM report_archive WHERE seq=d.event_id AND created>=now()-interval '30 days'))
    OR (kind='incident' AND NOT EXISTS
        (SELECT FROM audit WHERE seq=d.event_id AND at>=now()-interval '90 days'))
), old_reports AS (DELETE FROM report_archive WHERE created<now()-interval '30 days'), old_clients AS (
    DELETE FROM recent_clients WHERE seen < now() - interval '1 hour'
), old_cases AS (
    DELETE FROM investigations WHERE updated < now() - interval '90 days'
), old_audit AS (
    DELETE FROM audit WHERE at < now() - interval '90 days'
), old_mistakes AS (
    DELETE FROM feed_reports WHERE at < now() - interval '90 days'
), old_access AS (
    DELETE FROM access_log WHERE at < now() - interval '90 days'
), boundaries AS (
    SELECT site,seq,at FROM unnest($1::text[]) AS s(site)
    CROSS JOIN LATERAL (
        SELECT seq,at FROM traffic WHERE traffic.site=s.site
        AND at >= now()-interval '7 days' ORDER BY seq DESC OFFSET 250000 LIMIT 1
    ) b
), limits AS (
    INSERT INTO traffic_cutoffs(site,discarded_through) SELECT site,at FROM boundaries
    ON CONFLICT(site) DO UPDATE SET discarded_through=excluded.discarded_through
), excess AS (
    DELETE FROM traffic t USING boundaries b WHERE t.site=b.site AND t.seq<=b.seq
      AND t.at >= now()-interval '7 days'
)
DELETE FROM traffic WHERE at < now()-interval '7 days'
