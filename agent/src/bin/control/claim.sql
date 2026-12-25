WITH next AS (
    SELECT kind,event_id FROM deliveries
    WHERE kind=$1 AND target=$2 AND due<=now() AND site=ANY($3::text[])
    ORDER BY due,event_id LIMIT 1 FOR UPDATE SKIP LOCKED
), claimed AS (
    UPDATE deliveries d SET due=now()+interval '90 seconds',attempts=attempts+1
    FROM next n WHERE d.kind=n.kind AND d.event_id=n.event_id RETURNING d.*
)
SELECT c.event_id,c.attempts,
    CASE WHEN a.seq IS NOT NULL THEN json_build_object('event','waf.incident','id',a.seq,'site',a.site,'at',a.at,'summary',a.detail)
         WHEN r.seq IS NOT NULL THEN json_build_object('event','waf.report','id',r.seq,'site',r.site,'cadence',r.cadence,'report',r.snapshot)
    END
FROM claimed c
LEFT JOIN audit a ON c.kind='incident' AND a.seq=c.event_id AND a.site=c.site AND a.operation='Automatic incident'
LEFT JOIN report_archive r ON c.kind='report' AND r.seq=c.event_id AND r.site=c.site AND r.delivery='pending'
