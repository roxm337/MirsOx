WITH history AS MATERIALIZED (
    SELECT t.at,t.seq,t.method,t.route,t.status,t.action,t.reason,t.bot_source,t.request_id,
        t.crs IS NOT NULL AS inspection
    FROM traffic t WHERE t.site=$1 AND t.client=$2
        AND t.at>now()-interval '7 days' AND t.at<=now()
), recent AS (
    SELECT * FROM history ORDER BY seq DESC LIMIT 12
)
SELECT json_build_object(
    'reference',$2::text,'first',min(at),'last',max(at),'total',count(*),
    'cutoff',(SELECT discarded_through FROM traffic_cutoffs WHERE site=$1
        AND discarded_through>now()-interval '7 days'),
    'denied',count(*) FILTER (WHERE action IN ('blocked','limited')),
    'crs',count(*) FILTER (WHERE inspection AND action='blocked' AND reason='inspection'),
    'address',(SELECT host(address) FROM recent_clients
        WHERE $3 AND site=$1 AND client=$2 AND seen>now()-interval '1 hour'),
    'incidents',(SELECT count(*) FROM investigations i JOIN history h USING(request_id)
        WHERE i.site=$1 AND i.state!='resolved'),
    'events',(SELECT json_agg(r ORDER BY seq DESC) FROM (
        SELECT h.*,i.state FROM recent h LEFT JOIN investigations i
            ON i.site=$1 AND i.request_id=h.request_id
    ) r)
) FROM history HAVING count(*)>0
