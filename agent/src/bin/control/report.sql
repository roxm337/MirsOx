WITH period AS MATERIALIZED (
    SELECT action,reason,route,client,ms,sent,country,crs->'rules'->0->>'category' AS category
    FROM traffic WHERE site=$1 AND at>now()-$2::bigint*interval '1 second' AND at<=now()
        AND at>coalesce((SELECT discarded_through FROM traffic_cutoffs WHERE site=$1),'-infinity')
)
SELECT json_build_object(
    'start',now()-$2::bigint*interval '1 second','end',now(),
    'cutoff',(SELECT discarded_through FROM traffic_cutoffs WHERE site=$1
        AND discarded_through>now()-$2::bigint*interval '1 second'),
    'total',count(*),'clients',count(DISTINCT client),
    'p95',percentile_disc(0.95) WITHIN GROUP (ORDER BY ms),
    'sent',coalesce(sum(sent),0),'metered',count(sent),
    'incidents',(SELECT count(*) FROM audit WHERE site=$1 AND operation='Automatic incident'
        AND at>now()-$2::bigint*interval '1 second' AND at<=now()),
    'actions',(SELECT json_object_agg(action,n) FROM (SELECT action,count(*) n FROM period GROUP BY action) a),
    'reasons',(SELECT json_object_agg(reason,n) FROM (SELECT reason,count(*) n FROM period
        WHERE action IN ('blocked','limited') GROUP BY reason) r),
    'countries',(SELECT json_object_agg(code,n) FROM (SELECT coalesce(country,'unknown') code,count(*) n FROM period
        WHERE action IN ('blocked','limited') GROUP BY 1) g),
    'categories',(SELECT json_object_agg(category,n) FROM (SELECT category,count(*) n FROM period
        WHERE action='blocked' AND category IS NOT NULL GROUP BY category) c),
    'routes',(SELECT json_agg(r) FROM (SELECT route,count(*) AS requests,
        count(*) FILTER (WHERE action IN ('blocked','limited')) AS denied,
        count(*) FILTER (WHERE action='error') AS errors
        FROM period GROUP BY route ORDER BY requests DESC,route) r)
) FROM period
