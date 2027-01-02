WITH denials AS (
    SELECT route,client,action FROM traffic
    WHERE site=$1 AND at>date_trunc('milliseconds',now())-$2::bigint*interval '1 second'
        AND at<=date_trunc('milliseconds',now()) AND action IN ('blocked','limited')
        AND at>coalesce((SELECT discarded_through FROM traffic_cutoffs WHERE site=$1),'-infinity')
)
(SELECT 'route' AS kind,route AS id,count(*) AS total,
    count(*) FILTER (WHERE action='blocked') AS blocked
    FROM denials GROUP BY route ORDER BY total DESC,id LIMIT 5)
UNION ALL
(SELECT 'client' AS kind,client AS id,count(*) AS total,
    count(*) FILTER (WHERE action='blocked') AS blocked
    FROM denials GROUP BY client ORDER BY total DESC,id LIMIT 5)
ORDER BY total DESC,id
