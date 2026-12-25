WITH parts AS (
    SELECT action,n,bytes,known FROM traffic_seconds WHERE site=$1
        AND bucket>date_trunc('second',now())-interval '9 seconds' AND bucket<=now()
    UNION ALL
    SELECT action,1,sent,(sent IS NOT NULL)::integer FROM traffic WHERE site=$1
        AND at>now()-interval '10 seconds' AND at<=date_trunc('second',now())-interval '9 seconds'
    UNION ALL
    SELECT action,1,sent,(sent IS NOT NULL)::integer FROM traffic WHERE site=$1
        AND at>date_trunc('second',now()) AND at<=now()
)
SELECT json_build_object(
    'measured',now(),
    'collecting',coalesce((SELECT beat>now()-interval '10 seconds' FROM receiver WHERE id=1),false),
    'requests',coalesce(sum(n),0),
    'sent',CASE WHEN coalesce(sum(known),0)=coalesce(sum(n),0) THEN coalesce(sum(bytes),0) END,
    'denied',coalesce(sum(n) FILTER (WHERE action IN ('limited','blocked')),0),
    'latest',(SELECT row_to_json(r) FROM (
        SELECT at,route,method,status,action FROM traffic
        WHERE site=$1 AND at>now()-interval '10 seconds' AND at<=now()
        ORDER BY at DESC,seq DESC LIMIT 1
    ) r),
    'alerts',(SELECT json_object_agg(signal,fired) FROM alert_times WHERE site=$1)
) FROM parts
