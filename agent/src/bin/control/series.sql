-- CRS evidence outlives the other events. Counting it alone would overstate the share of
-- refused requests, so every statistic starts where the events are complete.
WITH kept AS MATERIALIZED (
    SELECT coalesce((SELECT discarded_through FROM traffic_cutoffs WHERE site=$1),'-infinity') AS since
), windows AS (
    SELECT i, date_trunc('milliseconds',now())-i*($2::bigint/60)*interval '1 second' AS hi,
        date_trunc('milliseconds',now())-(i+1)*($2::bigint/60)*interval '1 second' AS lo
    FROM generate_series(0,59) i
), parts AS (
    SELECT i,action,reason,n FROM windows w
    JOIN traffic_seconds t ON t.site=$1 AND t.bucket>date_trunc('second',lo)+interval '1 second'
        AND t.bucket<=hi AND t.bucket>(SELECT since FROM kept)
    UNION ALL
    SELECT i,action,reason,1 FROM windows w JOIN traffic t
        ON t.site=$1 AND t.at>lo AND t.at<=date_trunc('second',lo)+interval '1 second'
        AND t.at>(SELECT since FROM kept)
    UNION ALL
    SELECT i,action,reason,1 FROM windows w JOIN traffic t
        ON t.site=$1 AND t.at>date_trunc('second',hi) AND t.at<=hi
        AND t.at>(SELECT since FROM kept)
)
SELECT i,action,reason,sum(n)::bigint FROM parts GROUP BY 1,2,3
