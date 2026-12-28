SELECT row_to_json(result) FROM (
WITH page AS MATERIALIZED (
    SELECT e.*,host(c.address) AS address,i.state,i.note,i.revision AS incident_revision
    FROM traffic e LEFT JOIN recent_clients c ON c.site=e.site AND c.client=e.client
        AND c.seen>now()-interval '1 hour' AND $2
    LEFT JOIN investigations i ON i.site=e.site AND i.request_id=e.request_id
    WHERE e.site=$1 AND e.seq<$3
      AND e.at>COALESCE(to_timestamp($5::bigint/1000.0),now())-$4::bigint*interval '1 second'
      AND e.at<=COALESCE(to_timestamp($5::bigint/1000.0),now())
      AND e.at>now()-interval '7 days' AND e.at<=now()
      AND e.ms>=$6
      AND ($7::text IS NULL OR e.action=$7 OR ($7='denied' AND e.action IN ('blocked','limited')))
      AND ($8='' OR e.route=$8) AND ($9='' OR e.reason=$9)
      AND ($13='' OR (e.action IN ('blocked','limited') AND coalesce(e.country,'unknown')=$13))
      AND ($12='' OR e.bot_source=$12
        OR ($12='unlisted' AND e.bot_source IS NULL AND e.reason='bots')
        OR ($12='listed' AND e.bot_source IS NOT NULL)
        OR ($12='all' AND (e.bot_source IS NOT NULL OR e.reason='bots')))
      AND ($10='' OR e.bot_source=$10 OR e.rule_id=$10 OR starts_with(e.client,$10) OR starts_with(e.request_id,$10)
        OR (e.crs IS NOT NULL AND $10 ~ '^[0-9]{6}$' AND (
            e.crs->>'blocking_rule'=$10 OR EXISTS (
                SELECT 1 FROM jsonb_array_elements(e.crs->'rules') r WHERE r->>'id'=$10
            )
        ))
        OR e.method=upper($10) OR e.status::text=$10 OR host(c.address)=$10)
    ORDER BY e.seq DESC LIMIT $11
), strikes AS (
    -- One pass over the listed clients. Position minus the blocks at least 15
    -- minutes older gives the rolling count, without a subquery for each row.
    SELECT seq,row_number() OVER (PARTITION BY client ORDER BY at,seq)
        - count(*) OVER (PARTITION BY client ORDER BY at
            RANGE BETWEEN UNBOUNDED PRECEDING AND interval '15 minutes' PRECEDING) AS crs_strikes
    FROM traffic WHERE site=$1 AND crs IS NOT NULL AND action='blocked' AND reason='inspection'
      AND client IN (SELECT client FROM page WHERE crs IS NOT NULL)
      AND at>(SELECT min(at) FROM page WHERE crs IS NOT NULL)-interval '15 minutes'
      AND at<=(SELECT max(at) FROM page WHERE crs IS NOT NULL)
)
SELECT * FROM page LEFT JOIN strikes USING(seq) ORDER BY seq DESC
) result
