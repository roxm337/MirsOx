-- The collector is the only traffic writer. Consume a bounded page of newly
-- confirmed blocks, considering each site/client at most once per page.
WITH fresh AS MATERIALIZED (
    SELECT seq,site,client,at,request_id FROM traffic
    WHERE seq>$1 AND site=ANY($2::text[]) AND crs IS NOT NULL
      AND action='blocked' AND reason='inspection'
      AND at>now()-interval '30 seconds' AND at<=now()
    ORDER BY seq LIMIT 256
), latest AS (
    SELECT DISTINCT ON(site,client) * FROM fresh ORDER BY site,client,seq DESC
)
SELECT l.seq,l.site,l.request_id,host(c.address),
    (SELECT count(*) FROM traffic t
        WHERE t.site=l.site AND t.client=l.client AND t.crs IS NOT NULL
          AND t.action='blocked' AND t.reason='inspection'
          AND t.at>l.at-interval '15 minutes' AND (t.at,t.seq)<=(l.at,l.seq)),
    (SELECT count(*) FROM fresh)=256
FROM latest l LEFT JOIN recent_clients c ON c.site=l.site AND c.client=l.client
    AND c.seen>=l.at
ORDER BY l.seq
