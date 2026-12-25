WITH signals AS (
    SELECT site, CASE WHEN action='error' THEN 'errors' ELSE 'denied' END AS kind,
        count(*) AS hits, max(seq) AS newest
    FROM traffic WHERE at>now()-interval '60 seconds'
        AND action IN ('blocked','limited','error') AND site=ANY($1::text[])
    GROUP BY 1,2
), candidates AS (
    SELECT s.site,kind,hits,t.request_id,
        CASE WHEN kind='errors' THEN COALESCE(r.errors,5) ELSE COALESCE(r.denied,20) END AS threshold
    FROM signals s JOIN traffic t ON t.seq=s.newest
    LEFT JOIN alert_rules r ON r.site=s.site
    LEFT JOIN alert_times a ON a.site=s.site AND a.signal=kind
    WHERE a.fired IS NULL OR a.fired < now()-interval '15 minutes'
), created AS (
    INSERT INTO investigations(site,request_id,state,note)
    SELECT site,request_id,'open',format('Automatic alert · %s %s in 60 seconds (threshold %s)',hits,kind,threshold)
    FROM candidates WHERE threshold>0 AND hits>=threshold
    ON CONFLICT DO NOTHING RETURNING site,request_id,note
), cooldown AS (
    INSERT INTO alert_times(site,signal,fired)
    SELECT site,kind,now() FROM created JOIN candidates USING(site,request_id)
    ON CONFLICT(site,signal) DO UPDATE SET fired=now()
)
INSERT INTO audit(site,operation,subject,detail)
SELECT site,'Automatic incident',request_id,note FROM created
