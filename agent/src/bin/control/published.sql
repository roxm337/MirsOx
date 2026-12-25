-- Record saved revisions once their snapshot is on disk. Safe to repeat.
INSERT INTO audit(site,operation,subject,detail)
SELECT p.site,'Policy published',p.subject,'' FROM unnest($1::text[],$2::text[]) AS p(site,subject)
WHERE EXISTS (SELECT 1 FROM audit a
        WHERE a.site=p.site AND a.subject=p.subject AND a.operation='Policy saved')
    AND NOT EXISTS (SELECT 1 FROM audit a
        WHERE a.site=p.site AND a.subject=p.subject AND a.operation='Policy published')
