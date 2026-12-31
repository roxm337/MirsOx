-- A request can match several rules and fields, so the rows overlap.
SELECT row_to_json(r) FROM (
    SELECT (rule->>'id')::integer AS rule,rule->>'category' AS category,route,
        CASE WHEN $3 THEN field END AS field,
        count(DISTINCT seq) FILTER (WHERE action='blocked') AS blocked,
        count(DISTINCT seq) FILTER (WHERE action='observed') AS observed,
        count(DISTINCT client) AS clients,max(at) AS last
    FROM traffic CROSS JOIN LATERAL jsonb_array_elements(crs->'rules') rule
    LEFT JOIN LATERAL jsonb_array_elements_text(rule->'fields') AS f(field) ON true
    WHERE site=$1 AND crs IS NOT NULL AND at>now()-$2::bigint*interval '1 second' AND at<=now()
    GROUP BY 1,2,3,4 ORDER BY count(DISTINCT seq) DESC,1,3,4 LIMIT 50
) r
