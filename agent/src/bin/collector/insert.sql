WITH rows AS (
    SELECT * FROM unnest($1::text[], $2::text[], $3::float8[], $4::text[], $5::text[],
        $6::text[], $7::smallint[], $8::text[], $9::text[], $10::bigint[], $11::inet[], $12::jsonb[], $13::text[], $14::text[], $15::jsonb[], $16::bigint[], $17::text[],
        $18::bigint[], $19::text[], $20::text[], $21::smallint[])
        AS r(site,id,at,client,method,route,status,action,reason,ms,peer,crs,rule_id,bot_source,risk,sent,country,revision,generation,engine,endpoint)
), events AS (
    INSERT INTO traffic(site,request_id,at,client,method,route,status,action,reason,ms,crs,rule_id,bot_source,risk,sent,country,revision,generation,engine,endpoint)
    SELECT site,id,to_timestamp(at),client,method,route,status,action,reason,ms,crs,rule_id,bot_source,risk,sent,country,revision,generation,engine,endpoint FROM rows
    ON CONFLICT DO NOTHING RETURNING 1
), clients AS (
    INSERT INTO recent_clients(site,client,address,seen)
    SELECT DISTINCT ON (site,client) site,client,peer,to_timestamp(at)
    FROM rows WHERE peer IS NOT NULL ORDER BY site,client,at DESC
    ON CONFLICT(site,client) DO UPDATE SET seen=greatest(recent_clients.seen,excluded.seen),
        address=CASE WHEN excluded.seen>=recent_clients.seen THEN excluded.address ELSE recent_clients.address END
)
SELECT count(*) FROM events
