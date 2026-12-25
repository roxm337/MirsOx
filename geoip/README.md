# Local country and ASN data

Only install databases you are authorized to use. The repository excludes MMDB files from version control. Docker mounts this directory read-only for bootstrap, the agent and the collector. The collector opens only the country database to label new denied requests.

| Filename | Compatible database | Rule field |
| --- | --- | --- |
| `country.mmdb` | DBIP-Country-Lite, GeoIP2-Country or GeoLite2-Country | `country` (two uppercase letters) |
| `asn.mmdb` | DBIP-ASN-Lite or GeoLite2-ASN | `asn` (positive integer) |

See the [MaxMind database guide](https://dev.maxmind.com/geoip/docs/databases/) for database access and updates. Either file is optional. The agent reads installed files into memory at startup. Recreate the services after installing or replacing a file. Verify the detected databases under **System health**. No external IP lookup is performed.

Remove active conditions that reference a database before removing its file. Startup rejects incompatible database types or policies requiring a missing file. Unknown addresses do not match database conditions. Reinstall the database before restoring a revision that requires it.

## DB-IP Lite updates

[IP Geolocation by DB-IP](https://db-ip.com/) · [Country Lite downloads](https://db-ip.com/db/download/ip-to-country-lite) · [ASN Lite downloads](https://db-ip.com/db/download/ip-to-asn-lite) · [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The console displays attribution when this database is active. Preserve attribution when sharing results. The Lite edition has limited coverage and accuracy.

The original DB-IP Lite files installed locally are unmodified. Their decompressed SHA-256 checksums are listed below. The active versions may be newer. Check the agent's loaded build dates in **System health** or the authenticated `GET /v1/databases` response.

| December 2026 release | SHA-256 |
| --- | --- |
| [Country](https://download.db-ip.com/free/dbip-country-lite-2026-12.mmdb.gz) | `83d74f5ddede7aa8a842e4025318f5428e06db969593a9210b92c80b17c09c1d` |
| [ASN](https://download.db-ip.com/free/dbip-asn-lite-2026-12.mmdb.gz) | `c9d3c3f57a9dc394e754094f5ff8d596857066efd4a5a862afe817bc97b98f66` |

When `WAF_FEEDS=1` and `WAF_DBIP_UPDATES=1` (the Compose defaults), the control service checks installed DB-IP Lite versions at startup and every six hours. Only outdated months trigger downloads. The updater uses the publisher's HTTPS release page and fixed download host. It limits download and decompression sizes, verifies the published SHA-1 checksum, checks type, build date and record structure, then atomically replaces the matching file in the private `geo_cache` volume. It never overwrites the original files or updates MaxMind databases.

The agent and collector check for cache replacements every 30 seconds. The agent loads both databases and the collector loads only the country file. Existing requests retain their original snapshot. Failed updates leave the previous database active and log a diagnostic. Set `WAF_DBIP_UPDATES=0` and recreate control to stop future downloads. Valid cached releases remain active. Adding a new database type or changing providers requires recreating bootstrap, control, agent and collector.

## Integration fixtures

For the optional lookup tests, place the MaxMind [test databases](https://github.com/maxmind/MaxMind-DB/tree/main/test-data) `GeoIP2-Country-Test.mmdb` and `GeoLite2-ASN-Test.mmdb` in a separate temporary directory under the filenames in the table. Run `WAF_TEST_MMDB=/path/to/fixtures uv run --frozen python demo/verify_proxy.py`. Never install test fixtures as live data.
