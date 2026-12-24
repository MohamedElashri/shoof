# Offline geography data

IP geolocation by [DB-IP](https://db-ip.com/). Shoof includes the December
2026 [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite)
database under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
The two compressed indexes contain the original ranges and country codes.
Country estimates can be incomplete, inaccurate or outdated.

Map outlines are derived from [Natural Earth](https://www.naturalearthdata.com/),
public domain, Admin 0 countries at 1:110m, version 5.1.1. Shoof rounds the
outer rings to hundredths of a degree and omits holes and most metadata.
Small territories may lack an outline.

## Rebuilding the bundled indexes

Download [the compressed CSV](https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz)
and [the GeoJSON](https://raw.githubusercontent.com/nvkelso/natural-earth-vector/v5.1.1/geojson/ne_110m_admin_0_countries.geojson).
From this directory run `python3 prepare.py dbip-country-lite-2026-12.csv.gz ne_110m_admin_0_countries.geojson`.
The script verifies the input SHA-256 digests and checks for gaps and overlaps.
To update, verify the publisher's new release, then update the digest,
date, attribution, source link and map caption together. Normal builds
and map lookups need no downloads.
