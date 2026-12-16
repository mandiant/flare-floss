# Tag database maintenance

Scripts for building and inspecting the tag databases shipped under `floss/tags/data/`.

## Pipeline overview

```
extract_strings.py  →  generate_gp_db.py  →  gp.jsonl.gz
                              ↑
                    (raw PE string JSON)

build_oss_db.py  →  <library>.jsonl.gz   (OSS tag databases)

fetch_vt_hashes.py  →  hash list          (VT feed sampling)

query_string.py     →  lookup GP tags     (debug / inspection)
```

## Global prevalence (GP)

1. **Extract** raw strings from PEs:

   ```console
   $ python scripts/tags/extract_strings.py C:\Windows outdir
   ```

2. **Generate** the global-prevalence database from extracted JSON:

   ```console
   $ python scripts/tags/generate_gp_db.py outdir gp.jsonl.gz --type native
   ```

3. Install the result at `floss/tags/data/gp/gp.jsonl.gz` (and related hash files).

4. **Query** a string against the installed database:

   ```console
   $ python scripts/tags/query_string.py "kernel32.dll"
   ```

## Open-source library (OSS) databases

`build_oss_db.py` automates the [vcpkg & jh technique](../../floss/tags/data/oss/readme.md): install static libraries, extract features with jh, emit gzip-compressed JSONL, and merge with any existing databases in the output directory.

```console
$ python scripts/tags/build_oss_db.py --libraries zlib curl --output-dir floss/tags/data/oss
```

After the merge, the script removes the strings of the deny lists in `floss/tags/data/deny/` and logs a
warning for strings that two or more databases still hold (see the
[readme](../../floss/tags/data/oss/readme.md#deny-lists)). `--add-shared` adds those strings to the deny
lists for review, and `--filter-only` applies the deny lists to the existing databases without a build.

## VirusTotal feed sampling

`fetch_vt_hashes.py` downloads hashes for relevant file types from the VT feed over a time range (requires `virustotal3` and API credentials).

```console
$ python scripts/tags/fetch_vt_hashes.py 202305010000 202305020000
```
