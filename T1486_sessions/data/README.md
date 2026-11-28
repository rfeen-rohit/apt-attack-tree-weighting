# T1486 data

`python3 scripts/ransmap.py --build` writes two files here from the RanSMAP write traces:

- `entropy_profiles.json`, the entropy distributions fitted per application class, which the
  default payload model (`--payload-model ransmap`) reads
- `mix_histograms.json.gz`, a cache of per-run entropy histograms of the mix runs

Both are processed copies of RanSMAP, which is released under CC BY-ND 4.0, so they are not
shipped. Fetch the traces with `./fetch_data.sh ransmap` from the repository root first.
