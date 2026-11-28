# T1593 experiment 1: are decoy *uses* rare enough to alert on?

This is the first test of the paper's T1593 design (§5). It answers the feasibility
question the section ends on:

> Are **uses** of a planted decoy — someone acting on a credential, key or path that exists
> only in something we planted — rare enough to alert on directly, unlike **touches**, which
> arrive constantly from bots?

The design plants one decoy per public channel, each carrying its own token, and grades what
happens to it as **touch**, **probe** or **use**. Touches are context; only a use raises an
alert. This run measures those three rates against real internet traffic.

## What it cannot show

It cannot show a targeted actor using a decoy. Days of exposure produce opportunistic
scanners, not APTs. §5 already says so, and the report repeats it. What days of exposure *can*
settle is whether the grading works and whether uses are rare — which is the part the paper
asks an implementation to check.

## Where this runs: you need a small server, not your laptop

Unlike the T1190 experiment, this one **does need a public host**, because the decoy has to be
reachable from the internet and its TLS certificate has to be published to the Certificate
Transparency logs. You need:

- **A domain you own.** A subdomain of it becomes the CT decoy. Never use a name that belongs
  to anyone else.
- **Any cheap VPS or free-tier cloud VM** with a public IP — the smallest tier is plenty. The
  server is a single Python process with no dependencies.
- **Ports 80 and 443 open**, for Caddy to obtain the certificate.
- Optionally a **public GitHub repository of your own** for the planted API key.

Do not run this on your laptop or inside your home network. It is meant to be found.

## Safety and ethics, before you start

- The server is inert by construction: a fixed route table, no file-system access from the
  URL, no code execution, and the login form always refuses. Read `scripts/decoy_server.py`
  and satisfy yourself before deploying it.
- The advertised product name is **generated**, so it cannot be mistaken for a real vendor.
  Do not rename it to a real product, and do not use a real company's branding.
- Submitted passwords are never stored. Only a SHA-256 hash is kept, plus a flag saying
  whether the planted decoy password was the one submitted.
- Client IP addresses are personal data. Keep `logs/` private, do not publish it, and delete
  it when the run is over. Report aggregates, not addresses.
- Do not post decoy links to forums or social sites whose rules forbid it. The CT and
  repository channels need no posting at all.

## Run it

### On the server

```bash
# 1. plan the decoys (one token per channel)
python3 scripts/00_make_decoys.py --domain your-domain.example

# this prints what to publish, and writes:
#   decoys.json             <- keep private, it holds the decoy password and key
#   publish_me_config.yml   <- the file you commit to a PUBLIC repo (repo channel)

# 2. start the server (behind Caddy, see deploy/)
python3 scripts/decoy_server.py --port 8080 --bind 127.0.0.1
#   or install deploy/decoy.service so it survives reboots

# 3. put Caddy in front: edit deploy/Caddyfile, replace DECOY_HOST with the
#    hostname from decoys.json, point DNS at this box, then
sudo caddy run --config deploy/Caddyfile
#    Caddy obtains the certificate, and that publishes the name to the CT logs.

# 4. record each publication AT THE MOMENT it happens
python3 scripts/01_record_publication.py --channel ct   --note "cert issued by Caddy"
python3 scripts/01_record_publication.py --channel web  --note "server live"
python3 scripts/01_record_publication.py --channel repo --note "committed to github.com/you/yourrepo"
```

Then leave it alone for **at least 48 hours**, longer if you can.

### Grading, any time

```bash
python3 scripts/02_grade_events.py
python3 scripts/03_bundle_results.py
```

### Check the grading offline first (no server, no network)

```bash
python3 scripts/00_make_decoys.py --domain example.com
python3 scripts/selftest.py
python3 scripts/02_grade_events.py --log logs/selftest_events.jsonl --out results/graded_selftest.json
python3 scripts/03_bundle_results.py --graded results/graded_selftest.json
rm -f decoys.json publish_me_config.yml logs/selftest_events.jsonl results/*selftest*
```

## How grading works

| Grade | What it means | Examples seen in practice |
|---|---|---|
| **touch** | fetched a decoy name | `GET /`, `GET /robots.txt` from a crawler |
| **probe** | asked for scanner paths, or sent an unsolicited POST/PUT | `GET /.env`, `GET /wp-login.php`, `POST /` |
| **use** | acted on something that exists **only** in our planted content | the advertised upgrade path, the planted API key, the planted credential |

The "use" test is what makes this work. The server advertises one path belonging to a product
that does not exist, named only in our own page source and robots.txt. Nothing on the internet
can request that path by guessing — it has to have read what we planted. The same holds for
the generated API key and the service-account name.

Probes are grouped into **campaigns** by source network (/24 or /48) and requested paths, as
Kondracki et al. do. A campaign whose paths are mostly ordinary scanner paths, or whose user
agent names a known research scanner, is suppressed. A use always alerts, suppressed or not.

## What a correct result looks like

`results/BUNDLE.md` reports counts and per-day rates for each grade, the alerts with the
channel each one names, time from publication to first sighting, and the busiest campaigns.
Expect, over 48 hours on a fresh subdomain:

- **touches**: tens to thousands. CT-following bots arrive within seconds to minutes of the
  certificate being issued. Pletinckx et al. saw probes "just seconds after publishing".
- **probes**: usually more numerous than touches, almost all suppressed as untargeted.
- **uses**: few or none. Zero uses in 48 hours is a perfectly good result — it is evidence for
  exactly the claim the design makes.

**The one result to read carefully**: a use by a *secret scanner*. If you plant the API key in
a public repository, GitHub's own scanner and commercial ones may present that key to the
endpoint within minutes. That is a benign party using a decoy credential, and the design says
"no benign party has reason to authenticate with a credential that exists only in a public
decoy". If those uses dominate, the design needs a named exclusion list for known scanners —
and reporting that is a genuine contribution, not a failure.

## Sending results back

Two files, both small:

- `results/BUNDLE.md`
- `results/graded.json`

Copy them into the project folder on your laptop (`T1593_decoys/results/`) and
say the run is done — I can read them there. **Do not send `logs/events.jsonl`**; it contains
raw client addresses.

## Files

| File | What it is |
|---|---|
| `scripts/00_make_decoys.py` | generates the decoy plan, tokens and the file to commit publicly |
| `scripts/01_record_publication.py` | records when each channel went live |
| `scripts/decoy_server.py` | the decoy web server; stdlib only, fixed routes, inert |
| `scripts/02_grade_events.py` | grades events, groups campaigns, suppresses untargeted probes |
| `scripts/03_bundle_results.py` | writes `results/BUNDLE.md` |
| `scripts/selftest.py` | synthetic traffic, to check the grading offline |
| `deploy/Caddyfile` | TLS in front, which is what publishes the CT decoy |
| `deploy/decoy.service` | systemd unit |
