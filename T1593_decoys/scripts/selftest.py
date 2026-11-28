"""Offline check of the grading logic: replay synthetic traffic, then grade it.

No network, no server. It writes logs/selftest_events.jsonl and grades that file,
so you can see what touch, probe and use look like before planting anything.

The synthetic events are written in the shape the server now records: client
addresses already truncated to a network, and X-Forwarded-For reduced to the
rightmost element. One scanner deliberately sends a forged left-hand chain, so a
grader that trusted the leftmost element would scatter it across fabricated /24s.
"""
import datetime, ipaddress, json, random, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import LOGS, load_plan, log

SCANNER_PATHS = ["/wp-login.php", "/.env", "/phpmyadmin/", "/.git/config", "/vendor/phpunit",
                 "/actuator/health", "/cgi-bin/luci", "/solr/admin/info/system"]
SCANNER_UAS = ["Mozilla/5.0 (compatible; CensysInspect/1.1)", "python-requests/2.31.0",
               "Mozilla/5.0 zgrab/0.x", "Go-http-client/1.1"]


def net24(ip):
    return str(ipaddress.ip_network(f"{ip}/24", strict=False))


def main():
    plan = load_plan()
    a = plan["advertised"]
    users = a.get("decoy_users") or {"web": a.get("decoy_user", "")}
    rng = random.Random(11)
    t0 = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=48)
    rows = []

    def ev(mins, ip, path, method="GET", ua="Mozilla/5.0", fwd="", **kw):
        rows.append(dict(ts=(t0 + datetime.timedelta(minutes=mins)).isoformat(timespec="milliseconds"),
                         client_net=net24(ip), method=method, path=path, query={},
                         host=plan["decoys"][0]["value"], user_agent=ua, referer="",
                         api_key_header=kw.pop("api_key", ""),
                         forwarded_for_net=net24(fwd) if fwd else "",
                         body_bytes=0, **kw))

    # untargeted scanning: many touches and probes from a few networks
    for i in range(300):
        ip = f"45.{rng.randrange(1,255)}.{rng.randrange(1,255)}.{rng.randrange(1,255)}"
        ev(rng.uniform(1, 2880), ip, rng.choice(SCANNER_PATHS + ["/", "/robots.txt"]),
           ua=rng.choice(SCANNER_UAS))
    # one scanner behind our proxy, forging the left of the chain. Only the rightmost
    # element - the hop the proxy saw - is kept, so all of these land in one campaign.
    for i in range(40):
        ev(rng.uniform(1, 2880), "198.51.100.40", rng.choice(SCANNER_PATHS),
           ua="python-requests/2.31.0", fwd="198.51.100.40")
    # a crawler that reads robots.txt then the admin page
    ev(120, "66.249.66.1", "/robots.txt", ua="Googlebot/2.1")
    ev(121, "66.249.66.1", a["admin_path"], ua="Googlebot/2.1")
    # a credential-stuffing bot guessing a generic service account: a PROBE, not a use
    ev(200, "91.240.118.5", a["admin_path"], method="POST", ua="Go-http-client/1.1",
       form_username="svc_backup", form_password_sha256="y" * 64,
       decoy_user_channel="", decoy_credential_used=False, decoy_username_used=False)
    # a secret scanner acting on the planted key
    ev(35, "140.82.115.9", a["api_path"], ua="GitHub-Secret-Scanner", api_key=a["api_key"])
    # something that read our page and fetched the advertised path: a real use
    ev(900, "203.0.113.77", a["vuln_path"], ua="curl/8.4.0")
    # something that tried a planted decoy account: a real use, naming the channel
    ev(905, "203.0.113.77", a["admin_path"], method="POST", ua="curl/8.4.0",
       form_username=users.get("web", ""), form_password_sha256="x" * 64,
       decoy_user_channel="web", decoy_credential_used=True, decoy_username_used=True)

    rows.sort(key=lambda r: r["ts"])
    LOGS.mkdir(parents=True, exist_ok=True)
    out = LOGS / "selftest_events.jsonl"
    with out.open("w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    log(f"wrote {out} ({len(rows)} synthetic events)")
    pub = [d["channel"] for d in plan["decoys"] if d["published_at"]]
    if not pub:
        log("note: no channel is recorded as published, so there is no exposure window and")
        log("      no per-day rate. To see the rates, record a publication first, e.g.")
        log("        python3 scripts/01_record_publication.py --channel web --at "
            + (t0.isoformat(timespec='seconds')))
    log("now run:")
    log("  python3 scripts/02_grade_events.py --log logs/selftest_events.jsonl "
        "--out results/graded_selftest.json "
        "--events-out results/graded_selftest_events.jsonl")
    log("  python3 scripts/03_bundle_results.py --graded results/graded_selftest.json")


if __name__ == "__main__":
    main()
