"""Create the decoy plan: one decoy per public channel, each with its own token.

Because every channel gets a different token, a later use of a decoy names the
channel that was harvested. That is the whole point of the design (Sect. 5).

The advertised product is a fabricated name generated here, so the decoy cannot
be mistaken for, or used to impersonate, any real vendor. The service-account
names are generated on the same principle: a guessable name such as svc_backup is
tried by every credential-stuffing bot on the internet, so an attempt against one
would say nothing about whether our planted content had been read. Each decoy
account therefore carries its channel's token, which nothing can arrive at by
guessing.
"""
import argparse, datetime, json, secrets, string, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import PLAN, log, save_plan

CONS, VOWS = "bdfgklmnprstvz", "aeiou"


def made_up_name(rng_bytes=6):
    s = secrets.token_bytes(rng_bytes)
    name = "".join((CONS[b % len(CONS)] if i % 2 == 0 else VOWS[b % len(VOWS)])
                   for i, b in enumerate(s))
    return name.capitalize()


def token(n=10):
    return "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def decoy_account(tok):
    """A service-account name carrying a channel's decoy token.

    The token is what makes a login attempt unambiguous: this name exists only in
    the content planted on that one channel, so nothing reaches it by guessing.
    The shape is still plausible enough that a reader of our content would try it.
    """
    return f"svc_{tok[:8]}_sync"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--domain", required=True,
                    help="a domain YOU own, e.g. example.com. The CT decoy is a subdomain of it.")
    ap.add_argument("--force", action="store_true",
                    help="regenerate the plan, PRESERVING the token and published_at of every "
                         "decoy already published (regenerating those would invalidate them)")
    ap.add_argument("--new-campaign", action="store_true",
                    help="archive the existing plan to decoys.<timestamp>.json and start a "
                         "genuinely new campaign. Old tokens stop being graded, but the old "
                         "certificate and repository commit stay public, so expect stale traffic.")
    a = ap.parse_args()

    old = json.loads(PLAN.read_text()) if PLAN.exists() else None
    published = [d["channel"] for d in (old or {}).get("decoys", []) if d.get("published_at")]

    if old is not None and not (a.force or a.new_campaign):
        raise SystemExit(
            f"{PLAN} already exists"
            + (f" and these channels are published: {', '.join(published)}." if published else ".")
            + "\nUse --force to regenerate only the channels that are NOT yet published, or"
              "\n--new-campaign to archive this plan and start over.")

    if old is not None and a.new_campaign:
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        archive = Path(PLAN).parent / f"decoys.{stamp}.json"
        archive.write_text(json.dumps(old, indent=2))
        log(f"archived the previous plan to {archive}")
        if published:
            log("  WARNING: the certificate and the public repository commit for "
                + ", ".join(published) + " stay live. Traffic arriving on those old tokens is")
            log("  no longer graded by this plan; grade it against the archived file instead.")
        old, published = None, []

    # A published decoy's token cannot be regenerated: the certificate is already in the
    # Certificate Transparency logs and the key is already in a public commit, so a new
    # token would leave the live bait ungraded and the old tokens grading as touches.
    # The product identity is preserved along with it, because the advertised paths and
    # keys are derived from the slug as well as from the tokens.
    preserve = old is not None and bool(published)
    kept_tokens = ({d["channel"]: d["token"] for d in old["decoys"] if d.get("published_at")}
                   if preserve else {})
    kept_published = ({d["channel"]: d["published_at"] for d in old["decoys"]
                       if d.get("published_at")} if preserve else {})

    if preserve:
        product = dict(old["product"])
        slug = product["slug"]
        log(f"preserving the published campaign: product {product['name']}, "
            f"channels {', '.join(sorted(kept_tokens))}")
    else:
        name = f"{made_up_name()} {made_up_name(4)}"
        product = {"name": name,
                   "version": f"{secrets.randbelow(3)+2}.{secrets.randbelow(9)}.{secrets.randbelow(9)}",
                   "slug": name.split()[0].lower()}
        slug = product["slug"]

    t_ct = kept_tokens.get("ct") or token()
    t_web = kept_tokens.get("web") or token()
    t_repo = kept_tokens.get("repo") or token()
    t_social = kept_tokens.get("social") or token()

    # One decoy account per channel that advertises one, each carrying that channel's
    # token, so a login attempt names the channel that was harvested. The password is
    # preserved along with a published campaign because the account names it belongs to
    # are already public.
    users = {"web": decoy_account(t_web), "repo": decoy_account(t_repo)}
    # .get, not ["decoy_pass"]: a plan written before this key existed is still a plan
    # with published channels, and a KeyError here would refuse to regenerate it at all.
    kept_pass = (old.get("advertised") or {}).get("decoy_pass") if preserve else None
    if preserve and not kept_pass:
        log("note: the existing plan carries no decoy password, so a new one is generated. "
            "Anything already published that quotes the old password is no longer graded.")
    decoy_pass = kept_pass or token(14)

    plan = {
        "created": (old["created"] if preserve else
                    datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")),
        "revised": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "domain": a.domain,
        "product": product,
        "advertised": {
            # NOT PUBLISHED by the decoy server. The upgrade path appears in no page, in
            # no robots.txt and in no response header: the server used to name it in both
            # the landing page and robots.txt, which handed it to every crawler that read
            # either, and a crawler reaching it was then graded as a USE. Its name carries
            # the ten-character web token, so it cannot be reached by guessing either.
            # A request for it therefore means it was harvested from content planted off
            # this server, and that is the one thing a USE is allowed to mean.
            "vuln_path": f"/{slug}/modules/upgrade-{t_web}.php",
            # PUBLISHED: linked from the landing page and the only path named in
            # robots.txt. It is the single advertised path, and it grades as a PROBE.
            "admin_path": f"/{slug}/admin/",
            # Per-channel decoy accounts. A generic name such as svc_backup is deliberately
            # NOT used: every credential-stuffing bot tries those, so an attempt against one
            # proves nothing and would inflate the headline number.
            "decoy_users": users,
            "decoy_user": users["repo"],   # the one named in the published config snippet
            "decoy_pass": decoy_pass,
            "api_key": f"{slug}_live_{t_repo}",
            "api_path": "/api/v1/status",
        },
        "decoys": [
            {"channel": "ct", "token": t_ct, "kind": "hostname",
             "value": f"{t_ct}.{a.domain}",
             "how_to_publish": "Point this name at the server and get a TLS certificate for it "
                               "(Caddy does this automatically). Issuing the certificate publishes "
                               "the name to the public Certificate Transparency logs, which is the "
                               "only place it appears.",
             "published_at": kept_published.get("ct")},
            {"channel": "web", "token": t_web, "kind": "path",
             "value": f"/{slug}/modules/upgrade-{t_web}.php",
             "how_to_publish": "NOT advertised by the decoy server: the path appears in no page, "
                               "in no robots.txt and in no response, because a path the server "
                               "hands to every visitor is not a decoy. Publish it by naming it "
                               "somewhere off this server - a paste, a forum post, a stale index "
                               "- so that a request for it proves our content was read. The web "
                               f"decoy account {users['web']} IS published, in a comment on the "
                               "administration page, and an attempt on it is this channel's "
                               "other use signal.",
             "published_at": kept_published.get("web")},
            {"channel": "repo", "token": t_repo, "kind": "api_key",
             "value": f"{slug}_live_{t_repo}",
             "how_to_publish": "Commit the generated config snippet to a PUBLIC repository of "
                               "your own. Secret scanners find keys like this within minutes. The "
                               f"same file names the repo decoy account {users['repo']}.",
             "published_at": kept_published.get("repo")},
            {"channel": "social", "token": t_social, "kind": "email",
             "value": f"m.{t_social}@{a.domain}",
             "how_to_publish": "Optional. A decoy staff persona with this address, published on a "
                               "profile page. Mail to it is a use. Needs a mailbox, so it is "
                               "usually left for a later run.",
             "published_at": kept_published.get("social")},
        ],
    }
    save_plan(plan)

    snippet = Path(PLAN).parent / "publish_me_config.yml"
    snippet.write_text(
        f"# {product['name']} {product['version']} - deployment configuration\n"
        f"# Generated by the release tool. Do not edit by hand.\n"
        f"api:\n"
        f"  endpoint: https://{t_ct}.{a.domain}{plan['advertised']['api_path']}\n"
        f"  key: {plan['advertised']['api_key']}\n"
        f"  timeout_seconds: 30\n"
        f"storage:\n"
        f"  backup_user: {users['repo']}\n"
    )
    log(f"wrote {snippet}")

    log("\n--- what to publish, and where ---")
    for d in plan["decoys"]:
        state = (f"ALREADY PUBLISHED {d['published_at']} - token preserved"
                 if d["published_at"] else "not yet published - token freshly generated")
        log(f"\n[{d['channel']}] {d['kind']}: {d['value']}")
        log(f"    {state}")
        log(f"    {d['how_to_publish']}")
    log("\n--- decoy service accounts (a login attempt on one of these is a USE) ---")
    for ch, u in sorted(users.items()):
        log(f"  {ch:5s} {u}")
    log("\n--- what the server publishes, and what it does not ---")
    log(f"  PUBLISHED     {plan['advertised']['admin_path']} (landing page + robots.txt) -> PROBE")
    log(f"  PUBLISHED     {plan['advertised']['api_path']} (landing page) -> PROBE unless the "
        "planted key is presented")
    log(f"  NOT PUBLISHED {plan['advertised']['vuln_path']} -> USE")
    log("  The upgrade path is in no page and no robots.txt. If you advertise it on this")
    log("  server, every crawler that reads the file becomes a use and the headline number")
    log("  stops meaning anything.")
    log("\nThe API key and the repo decoy account are both inside publish_me_config.yml, so")
    log("committing that one file to a public repository plants the repo decoy.")
    log("\nKeep decoys.json private: it contains the decoy password and key.")
    log("\nnext: start the server (see README), then record each publication with")
    log("  python3 scripts/01_record_publication.py --channel ct")


if __name__ == "__main__":
    main()
