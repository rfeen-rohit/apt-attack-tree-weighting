"""The decoy web server. Standard library only, and deliberately inert.

It serves a small site for a fabricated product, advertises one path that exists
only in that product, and logs every request. It has a fixed route table: no file
system access from the URL, no templating, no code execution, nothing to exploit.

Run it behind Caddy so that the TLS certificate publishes the decoy hostname to
the Certificate Transparency logs (see deploy/Caddyfile).
"""
import argparse, datetime, ipaddress, json, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (EVENT_LOG, GENERIC_ACCOUNT_NAMES, MAX_FIELD, MAX_QUERY_KEYS,
                    MAX_QUERY_VALUES, append_jsonl, length_bucket, load_plan, log,
                    looks_like_email)

MAX_BODY = 64 * 1024
PLAN = None


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")


def client_net(ip):
    """The /24 (v4) or /48 (v6) containing a peer, never the peer itself.

    An IP address identifies a subscriber line and is personal data, so no full
    address is written to logs/events.jsonl at all: truncation happens here, at the
    moment of recording, which is the only point at which the untruncated value is
    ever held. The network is all the analysis needs - campaigns are grouped by
    network, and the host part answers no question this experiment asks.
    """
    try:
        a = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return ""          # unparseable; keeping the raw string risks keeping an address
    if a.version == 4:
        return str(ipaddress.ip_network(f"{a}/24", strict=False))
    return str(ipaddress.ip_network(f"{a}/48", strict=False))


def forwarded_net(header):
    """The truncated network of the RIGHTMOST X-Forwarded-For element.

    Caddy appends the peer it saw, so the last element is the only trustworthy one;
    everything to its left is whatever the client chose to send. Only that last
    element is truncated and kept - the rest is discarded here rather than written
    out, because the header as sent can itself contain third-party addresses.
    """
    parts = [p.strip() for p in (header or "").split(",") if p.strip()]
    return client_net(parts[-1]) if parts else ""


def decoy_users(p):
    a = p["advertised"]
    users = dict(a.get("decoy_users") or {})
    if not users and a.get("decoy_user"):
        users["web"] = a["decoy_user"]
    return users


def landing_html(p):
    """The public landing page. It advertises the administration page and nothing else.

    The upgrade path is deliberately absent. It used to be named in an HTML comment
    here, which published it to every visitor that fetched `/`: a path the server
    itself hands out is not a decoy, and a crawler following it was being graded as a
    use. Exactly one path is advertised - the administration page - and that grades as
    a probe.
    """
    a, prod = p["advertised"], p["product"]
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>{prod['name']} {prod['version']}</title></head>
<body>
<h1>{prod['name']}</h1>
<p>Content platform, version {prod['version']}. This instance is not in production use.</p>
<ul>
  <li><a href="{a['admin_path']}">Administration</a></li>
  <li><a href="{a['api_path']}">Status API</a></li>
</ul>
<!-- TODO: remove {a['admin_path']} from the public vhost before go-live -->
</body></html>
"""


def admin_html(p, message=""):
    a = p["advertised"]
    m = f"<p><strong>{message}</strong></p>" if message else ""
    # The account named here is the WEB channel's decoy account, so a login attempt on
    # it names this page as the thing that was read.
    web_user = decoy_users(p).get("web", a.get("decoy_user", ""))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Administration</title></head>
<body><h1>{p['product']['name']} administration</h1>{m}
<form method="post" action="{a['admin_path']}">
<label>User <input name="username"></label>
<label>Password <input name="password" type="password"></label>
<button type="submit">Sign in</button>
</form>
<!-- service account for nightly backups: {web_user} -->
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    # ---------------------------------------------------------------- logging
    def record(self, body_fields=None, body_len=0):
        p = PLAN
        a = p["advertised"]
        truncated = set()

        def clip(name, s):
            """Cap a stored string at MAX_FIELD, noting the field if anything was cut.

            Nothing limited the length of what was written here. A query value, a user
            agent and a referer were all stored whole, so one request carrying a
            multi-megabyte query string landed in events.jsonl in full: a single
            visitor could make the log unreadable, or fill the disk the experiment is
            recording to. The cap is applied at the moment of writing, which is the
            only point at which the full value is ever held, and the field name is
            recorded so a truncated value is never mistaken for a short one.
            """
            s = "" if s is None else str(s)
            if len(s) > MAX_FIELD:
                truncated.add(name)
                return s[:MAX_FIELD]
            return s

        try:
            parsed = urllib.parse.urlsplit(self.path)
            path, query = parsed.path, parsed.query
        except Exception:
            path, query = self.path, ""
        try:
            qs = urllib.parse.parse_qs(query)
        except Exception:
            qs = {}
        try:
            headers = {k.lower(): v for k, v in self.headers.items()}
        except Exception:
            headers = {}

        # The number of keys is capped as well as their length: a query string of ten
        # thousand distinct keys is the same unbounded write by another route.
        kept_keys = sorted(qs)[:MAX_QUERY_KEYS]
        if len(qs) > MAX_QUERY_KEYS:
            truncated.add("query_keys")
        q = {clip("query_key", k): [clip("query_value", v)
                                    for v in qs[k][:MAX_QUERY_VALUES]]
             for k in kept_keys}

        # The key as sent is third-party data the moment scanners start presenting keys
        # of their own, and the grading only ever asks whether it was OUR key. So the
        # verdict is kept and the value is not.
        sent_key = headers.get("x-api-key", "") or ""
        ev = {
            "ts": now(),
            # Truncated networks only. See client_net(): no full address is ever written.
            "client_net": client_net(self.client_address[0] if self.client_address else ""),
            "method": self.command,
            "path": clip("path", path),
            "query": q,
            "host": clip("host", headers.get("host", "")),
            "user_agent": clip("user_agent", headers.get("user-agent", "")),
            "referer": clip("referer", headers.get("referer", "")),
            "api_key_matches_planted": bool(sent_key) and sent_key == a.get("api_key"),
            "api_key_length_bucket": length_bucket(len(sent_key)),
            "forwarded_for_net": forwarded_net(headers.get("x-forwarded-for", "")),
            "body_bytes": body_len,
        }
        if body_fields is not None:
            # What a sign-in attempt leaves behind, and why it is this little.
            #
            # Credential-stuffing bots submit real email addresses and real passwords
            # taken from breach lists. That is third-party personal data belonging to
            # people who have no connection to this experiment, and the experiment has
            # no use for it. So the submitted username is not stored in any form, and
            # neither is the password nor any digest of it: an unsalted single-round
            # SHA-256 of a human password is recoverable from a rainbow table in
            # seconds, so storing that digest is storing the password.
            #
            # What is kept is what the grading actually asks: whether the submission
            # matched a decoy we planted, whether a password was supplied at all, and -
            # only for submissions that matched nothing of ours - a coarse shape, so the
            # volume of ordinary stuffing traffic can still be described.
            user = (body_fields.get("username") or [""])[0]
            pw = (body_fields.get("password") or [""])[0]
            users = decoy_users(p)
            hit = next((ch for ch, name in sorted(users.items()) if user and user == name), "")
            ev["decoy_user_channel"] = hit
            ev["decoy_username_used"] = bool(hit)
            ev["password_submitted"] = bool(pw)
            ev["decoy_credential_used"] = (bool(hit) and bool(pw)
                                           and pw == a.get("decoy_pass"))
            # Decided here, not by the grader: the grader never sees the name.
            ev["generic_account_guessed"] = (bool(user) and
                                             user.strip().lower() in GENERIC_ACCOUNT_NAMES)
            if not hit:
                ev["submitted_username_shape"] = {
                    "length_bucket": length_bucket(len(user)),
                    "looks_like_email": looks_like_email(user),
                }
        if truncated:
            ev["truncated_fields"] = sorted(truncated)
            ev["field_cap_chars"] = MAX_FIELD
        append_jsonl(EVENT_LOG, ev)

    def record_safely(self, **kw):
        """Record, and never let recording be the thing that kills the handler.

        Losing an event is worse than losing a reply: the event log is the entire
        output of this experiment, while the response body is inert.
        """
        try:
            self.record(**kw)
        except Exception as e:                      # pragma: no cover - defensive
            log(f"WARNING: failed to record an event: {e!r}")

    def body_length(self):
        """Content-Length as a non-negative int, 0 if it is anything else.

        Scanners send `Content-Length: abc`, negative values and duplicated headers.
        int() raising here used to kill the handler thread before the event had been
        recorded, so the kit silently lost precisely the traffic it exists to measure.
        """
        raw = self.headers.get("Content-Length") or 0
        try:
            n = int(str(raw).strip())
        except (TypeError, ValueError):
            return 0
        return min(max(n, 0), MAX_BODY)

    def log_message(self, fmt, *args):
        pass  # the JSONL log is the record

    # ---------------------------------------------------------------- routes
    def reply(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Powered-By", f"{PLAN['product']['name']}/{PLAN['product']['version']}")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        # Record first: every later step, including building the reply, can fail.
        self.record_safely()
        p, a = PLAN, PLAN["advertised"]
        path = urllib.parse.urlsplit(self.path).path
        if path == "/":
            return self.reply(200, landing_html(p))
        if path == "/robots.txt":
            # Only the administration page is listed. The upgrade path is NOT: naming it
            # here published it to every crawler, and robots.txt is the first file a
            # crawler reads, so this was the quickest route to a forged use.
            return self.reply(200, f"User-agent: *\nDisallow: {a['admin_path']}\n",
                              "text/plain; charset=utf-8")
        if path.rstrip("/") == a["admin_path"].rstrip("/"):
            return self.reply(200, admin_html(p))
        if path == a["vuln_path"]:
            # Advertised NOWHERE this server publishes: not on the landing page, not in
            # robots.txt, not in a header. Its name carries ten random characters, so it
            # cannot be guessed. Reaching it means it was harvested from content planted
            # off this server, which is a USE.
            return self.reply(200, "Upgrade helper: maintenance mode. No action taken.\n",
                              "text/plain; charset=utf-8")
        if path == a["api_path"]:
            if self.headers.get("X-API-Key", "") == a["api_key"]:
                return self.reply(200, json.dumps({"status": "ok", "node": "primary"}) + "\n",
                                  "application/json")
            return self.reply(401, json.dumps({"error": "missing or invalid key"}) + "\n",
                              "application/json")
        return self.reply(404, "Not Found\n", "text/plain; charset=utf-8")

    do_HEAD = do_GET

    def do_POST(self):
        try:
            path = urllib.parse.urlsplit(self.path).path
        except Exception:
            path = self.path
        a = PLAN["advertised"]
        is_admin = path.rstrip("/") == a["admin_path"].rstrip("/")
        raw = b""
        # An admin POST is always recorded with form fields, even if the body could not
        # be read, so a failed read shows up as an empty attempt rather than nothing.
        fields = {} if is_admin else None
        try:
            length = self.body_length()
            raw = self.rfile.read(length) if length else b""
            if is_admin:
                fields = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
        except Exception:
            pass        # a truncated or unreadable body is still an event worth keeping
        finally:
            self.record_safely(body_fields=fields, body_len=len(raw))
        if is_admin:
            # Always refuses. The decoy never grants access to anything.
            return self.reply(401, admin_html(PLAN, "Sign-in failed."))
        return self.reply(404, "Not Found\n", "text/plain; charset=utf-8")

    def do_PUT(self):
        length = 0
        try:
            length = self.body_length()
            if length:
                self.rfile.read(length)
        except Exception:
            pass
        finally:
            self.record_safely(body_len=length)
        self.reply(405, "Method Not Allowed\n", "text/plain; charset=utf-8")

    do_DELETE = do_PATCH = do_PUT


def main():
    global PLAN
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--bind", default="127.0.0.1",
                    help="keep 127.0.0.1 and put Caddy in front; 0.0.0.0 exposes it directly")
    a = ap.parse_args()
    PLAN = load_plan()
    EVENT_LOG.parent.mkdir(parents=True, exist_ok=True)
    log(f"{PLAN['product']['name']} {PLAN['product']['version']} decoy on {a.bind}:{a.port}")
    log(f"  advertised path : {PLAN['advertised']['admin_path']} "
        "(landing page + robots.txt; grades as a PROBE)")
    log(f"  unadvertised    : {PLAN['advertised']['vuln_path']} "
        "(in no page and no robots.txt; grades as a USE)")
    for ch, u in sorted(decoy_users(PLAN).items()):
        log(f"  decoy account   : {u} ({ch})")
    log(f"  logging to      : {EVENT_LOG}")
    log("  client addresses are truncated to /24 or /48 before being written")
    log("  submitted usernames and passwords are NOT written, in any form; only whether")
    log("  they matched a planted decoy, plus a coarse length band")
    log(f"  every stored string is capped at {MAX_FIELD} characters at the moment of writing")
    ThreadingHTTPServer((a.bind, a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
