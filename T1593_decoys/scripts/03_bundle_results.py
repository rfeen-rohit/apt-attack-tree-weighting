"""Write results/BUNDLE.md: one file reporting the decoy run."""
import argparse, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import RESULTS, load_plan, log


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--graded", default=str(RESULTS / "graded.json"))
    a = ap.parse_args()
    p = Path(a.graded)
    if not p.exists():
        raise SystemExit(f"{p} not found - run 02_grade_events.py first")
    R = json.loads(p.read_text())
    plan = load_plan()

    L = ["# T1593 decoy run - results\n",
         "Question: are **uses** of a planted decoy rare enough to alert on directly, while",
         "**touches** are not? (Sect. 5 feasibility note.)\n",
         "Grading: a *touch* fetches a decoy name; a *probe* asks for scanner paths or sends an",
         "unsolicited POST; a *use* acts on something that exists only in our planted content -",
         "the advertised upgrade path, the planted credential, or the planted API key.\n"]

    L.append("## Observation\n")
    L.append(f"- exposure window: {R.get('exposure_hours')} hours "
             f"({R.get('exposure_start') or 'nothing published yet'} to {R.get('exposure_until')})")
    L.append(f"- traffic actually observed spans {R.get('observed_span_hours')} hours, "
             f"{R['n_events']} requests ({R.get('n_events_in_exposure_window')} inside the window)")
    L.append("- per-day rates below are over the **exposure** window, not the observed span:")
    L.append("  a rate over the observed span is inflated by the dead time between publishing a")
    L.append("  decoy and the first thing arriving, which is one of the intervals being measured.")
    L.append(f"- sources: {R['unique_clients']} client networks in {R['unique_campaigns']} campaigns")
    L.append(f"- decoy domain: `{plan['domain']}`, fabricated product `{plan['product']['name']}`\n")

    L.append("## Grades\n")
    L.append("| grade | count | per day of exposure |")
    L.append("|---|---|---|")
    c = R["counts"]
    L.append(f"| touch | {c.get('touch',0)} | {R.get('touches_per_day','-')} |")
    L.append(f"| probe | {c.get('probe',0)} | - |")
    L.append(f"| use (alerts) | {c.get('use',0)} | {R.get('alerts_per_day','-')} |")
    L.append("")
    L.append(f"Probes suppressed as untargeted scanning: {R['suppressed_probes']} "
             f"from {R['suppressed_campaigns']} campaigns.\n")

    L.append("## The answer to the feasibility question\n")
    apd = R.get("alerts_per_day")
    tpd = R.get("touches_per_day")
    if apd is None:
        L.append(f"Not enough observation time to give a rate yet"
                 f"{' - ' + R['rate_note'] if R.get('rate_note') else ''}.\n")
    elif apd == 0:
        L.append(f"**No uses in {R.get('exposure_hours')} hours of exposure**, against {tpd} "
                 f"touches per day.")
        L.append("Touches alone would be unusable as an alert; uses so far cost nothing. A longer")
        L.append("run is needed before claiming a rate.\n")
    else:
        L.append(f"**{apd} alerts per day**, against {tpd} touches per day - a ratio of about")
        L.append(f"1 to {round(tpd/apd) if apd else '-'}. Whether that is low enough to alert on")
        L.append("without a daily budget is the judgement the paper asks for.\n")

    L.append("## Alerts\n")
    if not R["alerts"]:
        L.append("None.\n")
    else:
        L.append("| time | channel | why | client | known scanner? | user agent |")
        L.append("|---|---|---|---|---|---|")
        for al in R["alerts"][:50]:
            L.append(f"| {al['ts']} | {al['channel']} | {al['reason']} | `{al['client']}` | "
                     f"{'yes' if al['campaign_looks_like_known_scanner'] else 'no'} | "
                     f"{al['user_agent'][:60]} |")
        L.append("")
        L.append("**Read the 'known scanner' column carefully.** A use by a secret scanner is a")
        L.append("benign party acting on a decoy credential. If those dominate, the design's claim")
        L.append("that no benign party authenticates with a decoy needs a named exclusion list,")
        L.append("and that is a finding worth reporting.\n")

    L.append("## Time from publication to first sighting\n")
    L.append("| channel | published | exposure (h) | first touch (min) | first probe (min) | first use (min) |")
    L.append("|---|---|---|---|---|---|")
    for ch, t in R["timing_by_channel"].items():
        L.append(f"| {ch} | {t['published_at'] or 'not published'} | "
                 f"{t.get('exposure_hours','-')} | "
                 f"{t.get('minutes_to_first_touch','-')} | {t.get('minutes_to_first_probe','-')} | "
                 f"{t.get('minutes_to_first_use','-')} |")
    L.append("")

    L.append("## Busiest campaigns\n")
    L.append(f"The table below is the busiest {R.get('campaigns_truncated_to', 60)} of "
             f"{R.get('campaigns_total', R['unique_campaigns'])} campaigns. Every graded event,")
    L.append(f"with its campaign and suppression decision, is in "
             f"`{R.get('graded_events_file', 'results/graded_events.jsonl')}`, so the campaign and")
    L.append("suppression counts can be audited without re-running an exposure.\n")
    L.append("| network | requests | unique paths | scanner-path share | suppressed | top user agent |")
    L.append("|---|---|---|---|---|---|")
    for net, cc in list(R["campaigns"].items())[:15]:
        L.append(f"| `{net}` | {cc['requests']} | {cc['unique_paths']} | {cc['scan_path_share']} | "
                 f"{'yes' if cc['suppressed'] else 'no'} | {cc['top_user_agent'][:50]} |")
    L.append("")

    L.append("## Limits of this run\n")
    L.append("- The traffic is opportunistic. Nothing here shows a targeted actor using a decoy,")
    L.append("  which is what the design is ultimately for, and the paper says so (Sect. 5).")
    L.append("- Only the channels marked published above were actually planted.")
    L.append("- Client addresses are personal data, so none is kept: the server truncates every")
    L.append("  peer to a /24 (IPv4) or /48 (IPv6) before writing it, and a \"client\" in this")
    L.append("  report is therefore a network. Keep `logs/` private and delete it when done.")
    L.append("- Only the rightmost `X-Forwarded-For` element is used, because Caddy appends the")
    L.append("  hop it saw and anything to the left of it is supplied by the client.\n")

    out = RESULTS / "BUNDLE.md"
    out.write_text("\n".join(L))
    log(f"wrote {out}")
    log("Send back results/BUNDLE.md and results/graded.json.")


if __name__ == "__main__":
    main()
