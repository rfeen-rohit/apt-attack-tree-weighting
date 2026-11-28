# T1021 experiment 1: what does anchoring login paths cost, and what could it buy?

This is the first test of the paper's T1021 design (§7). Read the honest framing first,
because this is the one design whose benefit **cannot** be measured fairly on public data.

## The problem with testing this one

The design routes a login path to Hopper's rules, instead of the budgeted anomaly score,
when the path starts at the host stage 2 found compromised. To test whether that helps, you
need data in which the origin was discovered by a stage-2 detector. No public dataset has
that: LANL's authentication log contains no web-server origin, and neither does LMDG.

If the evaluator simply injects the anchor and the detector then uses it, the answer is
guaranteed to be "it helps" — the answer was handed over. §12 says the fair test needs an
emulated end-to-end intrusion in which the origin is produced by the stage-2 design itself.

So this kit measures **three separate things**, and labels them honestly:

| Setting | What it measures | Circular? |
|---|---|---|
| **the assumption** | how often server-like hosts start a logon | **no** — uses no attack label at all |
| **wrong origin** | the alert cost of anchoring on a host that was not compromised | **no** |
| **true origin** | the most the anchor could buy | **yes — a ceiling, reported as one** |

The first two are the real contribution of this run. The third bounds the benefit.

## Where it runs

**Your laptop.** Python 3.9+, standard library only, seconds per run on the synthetic log.

The real data is optional. LANL's 2015 authentication log — the one Hopper, Bai et al.,
Euler and Jbeil all use — is about 10 GB compressed, from <https://csr.lanl.gov/data/cyber1/>.
The kit streams it, so a slice is enough.

## Run it

```bash
cd T1021_anchor

# synthetic log: runs immediately, no download
python3 scripts/01_make_auth_data.py --synthetic
python3 scripts/02_run_experiment.py
python3 scripts/03_bundle_results.py
```

With the real data, once you have downloaded `auth.txt.gz` and `redteam.txt`:

```bash
python3 scripts/01_make_auth_data.py --lanl /path/to/auth.txt.gz \
        --lanl-redteam /path/to/redteam.txt --max-events 5000000
python3 scripts/02_run_experiment.py
python3 scripts/03_bundle_results.py
```

**The assumption check is the part worth running on the real data.** It needs no labels, so
even a slice of LANL gives a figure that means something about a real enterprise.

## What the scripts do

| Script | What it does |
|---|---|
| `01_make_auth_data.py` | builds `data/auth.jsonl`, from a generated enterprise log or from LANL |
| `02_run_experiment.py` | measures the assumption, then runs the baseline and both anchored settings |
| `03_bundle_results.py` | writes `results/BUNDLE.md` |

The detector is a stand-in for Hopper: it ranks each logon on whether the user has used that
edge before, whether they have reached that destination before, and whether the origin is a
host that normally only receives logons. The top of each day's ranking, up to the budget
(nine a day, as Hopper reports), raises an alert. Anchored paths skip the ranking and go to
rules, alerting only when the destination then does something — approximated by the
destination appearing as the source of a later logon, since no process events are present.

Server-like hosts are identified **by behaviour**, not by name: a host that receives many
logons and starts few. That way the same rule works on LANL, where names carry no meaning.

## Inputs and outputs

**Input:** none for the synthetic run. Optionally LANL's `auth.txt.gz` and `redteam.txt`.

**Output:**

- `data/auth.jsonl`, `data/auth_meta.json`
- `results/experiment.json`
- `results/BUNDLE.md` — the report to send back

## What a correct result looks like

```
assumption check: N server-like hosts initiate M logons (x.xx% of all, y/day)

  baseline (budget only)        9.00/day   red team 3/8   stealthy 0/4
  anchored at the true origin   9.33/day   red team 6/8   stealthy 2/4   [CEILING]
  anchored at a wrong origin    9.02/day   red team recall 0.375
```

Four things to check:

1. **The assumption check should show a small share.** Server-initiated logons in the low
   single-digit percent means the anchor rule is cheap. If it is 20% of traffic, the design
   has a problem, and finding that out is worth more than any detection number here.
2. **The baseline should catch few or no stealthy paths.** That is the Hopper failure this
   design exists to address. If the baseline catches them all, the scorer is too generous and
   there is nothing to improve.
3. **The true-origin row should add very few alerts per day.** A large jump means the
   "destination then does something" filter is not working.
4. **The wrong-origin row should change detection by nothing** while costing almost no alerts.
   If a wrong anchor improves detection, something is leaking.

## Sending results back

`results/BUNDLE.md` and `results/experiment.json`. Leave them in the folder and tell me the run
is done. If you ran LANL, say how many events you streamed.

## Limits, which the report repeats

- On the synthetic log every number describes the model, not an enterprise. Only the shape of
  the argument transfers; the assumption check is the part to re-run on LANL.
- The scorer is not Hopper. Hopper's data is private and its causal inference is richer.
- LANL's red-team labels do not mark which paths were stealthy, so that split exists only on
  the synthetic data.
- The real test remains the emulated intrusion described in §12.
