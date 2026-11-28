# Source appraisal: paper selection (rounds 1–5)

> **Round 5 (28 Sep 2026): Kwon 2026 read; it becomes core for T1190 and Hannousse et al. moves to supporting.**
> Kwon, J., *Rethinking Input Construction for Webshell Detection: A Controlled Study of Tokenization, Chunking, and Feature Fusion*, IEEE Access **14**, 125340–125359 (2026), doi:10.1109/ACCESS.2026.3722619. Open access; read from `Core/1. Webshell (T1190)/`.
> - **What it does.** Isolates three input-construction axes (subword tokenisation, chunking, rule-derived feature fusion) over ~152,000 files (127,270 benign / 24,670 webshell) in eight server-side languages, with a **repository-aware, source-disjoint** train/validation/held-out split and **N = 5** runs with fixed seeds. Held-out set: 10,544 files (2,636 webshell / 7,908 benign) from repositories disjoint from training.
> - **Findings.** Byte-level BPE raises held-out F1 from 0.9592±0.0056 to 0.9743±0.0019 (p = 0.002), and by 0.0177 on the obfuscated subset, recovering the **38.5%** of obfuscated-webshell tokens that whitespace segmentation discards as out-of-vocabulary. **Pattern-centred chunking is F1-neutral**: it shifts the precision–recall operating point rather than improving separability. Rule-derived fusion helps selectively, concentrated in ASP (+0.0236) and ASPX (+0.0260), the low-resource languages. FP = 22 of 7,908 benign held-out files at the F1-optimal threshold. Code, the trained tokeniser, the seeds (42, 123, 256, 789, 1024) and the scripts are at github.com/juhumkwon/webshell-inputconstruction; malicious samples come via a collection script, not redistributed (licensing).
> - **QA:** QA1 ✓, QA2 ✓ (7,908 benign held-out, per-language benign controls), QA3 ✓ (web-root source files only), QA4 ✓✓ (corpus source and size, class composition, split, seeds, per-language breakdown, leave-one-group-out ablation). The strongest QA4 of any T1190 work read.
> - **Why it replaces Hannousse et al. (complementarity rule).** Same design element — multi-language input representation plus control for duplicate-inflated accuracy — with a far stronger evaluation. Hannousse et al. remain supporting and are still cited for >98.27% accuracy across four languages, the near-duplicate finding, and source-code features beating opcode for PHP (the tension the design keeps both representations for). Kwon runs no opcode arm, so it does not settle that tension.
> - **Effect on the design (§6).** Three changes. (1) Non-PHP files are tokenised with byte-level BPE as in Kwon, reusing its tokeniser and vocabulary of 12,000; corpora are split by source repository. (2) The max-plus-mean rule is now stated as an **operating-point control**, not a separability gain, and both thresholds are calibrated on held-out sources, because Kwon's F1-optimal threshold rose from ≈0.38 (validation) to 0.806±0.040 (independent sources). (3) The proposition to test becomes: does mean-or-max recover Wang et al.'s dilution misses at a false-positive rate no worse than Kwon's max-only aggregation?
> - **Kwon states the limitation the design takes up.** Its file-level score is `ŷ_file = max(ŷ_chunk)`, and it says that "the maximum-score aggregation strategy used in this study may not generalize to all deployment scenarios". Together with Wang et al.'s mean pooling, that makes mean-vs-max at file level an open question neither core work answers.
> - **It also supports the paper's own thesis.** Kwon reports that gains its own earlier version had shown under same-distribution validation disappeared under the leakage-controlled protocol. That is a second field, after lateral movement (Larroche; Bouček & Husák), where fairer evaluation lowers published figures. Cited in §10 (F4).
> - **Also scoped out by Kwon, and therefore ours to propose:** filters for benign code that structurally resembles a web shell (tutorial samples, framework reference implementations). That is what the design's two benign gates are for.
> - **Fetch list now closed** for anything that could change a core work.

> **Round 4 (28 Sep 2026, later): LM-Hunter and WinSeal read from the Core folder.**
> - **LM-Hunter stays supporting; Hopper stays core.** Pérez-Gomariz, Cerdán-Cartagena & García, *LM-Hunter*, Computer Networks 262, 111181 (2025), read in the submitted version (`Core/t1021/…-meca.pdf`, SSRN 4807938). Seq2seq (LSTM and Transformer) models rank users' login paths built from event 4624. Evaluated on one real intrusion at a Fortune 500 company (Conti, via Cobalt Strike; 4M events, 100+ servers, 10k+ users; data confidential and unlabelled). The Transformer's top 10 ranked movements were all the actor's (100%), and 48 of the top 50 (96%), checked against the incident responders' report. No recall, no false-positive rate, one incident. Hopper measured detection and false positives over 15 months, so under the complementarity rule LM-Hunter does not displace it. QA1 ✓, QA2 ◐ (precision among top-ranked only), QA3 ✓ (4624 only), QA4 ◐ (tool release announced; data private). Cited in §7 (supporting) and §10 (F3: one intrusion shows lateral movement before ransomware; F4: real incident data are confidential and unlabelled).
> - **WinSeal** checked against the device PDF: 0.7–5 ms window, 9.5% / 15% overhead, dropped-records and sysadmins quotations, append-only remote server, eBPF on stock Linux, code in the eAudit repository. All as cited.
> - **Kondracki** checked against the device PDF (`Core/T1593/sec22-kondracki.pdf`): 4,657 certificates, ten weeks, 1.5M requests from 31,898 IPs, malicious requests from 272 IPs, stated limitations. All as cited.
> - **Still to fetch:** ~~Kwon 2026~~ (retrieved in round 5, now core). Nothing outstanding could change a core work; the rest of the fetch list is optional.

> **Round 3 (28 Sep 2026): structured search and citation audit.** Full records are in `study_audit_workbook.xlsx` (tabs Screening, Full-text appraisal, Citation audit).
> - **Search.** OpenAlex (title+abstract, 2021–2026, computer science) and dblp (titles), run 28 Sep 2026. 2,746 Step-2 records → 1,807 screened → 561 eligible → 58 read in full (41 from the databases, 17 from the exploratory list or reference lists), 18 sought but not retrieved. *(After round 4: 59 read in full, 42 from the databases, 17 not retrieved.)* The databases returned 13 of the 15 core works; Kondracki came from Pletinckx's reference list, Kahlhofer only from the exploratory list.
> - **T1070 core change: WinSeal replaces HardLog.** Mishra & Sekar, *Sealing the Window: Efficient Tamper Protection for Provenance Logs*, IEEE S&P 2026 (doi:10.1109/SP63933.2026.00092). Stock Linux + eBPF, tamper window 0.7–5 ms, 9.5% overhead (15% with tamper detection), remote append-only server; states that dropped records cannot be ruled out and leaves missing records to administrators. QA2 in part (no false-alarm test). HardLog becomes supporting (needs a dedicated audit device).
> - **New supporting works (cited):** Xing et al., *Yesterday Once More* (IMC 2024) – decoy replay by shadowing observers; van Sloun et al., MS-IDS (NDSS 2025) – entropy monitoring can raise execution time by 350%; Berrueta et al. (ESWA 2022) – ransomware detection from mirrored SMB/NFS traffic, FPR 0.004%; Larroche 2026 (arXiv, preprint) – graph LM detectors lose most precision with all benign logons kept; Bouček & Husák (CNSM 2025) – replication, Euler/Pikachu AUC ≈0.62–0.65 on real pivoting data.
> - **New supporting works (not cited):** CanCal (CCS 2024; fails QA2 – benign archivers excluded), Minerva (AsiaCCS 2025), RansomRadar (FSE 2025), SealFSv2 (IJIS 2023), Jungwirth et al. dotfiles (MSR 2023).
> - **Excluded at full text:** HS-Decoy (Appl. Sci. 2021; internal decoys, simulation only), SealFS v1 (superseded), Göbel et al. IFIP 2024 (data hiding, T1564).
> - **Not retrieved – please fetch:** ~~LM-Hunter~~ (retrieved in round 4), Kwon 2026 (IEEE Access; possible Hannousse competitor), *Closing the Gap* benchmark (IEEE Access 2026), WiDeS (TrustCom 2023), Joo et al. (JFS 2023), ISDFS 2023 OSINT profiling.
> - **MITRE Engage IDs corrected:** Lures = EAC0005, Personas = EAC0012, Pocket Litter = EAC0011 (EAC0008 is Burn-In). The paper cites Engage without IDs.
> - **Related work added:** HOLMES (S&P 2019) and RapSheet (S&P 2020), as cross-stage correlation systems the anchors are positioned against.

> **Round 2 (27 Sep 2026, evening), made while writing Sections 5–9:**
> - **T1593:** Kondracki, So & Nikiforakis, *Uninvited Guests* (USENIX Security 2022) is added as a **core** work. It was found through Pletinckx et al.'s reference list, is open access, and supplies the missing threat-detection element: most CT-bot touches are not attacks, and behaviour after the touch separates them. Prinos et al. (Honeyquest for LLMs) moves to **supporting** under the complementarity rule, and it is still cited (as forthcoming). **Please fetch the Kondracki PDF** into `Core/T1593/`: https://www.usenix.org/system/files/sec22-kondracki.pdf
> - **T1070:** the "revert changes" leaf is covered on the second track by ATT&CK analytic AN0113 (v19), not left as a pure shortfall. The Fox-IT 2017 analysis of `eventlogedit` is added as supporting (practitioner) evidence, and it changes the design: record numbers are rewritten, so continuity must be checked against a forwarded copy by content, not by looking for gaps.
> - **T1486:** Davies et al. 2021 and NapierOne are *not yet cited* in the paper, because neither has been read. Fetch them if you want them in.
> - **T1070 candidate:** Horsman (2021), cited by Lee et al., studies data-wiping tools on NTFS and FAT. It could be a QA1-passing NTFS source to replace the pre-2021 Oh et al. analogue. Not yet fetched.
> - **ATT&CK mapping note (T1593):** strictly, CT logs belong to the sibling technique T1596.003 (Search Open Technical Databases: Digital Certificates). The paper now says so. The two CT studies stay core as the only controlled measurements of planted public artifacts: their *method* carries over to T1593's channels, and the implementation should test that transfer. DorkPot (search engines) is the direct T1593.002 analogue, but it predates 2021.
> - **Corrections:** Hannousse et al. report accuracy above 98.27% for all four languages (not a single 98.30% figure).

This is the record of which fetched papers each technique section is built from, which are kept only in a supporting role, and which are dropped. It covers all 42 PDFs in `Research papers/Core/`, plus Kondracki et al. and the Fox-IT analysis read online,, plus the ones that could not be fetched. Written 27 September 2026.

## The decisions that apply to every technique

**Three core works per technique.** Every technique has three core works. These are the works its design is built from and the ones appraised against QA1–QA4. Everything else is *supporting*, declared by role (dataset, method analogue, evidence of a limitation, review), and is never counted. All five techniques reach three core works, so the paper reports no shortfall. For T1070, the "delete logs" leaf is covered by the second track (maintained rules) in addition to the three core works.

Why three:
- Two cannot be synthesised; there is nothing to blend.
- Four or five is achievable for T1021 and T1486, but not for T1593 or T1070.
- A uniform number keeps the sections the same length.

This is stated in §4.6 of `main.tex`.

**Implementability in the prototype kits** is recorded for every core work, but it is not used to exclude literature (§4.6 says why). Ratings:
- **✓✓**: code or data is public, and a student build is realistic.
- **✓**: buildable from the paper's description with open tools.
- **partial**: the principle is buildable, but the paper's own system is not (hardware, kernel or filesystem-specific).
- **✗**: not buildable without special hardware.

**Preprint rule** (now in §4.6):
- An arXiv preprint is admissible if it passes QA1–QA4. It is disclosed as a preprint wherever it is cited.
- A preprint is never the sole basis for any element of a design.
- No preprint is a core work. Honeyquest for LLMs, accepted but not yet published, is supporting and cited as forthcoming.
- This keeps preprints from undermining the paper: if one is later withdrawn or changed, no design element falls with it.

**How each core work serves the RQs:**
- RQ2 (where the knowledge lives, and what limitations it states). Each core work records the search step it came from and states a limitation.
- RQ3 (design and chain). Each core work supplies one element of the design, and the design addresses one of the limitations.
- RQ1 is answered by the instruments, not by these papers.

QA key:
- **QA1** recency (2021+).
- **QA2** tested against benign activity of the same kind.
- **QA3** telemetry a defender can obtain.
- **QA4** evaluation transparency (corpus, composition, split). QA4 is graded: ◐ = partial.

---

## T1593 Search Open Websites/Domains (Reconnaissance)

**Search outcome:** Steps 1 and 2 find no defender-side detector of the technique itself, because the activity happens on third-party sites. ATT&CK's own detection strategy for T1593 points the defender to related stages, especially Initial Access. The knowledge is in deception: artifacts the defender plants in public sources, whose use later reveals the harvest. This is the "planted artifact" case of Step 2.

### Core

| Work | What it contributes | QA1 | QA2 | QA3 | QA4 | Implement | Code/data |
|---|---|---|---|---|---|---|---|
| Pletinckx, Nguyen, Fiebig et al., *Certifiably Vulnerable*, IEEE EuroS&P 2023 | Decoy domains made visible **only** through a public source (Certificate Transparency logs), with a control group that was never published. Published names were probed within seconds; the controls received no traffic (2,700 incoming packets vs 0). The measured proof that public-source harvesting can be observed through planted artifacts. | ✓ | ✓ (control group) | ✓ | ✓ | ✓✓ (a decoy subdomain + certificate + web/DNS logs) | method fully described |
| Kahlhofer, Achleitner, Rass & Mayrhofer, *Honeyquest*, RAID 2024 | Which decoys attackers actually take: code-based questionnaires mixing deceptive, risky and neutral lines. 47 human participants; adding deceptive elements reduced the chance that participants found a true security risk by about 22% on average. Tells the design *what* to plant. | ✓ | ◐ (neutral items as the benign baseline) | ✓ | ✓ | ✓✓ | github.com/dynatrace-oss/honeyquest |
| Kondracki, So & Nikiforakis, *Uninvited Guests: Analyzing the Identity and Behavior of Certificate Transparency Bots*, USENIX Security 2022 (**added in round 2**) | CTPOT: a distributed CT honeypot. 4,657 certificates over ten weeks; 1.5M requests from 31,898 IPs. CT bots overlap <2% with host-scanning bots. Only 272 IPs behaved explicitly maliciously (authentication attempts, unsolicited POSTs, known malicious requests). 105 malicious campaigns were found by clustering requested file paths. The first request came on average 5.9 min after issuance (as early as 12 s). **Stated limitations:** generic content deterred some bots from probing; a limited set of domain categories; a single TLD. | ✓ | ✓ (baseline domain category; benign bots) | ✓ | ✓ | ✓✓ | method fully described |
| *(now supporting)* Prinos, Brush & Denton, *Honeyquest for LLMs: Rethinking Cyber Deception for AI Attackers*, GameSec 2026 (forthcoming, Springer) | The same questionnaire put to 21 LLMs (10,962 responses) against Kahlhofer's human baseline. LLMs fell for traps in 78.5% of answers against 37% for humans, and acted on lines they had themselves flagged as deceptive 73.4% of the time. But deception did not reliably divert them from true risks (found 77.6% of the time). For the design: decoys work as **tripwires** for AI-driven reconnaissance, not as protection. | ✓ | ◐ | ✓ | ✓ | ✓✓ (reuses Honeyquest) | arXiv 2606.21037 |

**Status of Prinos et al.** It is on arXiv (v1 19 Jun 2026, v2 17 Aug 2026). The first author's post says it was accepted as an oral at GameSec-26 (26–28 October 2026, Ann Arbor), with the full paper to appear in Springer's proceedings. That makes it an *accepted, not yet published* paper, not "just a preprint".
- Cite it now as: Prinos, K., Brush, L., Denton, C.: Honeyquest for LLMs: Rethinking Cyber Deception for AI Attackers. In: GameSec 2026. Springer (to appear). arXiv:2606.21037.
- Replace this with the LNCS chapter and DOI once the proceedings are out.
- **Check:** the GameSec 2026 accepted-papers or programme page, in future revisions. I could not find the list published yet.
- The design does not rest on it alone: Kahlhofer et al. give the human-attacker result it extends.
- Disclosure: the authors are from Horizon3.ai, which sells an autonomous pentesting product. Mention it in one clause.

### Supporting

| Work | Role |
|---|---|
| Prinos, Brush & Denton, Honeyquest for LLMs (forthcoming) | Moved from core in round 2: extends Honeyquest to 21 LLMs. Shows decoys work as tripwires for AI-driven reconnaissance. |
| Quinkert, Leonhardt & Holz, *DorkPot*, MADWeb 2019 | Method analogue (pre-2021): honeypots made findable only through search-engine dorks. |
| Meli, McNiece & Reaves, *How Bad Can It Git?*, NDSS 2019 | Measurement: what public code repositories expose, and how quickly leaked secrets are found. Justifies the code-repository decoy channel. |
| Ferguson-Walter et al., USENIX Security 2021 (Tularosa study, 130+ red teamers) | Evidence that decoys and even the *belief* in deception change attacker behaviour. |
| Zhang & Thing, *Three decades of deception techniques*, Computers & Security 106 (2021) | Review; background for honeytokens. |
| MITRE Engage (EAC0005 Lures, EAC0012 Personas) | Maintained vocabulary for the persona decoy (cited in Table 6). Not second track, because Step 2 did supply works. |
| ATT&CK DET0856 / AN1988 (v19.2) | ATT&CK's own analytic: very high false-positive rate, activity outside the defender's view; points to related stages such as Initial Access. |

### Dropped

| Work | Why |
|---|---|
| Rabzelj & Sedlar, *Beyond the Leak*, Sensors 25(12), 2025 | Leaked-credential exploitation (T1589/T1078), not search of open websites. Tangential. |
| Javadpour et al., *A comprehensive survey on cyber deception…*, Computers & Security 140 (2024) | Honeypot-performance survey; redundant with Zhang & Thing for our purpose. |

**Limitation the design must address (revised in round 2):** Kondracki et al. state that generic decoy content deterred bots from probing, and that their domain categories were narrow. The design answers with channel-specific decoys whose content uses elements Honeyquest measured as enticing. The remaining gap, which no source addresses, is targeted versus opportunistic actors. The design answers it by alerting only on a *use* of a decoy (a credential, key or persona address), never on a touch.

**Prototype implementation (✓✓):**
- Publish a decoy subdomain (with a CT-logged certificate), a canary string in a public repository, and a decoy staff persona.
- Log hits at the web server, DNS and mail gateway.
- Emit the decoy identifier as the anchor.

---

## T1190 Exploit Public-Facing Application (via web shells, T1505.003)

**Search outcome:** Step 2, via the artifact (the web shell). This is the strongest literature of the five.

### Core

| Work | What it contributes | QA1 | QA2 | QA3 | QA4 | Implement | Code/data |
|---|---|---|---|---|---|---|---|
| Liu, Zhang, Yu et al., *SmartEagleEye*, Tsinghua Science and Technology 29(3), 2024 | Dynamic gray-box analysis (runtime hooks on the PHP interpreter) plus deep learning. Behaviour-based, so obfuscated shells are caught at execution; reports false positive rates. | ✓ | ✓ | ✓ | ◐ | partial (the static model ✓; the runtime hooks need a PHP extension) | no code release noted |
| Wang, Wang, Yuan & Tian, *Incremental learning research for webshell detection*, J. King Saud Univ. CIS 37:249, 2025 | PHP opcode double-tuples → CodeBERT + FastText, sliding-window attention over long files (99.2% accuracy / 99.1% F1). Incremental learning for new variants. **States the limitation our design uses:** cross-window *average* pooling lets benign template code dilute a few injected lines, so the file is classed as benign. | ✓ | ✓ | ✓ | ✓ | ✓✓ | github.com/blackwall0321/PHP-Webshell-Detection-via-Opcode-Analysis; Zenodo |
| Hannousse, Nait-Hamoud & Yahiouche, *A deep learner model for multi-language webshell detection*, Int. J. Inf. Security 22:47–61, 2023 | Multi-language (PHP, ASP, JSP…) model, 98.30% accuracy. Shows that **near-duplicates inflate reported results**, and that opcode encoding creates false duplicates. That is a tension with Wang et al. that the design has to acknowledge. | ✓ | ✓ | ✓ | ✓ | ✓ | CPWD dataset (Hannousse 2021) is public |

### Supporting

| Work | Role |
|---|---|
| Liu & He, *Webshell detection based on CodeBERT and Deep Learning*, 2023 | Industry method analogue (Rising); the CodeBERT embedding step. |
| Zhang, Li & Xie, *GAShellBreaker*, Electronics 2025 | Fileless (in-memory) Java shells: 968 benign / 383 webshell; 89.29% on fileless shells; 6.7% overhead. Shows file-based detection misses memory-resident shells. |
| Hannousse & Yahiouche, *Handling webshell attacks: a systematic mapping and survey*, Computers & Security 108 (2021) | Review; also the mapping that links web shells to exploitation. |

### Dropped

| Work | Why |
|---|---|
| Song et al., *JShellDetector*, CMC 2023 | 35 malicious samples only, no benign test set (fails QA2), 77.1% detection. |
| Wu, Wen & Liu, *A Method for Identifying Encrypted Webshell Traffic*, 2023 | Describes a decryption tool; no detection evaluation (fails QA2 and QA4). |

### Not fetched: no replacement needed

- **AST simplification + explicit-duration recurrent networks (paywalled).** Not needed: three strong core works already exist, and Wang et al. cover the same PHP-internal representation (opcodes rather than AST). If you want an AST work, *AST-DF* (Dong & Li, Electronics 13(8):1482, 2024, open access) is cited by Wang et al. and could serve as a supporting method analogue.
- **LLM webshell framework (arXiv only).** Not needed. If an LLM angle is wanted later, a peer-reviewed alternative is the Springer chapter *Analysis of PHP WebShell Detection Based on LLM in Resource-Constrained Environment*. It would be supporting only.

**Design element from the blend:**
- Max-plus-mean scoring over windows, which answers Wang's dilution limitation.
- Process lineage: a web-server process spawning a shell, which SmartEagleEye's runtime view supports.
- The stage-1 decoy hit as context.
- Hannousse's de-duplication rule applied to the training set.

**Anchor emitted:** the web-server host and the time of the shell's first request.

**Prototype implementation (✓✓):**
- Wang et al.'s code and data plus a max-pooling change.
- A Sysmon or auditd rule for w3wp/httpd/php-fpm → cmd/sh.

---

## T1021 Remote Services (Lateral Movement)

**Search outcome:** Step 2, indexed under the tactic ("lateral movement") and the authentication log, not under T1021.

### Core

| Work | What it contributes | QA1 | QA2 | QA3 | QA4 | Implement | Code/data |
|---|---|---|---|---|---|---|---|
| Ho et al., *Hopper*, USENIX Security 2021 | Login-path inference over 780M internal logins (15 months, real enterprise). Detects 309/327 simulated attacks (94.5%) at <9 false positives/day, **8× fewer** than prior work. Built for realistic base rates. | ✓ | ✓ | ✓ (login logs with process/host info) | ✓ | ✓ (data is private; the method is fully described; an attack simulator is public) | Grant Ho's GitHub (simulator) |
| Bai, Bian, Salahuddin et al., *RDP-based Lateral Movement detection using Machine Learning*, Computer Communications 165, 2021 | RDP-specific features from Windows event logs; ML classifiers. Directly T1021.001, the top sub-technique in M-Trends. Evaluated on synthetic data built from LANL. | ✓ | ✓ | ✓ | ✓ | ✓ | LANL public |
| Smiliotopoulos, Kambourakis & Barbatsalou, *On the detection of lateral movement through supervised ML and an open-source tool…*, Int. J. Inf. Security 22:1893–1919, 2023 | Sysmon-based detection (F1 99.41%, AUC 99.84%) and an **open tool that turns Sysmon logs into labelled datasets**. Host-side evidence on the destination. | ✓ | ✓ | ✓ | ✓ | ✓✓ | tool on GitHub |

### Supporting

| Work | Role |
|---|---|
| Bian et al., *Uncovering Lateral Movement Using Authentication Logs*, IEEE TNSM 18(1), 2021 | Evidence of the base-rate limitation: about 60% precision at 98.81% recall. |
| King & Huang, *Euler*, NDSS 2022 | Graph link-prediction baseline. Its authors concede its false positive rate is too high to use alone. Code: github.com/iHeartGraph/Euler |
| Khoury et al., *Jbeil*, IEEE S&P 2024 | Temporal-graph inductive learning; code public. |
| Fang et al., *LMTracker*, Neurocomputing 474, 2022 | Path detection via heterogeneous graphs. |
| Mabrouk et al., *LMDG*, arXiv 2508.02942, 2025 (**preprint**) | **Dataset role only**: a generator for realistic labelled LM data. Useful to the prototype implementation; disclosed as a preprint. |
| Larroche (ANSSI), *Designing a reliable lateral movement detector using a graph foundation model*, arXiv 2504.13527, 2025 (**preprint**) | At most one supporting sentence, on the reliability of graph ML. Not core. |
| Pérez-Gomariz et al., *LM-Hunter*, Computer Networks 262, 2025 (round 4) | Login-path ranking checked against one real Conti intrusion; precision 100%/96% in the top 10/50, no recall. Evidence that real incident data are confidential and unlabelled, and one observed lateral-movement-then-ransomware order. |

### Dropped

| Work | Why |
|---|---|
| Zhou et al., *Lateral Movement Detection via Time-aware Subgraph Classification on Authentication Logs* (LMDetect), arXiv 2411.10279, 2024 | A preprint whose contribution (graph ML on LANL) is already covered by peer-reviewed Euler and Jbeil. Carrying it adds risk and no new evidence. |

**On the three arXiv papers you were worried about.**
- None of the three is core, and none is the basis of a design element. The design rests on Hopper, Bai and Smiliotopoulos, all peer-reviewed.
- LMDG and Larroche are supporting and disclosed; LMDetect is dropped.
- If LMDG appears in a venue in future revisions, update the citation.

**Design element from the blend:**
- Hopper-style path inference seeded by the stage-2 anchor: logins *from* the web-server host.
- RDP-session features (Bai) and Sysmon evidence on the destination (Smiliotopoulos) as confirmation.
- The base-rate limitation, stated by Bian and conceded for Euler, is addressed by alerting only on paths that start at an anchored host.

**Prototype implementation (✓):**
- Windows events 4624/4625 (logon type 10 = RDP) and 4648, plus Sysmon.
- LANL or LMDG data for evaluation.
- The Smiliotopoulos tool to label it.

---

## T1486 Data Encrypted for Impact (Exfiltration/Impediment)

**Search outcome:** Step 2, indexed as "ransomware". The literature is large; the choice is about benign look-alikes.

### Core

| Work | What it contributes | QA1 | QA2 | QA3 | QA4 | Implement | Code/data |
|---|---|---|---|---|---|---|---|
| Zhao et al., *ERW-Radar*, NDSS 2025 | Contextual behaviour detection plus **fine-grained content analysis** (χ² test on written segments), aimed at evasive ransomware that imitates benign programs or encrypts intermittently. 96.18% accuracy, **5.36% FPR**, 5.09% overhead. | ✓ | ✓ | ✓ (a file-system minifilter) | ✓ | partial (a minifilter driver is hard; the same features via Sysmon/ETW file events are ✓) | — |
| Casino, Hurley-Smith, Hernandez-Castro & Patsakis, *Not on my watch*, Journal of Cybersecurity 2025 | Distinguishes encrypted from compressed file segments (the classic false positive), with a Python file-watcher. | ✓ | ✓ (compressed files as the benign class) | ✓ | ✓ | ✓✓ | github.com/francasino/Ransomware_analysis |
| Arányi, Miseta & Szücs, *Ransomware detection based on server-side file operation logs using ML*, EURASIP J. Inf. Security 2026:8 | Central file-server logs (Fluent Bit → InfluxDB); XGBoost sensitivity 91.87%, predictions in under 1 ms. **Benign workloads include bulk copying and compression.** The server-side view matches the stage-3 anchor (the hosts reached). | ✓ | ✓ | ✓ | ✓ | ✓✓ (all open-source stack) | method fully described |

### Supporting

| Work | Role |
|---|---|
| Hirano, Hodota & Kobayashi, *RanSAP*, FSI: Digital Investigation 40, 2022 | Dataset (storage access patterns). |
| Hirano & Kobayashi, *RanSMAP*, Computers & Security 150, 2025 | Dataset. It **states** that a storage-only detector failed when Office and browsers ran alongside: evidence for the benign-bulk-writer limitation. |
| Davies, Macfarlane & Buchanan, *Differential area analysis for ransomware attack detection within mixed file datasets*, Computers & Security 108, 102377, 2021 (open copy: arXiv 2106.14418) | **Replacement** for Ranker: the same encrypted-vs-benign content question, peer-reviewed, obtainable. |
| Davies, Macfarlane & Buchanan, *NapierOne*, FSI: Digital Investigation 40, 2022 | Mixed benign file dataset for testing false positives. |
| *Optional:* Davies et al., *Differential Area Analysis for Ransomware: Attacks, Countermeasures, and Limitations*, IEEE journal version 2025 (IEEE Xplore 10848306; arXiv 2303.17351) | Evidence of a limitation: shows header-manipulation attacks that defeat content-statistics detectors, with countermeasures. Worth fetching if the content-test element needs a stated evasion limitation. |
| Ineza et al., *Intermittent File Encryption in Ransomware*, arXiv 2510.15133v3, 2026 (**preprint**) | Characterises intermittent encryption. Supporting only: ERW-Radar (peer-reviewed) already handles intermittent encryption, so the design does not depend on the preprint. |
| McIntosh et al., *Ransomware Mitigation in the Modern Era*, ACM Computing Surveys 54(9), 2021 | Review. |

### Dropped

| Work | Why |
|---|---|
| Reidys, Liu & Huang, *RSSD*, ASPLOS 2022 | Requires a custom SSD with network-storage co-design: fails QA3 in practice, and ✗ in the prototype kits. |
| Ma et al., *Travelling the Hypervisor and SSD*, ACM CCS 2023 | Same problem: hypervisor plus modified SSD firmware. |

### Not fetched

- **Ranker:** not needed. Davies et al. 2021 and NapierOne cover the same ground and are obtainable.
- **Intermittent-encryption preprint:** kept, as supporting only, as above.

**Design element from the blend:**
- A benign bulk-writer model (Arányi's workloads, RanSMAP's stated failure).
- Segment-level content tests that separate encryption from compression (Casino, ERW-Radar).
- Server-side file events from the hosts the stage-3 anchor names.

**Prototype implementation (✓✓):** a Python watchdog or Sysmon file events → Fluent Bit → a model, tested on RanSAP and NapierOne.

---

## T1070 Indicator Removal (Post-Exfiltration)

**Search outcome:** split by leaf.
- Protecting logs against tampering, and forensics of file wiping, are academic (Step 2).
- *Detecting the act* of clearing a Windows event log is second-track (Step 3).
- The section is headed **Detection Practice**.

### Core

| Work | What it contributes | QA1 | QA2 | QA3 | QA4 | Implement | Code/data |
|---|---|---|---|---|---|---|---|
| Zhao, Shoaib, Hoang & Hassan, *Rethinking Tamper-Evident Logging (Nitro)*, ACM CCS 2025 | eBPF-based tamper-evident audit logging with **fine-grained** tamper detection, low overhead and little data loss under load. | ✓ | ✓ | ✓ (Linux) | ✓ | partial (Linux only; code public) | github.com/DART-Laboratory/Nitro |
| Mishra & Sekar, *Sealing the Window (WinSeal)*, IEEE S&P 2026 (**core from round 3**) | eBPF sealing of audit records to a remote append-only server; tamper window 0.7–5 ms; 9.5% overhead (15% with tamper detection). | ✓ | ◐ | ✓ | ✓ | partial (Linux only; artifact public) | eAudit GitHub; Zenodo 10.5281/zenodo.19371297 |
| *(now supporting)* Ahmad, Lee & Peinado, *HardLog*, IEEE S&P 2022 | Critical events protected within a 15 ms bounded delay; 6.3% slowdown. Cites analysts finding tampering evidence in 72% of investigations. | ✓ | ✓ | ◐ (needs an audit device) | ✓ | partial (the device ✗; the principle, immediate forwarding of critical events, is ✓ with Windows Event Forwarding) | — |
| Lee, Lee, Kwon, Lee & Kim, *Identification of data wiping tools based on deletion patterns in ReFS $Logfile*, FSI: Digital Investigation 46, 2023 | Traces of 12 wiping tools, compared with ordinary deletion (the benign class). The "delete installed tools" leaf. | ✓ | ✓ (ordinary deletion) | ◐ (ReFS only; needs a disk image) | ✓ | partial | — |

### Supporting

| Work | Role |
|---|---|
| Oh, Park & Kim, *De-Wipimization*, Computers & Security 99, 2020 | NTFS wiping-trace detection. Pre-2021, so a **method analogue**, but it is the more implementable filesystem. |
| Jansen (Fox-IT), *Detection and recovery of NSA's covered up tracks*, 2017 | Practitioner evidence, and cited: `eventlogedit` unreferences records, renumbers the ones that follow and recomputes checksums, so there is **no** local gap. The removed data stays on disk. This is why the design compares against a forwarded copy by content. |

### Detection Practice (second track, cited by rule ID and retrieval date, 27 Sep 2026)

- Sigma `d99b79d2…`: Security event log cleared (event 1102).
- Sigma `a62b37e0…`: System/other log cleared (event 104).
- Sigma `cc36992a…`: log clearing via wevtutil/PowerShell (status stable; modified 2026-06-01).
- Sigma `6ddab845…`: SDelete use (T1070.004).
- Elastic prebuilt rule "Clearing Windows Event Logs".
- ATT&CK v19.2 analytics: AN1472 (log clearing, DET0532), AN0392 (file deletion, DET0140), AN0113 (clearing persistence, DET0040). AN0113 covers the "revert changes" leaf.
- For these, QA2 and QA4 are *inapplicable, not relaxed*. The class-level limitation is Uetz et al. 2024 (rule evasion).

### Dropped

| Work | Why |
|---|---|
| Yagemann et al., *Validating the Integrity of Audit Logs Against Execution Repartitioning Attacks*, ACM CCS 2021 | Needs Intel Processor Trace; the attack model is peripheral to the cover-up leaves. |
| Azahari & Balzarotti, *On the Inadequacy of Open-Source Application Logs for Digital Forensics* | Application-log quality, not indicator removal. |

### Not fetched: replacements

| Missing | Recommendation |
|---|---|
| ESWA timestamp-manipulation paper | Not needed: timestomping (T1070.006) is not one of Alshamrani's cover-up leaves. If wanted, *Forensic Detection of Timestamp Manipulation for Digital Forensic Investigation*, IEEE Access 2024 (open access), is supporting only. |
| JFS Windows file-wiping forensics | Covered by Lee et al. 2023 (core) and Oh et al. 2020 (analogue). |
| VM anti-forensics | Not needed; off-leaf. |

**Design element from the blend:** absence as the signal.
- Record continuity (Fox-IT's record-ID gaps) is checked against a tamper-evident forwarded copy. That is HardLog's principle realised with Windows Event Forwarding and a hash chain, and Nitro on Linux.
- Sigma rules catch the clearing act itself.
- Wiping traces confirm tool deletion.

**Prototype implementation (partial, acceptable):**
- Windows Event Forwarding to a collector that hash-chains records and flags gaps.
- The four Sigma rules.
- Nitro on a Linux host.
- The ReFS/NTFS wiping forensics can stay as an offline check.

---

## Summary

| Technique | Core (all peer-reviewed) | Supporting | Dropped | Preprints | Build |
|---|---|---|---|---|---|
| T1593 | 3 | 5 works + 2 maintained sources (incl. the forthcoming Honeyquest for LLMs) | 2 | 0 | ✓✓ |
| T1190 | 3 | 4 | 2 | 0 | ✓✓ |
| T1021 | 3 | 7 | 1 | 2, supporting and disclosed | ✓ |
| T1486 | 3 | 4 read (+ Davies 2021 and NapierOne, to fetch) | 2 | 1, supporting and disclosed | ✓✓ |
| T1070 | 3 + second track | 2 | 2 | 0 | partial |

All five techniques are implementable to an acceptable degree in the prototype kits. T1070 is the only partial one, and the part it drops is hardware (HardLog) or filesystem-specific forensics, not the detection logic.
