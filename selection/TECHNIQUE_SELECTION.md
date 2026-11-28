# Technique Selection Decision Record

Decision record for mapping Alshamrani et al.'s attack-tree leaves to MITRE ATT&CK and applying the observability condition (aligned with Table I, Section III, and `selection/attestation_v19.2.md`).

## 1. The Rule

Alshamrani et al.'s two goal-specific attack trees that contain all five stages give each stage a **goal node** with **leaf actions** under it. For each stage we map each competing leaf to the MITRE ATT&CK v18 technique that implements it, and select the leaf with the greatest measured prevalence. Cross-cutting techniques that realize no leaf of a single stage (command execution, obfuscation, command and control, host discovery) and nonleaf preparatory steps are excluded.

The **observability condition** decides which instrument's weights may rank a stage: an instrument qualifies only if its unit of observation can contain every competing leaf under that goal node. Where multiple instruments qualify, the two largest samples — Verizon's Data Breach Investigations Report (DBIR 2026) and Picus's Red Report (2026) — decide first, and forensic investigations (Mandiant M-Trends 2026) decide the rest. Percentages from different instruments are never compared across rows.

## 2. The Five Selected Techniques (Table I)

| Stage | Technique | Deciding Weight | Corroboration | ATT&CK v19.2 Groups |
|---|---|---|---|---:|
| 1. Reconnaissance | **T1593** Search Open Websites/Domains | M-Trends: 16.3% of 2025 intrusions (1st of 6 recon techniques) | No other instrument ranks reconnaissance | 13 |
| 2. Establish Foothold | **T1190** Exploit Public-Facing Application | DBIR: 31% of initial access (mapped via ATT&CK definition) | M-Trends: 27.7%; web shells in 14.8% of intrusions | 47 |
| 3. Lateral Movement | **T1021** Remote Services | M-Trends: 30.6% | M-Trends: T1021.001 (RDP) 22.1%, T1021.002 (SMB) 19.4% | 63 |
| 4. Exfiltration/Impediment | **T1486** Data Encrypted for Impact | M-Trends: 17.7% (outweighs every other impact/exfiltration technique, max 10.7%) | Red Report: 12.94%; DBIR: ransomware in 48% of breaches | 19 |
| 5. Post-Exfiltration | **T1070** Indicator Removal | M-Trends: 24.8% | Realizes all three Cover-Up leaves (v18; v19 moves log clearing to T1685) | 50 (54 with T1685) |

**Co-attestation coherence check (ATT&CK v19.2, N = 173 groups with ≥1 mapped technique out of 176 live groups; see `selection/attestation_v19.2.md`):**

| Consecutive Pair | Observed Groups | Expected under Independence | Lift |
|---|---:|---:|---:|
| T1593 + T1190 | 6 | 3.5 | 1.70× |
| T1190 + T1021 | 36 | 17.1 | 2.10× |
| T1021 + T1486 | 14 | 6.9 | 2.02× |
| T1486 + T1070 | 9 | 5.5 | 1.64× |

APT41 and Sandworm Team are attested for all five techniques.

## 3. Why These — and Why Alternatives Failed the Observability Condition

- **Stage 1 (T1593):** Neither the Red Report nor DBIR ranks reconnaissance, and sensor networks count only scanning volume before an intrusion exists. M-Trends ranks reconnaissance techniques (T1593 at 16.3% first of 6). Because public-source research happens off the defender's infrastructure, stage 1 meets the observability condition only in part, so the claim is narrowed to *most frequently recorded*.
- **Stage 3 (T1021, not T1055):** Process Injection (T1055) tops the Red Report at 30.07% (326,165 of 1,084,718 malicious samples), but fails the observability condition: malware-sample analysis misses operators moving with legitimate tools (RDP, SMB). M-Trends (whole-intrusion forensics) records T1055 in only 1.0% of intrusions, and ATT&CK sightings rank it eighth.
- **Stage 4 (T1486 decided by M-Trends, not Red Report or DBIR):** The Red Report misses exfiltration with legitimate tools, and DBIR (where every breach by definition discloses data) ranks no exfiltration method. M-Trends observes both impact and exfiltration and decides: T1486 at 17.7% exceeds every other stage-4 technique (at most 10.7%), corroborated by Red Report (12.94%) and DBIR (48% ransomware).
- **Stage 5 (T1070):** All three Cover-Up leaves map to sub-techniques of T1070 in ATT&CK v18 (ATT&CK v19 moves log clearing to T1685).

## 4. Three Core Works per Technique (Aligned with `search/fulltext_appraisal.csv`)

| Technique | Search Step Reached | Three Core Works | Limitation Targeted by Design |
|---|---|---|---|
| **T1593** | Step 2 (planted artifacts / deception) | Pletinckx et al. (EuroS&P 2023); Kondracki et al. (USENIX Sec. 2022); Kahlhofer et al. (RAID 2024) | Generic CT-honeypot content deters probing; separating opportunistic touches/probes from targeted uses |
| **T1190** | Step 2 (web shell, T1505.003) | Liu et al. / SmartEagleEye (Tsinghua Sci. Technol. 2024); Wang et al. (JKSU-CIS 2025); Kwon (IEEE Access 2026) | A few injected lines are diluted by surrounding benign code |
| **T1021** | Step 2 (lateral movement / auth logs) | Ho et al. / Hopper (USENIX Sec. 2021); Bai et al. (Comput. Commun. 2021); Smiliotopoulos et al. (IJIS 2023) | Precision at realistic base rates; stealthy paths falling back on Hopper's daily alert budget |
| **T1486** | Step 2 (ransomware I/O & content) | Zhao et al. / ERW-Radar (NDSS 2025); Casino et al. (J. Cybersecur. 2025); Arányi et al. (EURASIP JIS 2026) | Benign look-alikes (Office/browsers/compression/wiping running alongside ransomware) |
| **T1070** | Step 2 (log protection / wiping) + Step 3 (Sigma rules) | Mishra & Sekar / WinSeal (IEEE S&P 2026); Zhao et al. / Nitro (ACM CCS 2025); Lee et al. (FSI: DI 2023) | Tamper window and distinguishing selective deletion with renumbering from load-induced transit drops |
