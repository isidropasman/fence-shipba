# Behavioral evaluation

Run `pnpm --filter @immune/behavioral evaluate` to regenerate this report. The generator uses seed 817 and 30 days of synthetic SaaS traffic.

Training covers Jan 1–23, 2026 UTC (51475 events, 4140 sessions). The holdout covers Jan 24–30 (17424 events). Each session counts once if it crosses the threshold at any event. Novel legitimate sessions include an invoice preview introduced in the holdout.

| Detector | Malicious sessions detected | Legitimate sessions flagged | Novel legitimate sessions flagged |
| --- | ---: | ---: | ---: |
| High session risk | 69/70 (98.57%) | 0/1260 (0.00%) | 0/129 (0.00%) |
| Over 15 requests in 60 seconds | 63/70 (90.00%) | 236/1260 (18.73%) | 0/129 (0.00%) |

The global rate threshold includes service traffic. The scorer uses role and actor cohorts. The malicious sample models rapid enumeration and export by accountants, often outside normal hours. Results measure this synthetic scenario only. Slow attacks, other occupations and real production traffic require separate evaluation.
