# Fence discovers the gap by behavior — no CVE, no signature
Origin requests analyzed: 408
Planted attack header (ground truth): next-resume from 2 IP(s)
Baseline: 408 requests with known headers across 122 distinct clients.
Findings: 1
## Discovered: `next-resume` (confidence 0.76, action flag)
Sent by 2 of 122 client IPs in 8 requests; 50% of them from one IP; median body 4.3 MB; 50% answered with a server error.
- novelty: 98.4% of clients never send it
- concentration: 50% of its requests from one IP
- median body on those requests: 4.3 MB (normal traffic is mostly bodyless GETs)
- 5xx rate on those requests: 50%
## Proposed rule (born shadow, never auto-enforced)
- id: anomaly.header:next-resume
- category: anomalous-header
- when: request carries header `next-resume`
- action: flag
- description: Request header "next-resume" that almost no client of this application sends
This is the same header a managed WAF let reach the origin in the real bench run; here Fence
proposes blocking it from traffic shape alone, with no prior knowledge of the vulnerability.
