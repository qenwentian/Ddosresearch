# MVP submission: measuring mimicry against a server-side detector

## Critical component

The research depends on measuring whether a detector loses the ability to distinguish attack traffic as the mimicry parameter α increases. If client ground truth cannot be joined reliably to server observations, or if the server-visible signal does not change across conditions, the proposed evaluation cannot work. This MVP tests that measurement pipeline with one deliberately simple detector.

## What I built and tested

Run `python scripts/mvp_detection_demo.py` from the repository root. The script reads the existing client and server CSV logs; it sends no HTTP traffic and needs no additional packages. It pairs rows only when `(run_id, request_id)` is unique on both sides. The client log supplies the experiment label, while the detector sees only the server's path and query string. It alerts when `/search` has `q=heavy_load`. Inconsistent ground-truth labels are excluded. The machine-readable output is `results/mvp_detection_report.json`.

## Observed result

| Condition | Server-observed requests | Alerts | Alert rate |
| :--- | ---: | ---: | ---: |
| Legitimate | 37 | 0 | 0.0% false-positive rate |
| Attack α = 0.00 | 74 | 74 | 100.0% recall |
| Attack α = 0.50 | 60 | 32 | 53.3% recall |
| Attack α = 1.00 | 40 | 0 | 0.0% recall |

The logs contained 231 unique client/server pairs. Twenty pairs with inconsistent labels were excluded, leaving 211 requests in the table. These are historical local test runs, not a balanced or independent study. The rule is expected to lose recall because the generator explicitly replaces heavy queries with legitimate-looking requests as α increases. Thus this result demonstrates the measurement pipeline and a controlled loss of one signal; it does **not** establish real-world DDoS detection performance.

## Reflection (300–500 words)

I built a small offline detector and evaluation script instead of another traffic-generation feature. The highest-risk part of my research idea is the claim that I can measure detection degradation as malicious traffic becomes more similar to legitimate traffic. Generating requests is useful, but the project would fail as a research test if I could not connect each request's ground-truth condition to what the server actually observed and calculate a detector outcome without giving the detector the answer. This MVP tests that connection directly. It joins client and server logs by run ID and request ID, rejects ambiguous or inconsistent records, and applies a rule that uses only the server's URL path and query string.

The test used the local runs already recorded by the prototype. The rule flagged every matched α = 0.00 attack request, 32 of 60 α = 0.50 requests, and none of the 40 α = 1.00 requests. It flagged none of the 37 legitimate requests. This supports the narrow assumption that the testbed can produce a measurable decline in a server-visible detection signal while preserving labels for evaluation. It also shows that the existing data pipeline needs cleaning: 20 otherwise matched records had inconsistent labels, and many older records could not be paired because their IDs were absent. The script makes these exclusions explicit instead of silently treating them as valid evidence.

The result does not yet prove that a real DDoS detector will fail under mimicry. The rule looks for the exact heavy query used to define the naive attack, so the trend is largely built into the generator. At α = 1.00, the generated requests copy the legitimate request profile; they do not retain a separate malicious workload in this test. The number of independent runs is also small, and individual requests within a run are correlated. Request-level confidence intervals therefore should not be presented as strong evidence about general performance.

I would revise the research proposal to separate this feasibility result from the main evaluation. The next experiment should keep an independently defined attack objective or resource cost while varying only the observable mimicry features. It should collect more balanced runs at each α, include independently collected legitimate traffic, and compare several detectors using only features available at decision time. I would report uncertainty across runs and monitor offered load, dropped requests, and server resource use so that a change in recall is not confused with a change in traffic volume or system behavior.
