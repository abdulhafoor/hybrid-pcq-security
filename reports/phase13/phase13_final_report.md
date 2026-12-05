# Phase 13 — Final Validation Report

Generated: 2026-12-01T18:10:44.982908+00:00

## Benchmark
- 90/90 validated successful measurements.
- 30 measurements per configuration.
- Classical mean latency: 42.0339 ms.
- PQC mean latency: 40.9604 ms.
- Hybrid mean latency: 43.7183 ms.

## Statistical analysis
- Friedman statistic: 1.4000
- Friedman p-value: 0.496585
- No statistically significant latency difference detected.
- All three configurations showed positive temporal latency trends.

## Security validation
- 3/3 baseline configurations passed.
- 3/3 attack scenarios detected.
- 3/3 mitigation actions applied.
- 3/3 mitigation revalidations effective.

## Phase 12 assurance
- 6 assurance passes.
- 3 policy violations confirmed.
- 3 mitigation-effective decisions.
- ML status: ML_UNAVAILABLE.

## Evidence integrity
- Inventory entries: 670
- Verified: 670
- Missing: 0
- Mismatched: 0
- Verification: PASS

## Limitations
- Phase 9 scope.total_selected_scenarios reports 9 although 12 result records are listed across baseline, attack, mitigation and revalidation categories.
- Benchmark was performed in a KVM virtual machine.
- Latency increased over repetitions in all three configurations.
- PCAP file size is not pure TLS payload overhead.
- ML inference remains unavailable without a verified feature extraction pipeline and valid feature input.
- The SHA-256 inventory is a newly generated baseline; verification confirms consistency against that inventory, not historical authenticity.

## Final conclusion
The controlled experiments demonstrate successful baseline TLS handshakes,
detection of the three tested transition-policy violations, application of
hybrid-only mitigation, and successful post-mitigation rejection.
No statistically significant latency difference was detected. Temporal drift,
virtualization, PCAP-size interpretation, ML availability and reporting-count
limitations must be considered when interpreting the results.
