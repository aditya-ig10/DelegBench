# Build Graph

```mermaid
graph TD
  N00[N00 bootstrap] --> N01[N01 contracts]
  N00 --> N02[N02 research adapters]
  N01 --> N03[N03 oracle]
  N01 --> N04[N04 pqc core]
  N01 --> N05[N05 ui foundation]
  N01 --> N06[N06 sim engine]
  N03 --> N07[N07 vdap protocol]
  N04 --> N07
  N06 --> N07
  N03 --> N08[N08 baseline adapters]
  N04 --> N08
  N06 --> N08
  N03 --> N09[N09 benign workloads]
  N06 --> N09
  N03 --> N10[N10 attack suite]
  N06 --> N10
  N10 --> N12[N12 adaptive adversary]
  N02 --> N11[N11 competitor adapters]
  N08 --> N11
  N03 --> N14[N14 broken verifiers]
  N06 --> N14
  N07 --> N13[N13 harness, metrics, API]
  N08 --> N13
  N09 --> N13
  N10 --> N13
  N11 --> N13
  N12 --> N13
  N14 --> N13
  N04 --> N17[N17 PQC lab UI]
  N05 --> N15[N15 live sim UI]
  N05 --> N16[N16 results UI]
  N05 --> N17
  N05 --> N18[N18 attack lab and inspector UI]
  N13 --> N15
  N13 --> N16
  N13 --> N17
  N13 --> N18
  N15 --> N19[N19 e2e and visual QA]
  N16 --> N19
  N17 --> N19
  N18 --> N19
  N19 --> N20[N20 docs and paper exports]
  N19 --> N21[N21 integrity audit]
  N20 --> N21
```

## Waves

| Wave | Nodes |
|---|---|
| W0 | N00 |
| W1 | N01, N02 |
| W2 | N03, N04, N05, N06 |
| W3 | N07, N08, N09, N10, N14 |
| W4 | N11, N12 |
| W5 | N13 |
| W6 | N15, N16, N17, N18 |
| W7 | N19, N20 |
| W8 | N21 |
