# Three investigations from the lab

These snapshots cover different time windows. The numbers count rule matches. A single connection can trigger multiple signatures.

## 01 · What drove the busiest hour?

From 01:00 to 02:00 Central on December 15, 2026, all 60 minutes had EVE activity. Fourteen rules produced 340 matches.

| Signature family | Matches |
|---|---:|
| STUN requests and responses | 130 |
| Messaging-related DNS and TLS | 107 |
| Private overlay networking | 38 |
| Other signatures | 65 |

The top three families contributed 275/340, or 80.9%. This explains the volume but leaves the originating applications unverified. A useful follow-up would compare client activity with the alert window.

## 02 · Does a recurring decoder alert coincide with DNS activity?

An early pair of DNS requests was separated by roughly twice the decoder interval. To check that observation, the correlator grouped requests no more than two seconds apart and used each burst's first timestamp. Across 61.236 shared hours it retained 278 bursts with complete comparison windows.

| Distance to nearest decoder event | Observed bursts | Observed share | Time covered by windows |
|---|---:|---:|---:|
| ±1 s | 2 | 0.72% | 0.67% |
| ±5 s | 13 | 4.68% | 3.34% |
| ±30 s | 51 | 18.35% | 20.06% |

The shares showed no consistent excess. The reference assumes uniformly timed bursts, so periodic schedules limit the comparison. This descriptive check cannot prove independence. Both causes remain open.

## 03 · Eight rules, one review group

During the 13:00 Central hour, eight TCP stream rules fired 30 times. The previous maximum for each was zero within the comparison window. All seven flows involved one endpoint pair. Twenty alerts went to TCP port 53 and ten came from it. The elapsed interval was 17 minutes and 38 seconds. No gap split the group under the five-minute threshold.

Counts agreed with the case database and no flow identifiers were missing. Linking eight cases into G1 reduced the number of review items while preserving each decision. Zero application labels identified DNS. Port direction alone cannot establish the application or the cause. The model's recommendation was retained as an unverified suggestion.

[View the saved evidence](group-review.webp)
