# Stage 3 frozen integration inputs

Specification: [Stage 3](https://github.com/Shirahemu/AClouDroid/blob/7c107956fc2dbc617cead60fe42b724d06c21408/docs/stage3/unified-icloud-suite-plan.md). This is a candidate branch, not a target-branch merge, release or live authorization.

| Input | Commit | Tree |
|---|---|---|
| rust-suite | `aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd` | `e357d119e2259151dc74636697118caded70423f` |
| main | `00af8f3d441d7da1acf0e280557eb72bcfe8903c` | `1cccc2407661c06c270548a403a5d6b58adca343` |
| #9 Secure | `b4f371c5c13b8cedb14c73a9302ce2b51e48b5b6` | `0d77a24f6a67e5b7b2973a5e324f7f976bf39502` |
| #10 JNI | `8952e7babef94ec04b90a3b5146f193cb9340e11` | `8b5bbafe92df29cf0eefa95ea19e081f63f4bd2d` |
| #11 Photos wiring | `443078c66f86fb9361a186effa0d9f1c62552c26` | `56ce60c528914667357c3490b5cbee693684d191` |
| #12 Stage 2 plan | `799272fb107933826866f02e4caf4bb0d5dea51c` | `acc2c219f9457e99311c57f69f78a01d62634dc6` |
| #13 Drive contract | `dcad48a103ec5c72ee7c474438283bca73ed3001` | `20448dfcada45d27108f69c3e0070f14b36150c4` |
| #14 Drive shell | `c3c89488b6279bd162f6b272ad4a441b623d65d1` | `12702bd8fbe8294f4561fe1f3c0c8edb2d07206f` |
| #15 Notes | `7aed97ffb5bf82f25473127e668a65c395ff6b04` | `975ed3ba2aaf436b4bfeacc4e7648ac56ffa28c3` |
| #16 Calendar | `aad664ab6790d65bd0d93cc372d24fb2ce6c1c3f` | `e63feeae7b4abb8084a2ad882b10ca9bc3db1612` |
| #17 Photos | `0c3f8f3df24c435e0407cc1c8f00f123e014fb8f` | `c650dd9392d55e9dd8231d39a59a719799db2aef` |
| #18 Contacts | `006425a6d8bcc618bf0566702a2dfd63da03bbb4` | `2c21991fe64b150197bab7b5926fe7a67ed4d33d` |
| #19 Reminders | `5a338177c8927febec538110de6a51035c4ec88c` | `bdffdf1e29a1b9d3535210488338e06f826470b4` |
| #20 Drive | `11a74c6a343dd29ca648088c1482969c8476f296` | `8c227e965eca4364c1ad4f5b14a232ed14ff7b0f` |
| #21 Stage 3 plan | `7c107956fc2dbc617cead60fe42b724d06c21408` | `46e5d52c180ff62883dace265487b0f49a90a64d` |

## Conflict choices

#17 has #9, #10 and #11 as verified ancestors. Merged #17 exactly once; no additional cherry-pick. #20 contains #14 as an ancestor, so its entire stack was merged; #13 contract separately. Six app candidates applied in local integration branch only. The only conflicts encountered were root Gradle settings and Cargo workspace/lock; retained all distinct module entries, registered Drive centrally, and resolved the previous accepted lock against the combined workspace rather than concatenating candidate lockfiles. The isolated Drive init script remains idempotent. Inputs remain separate review PRs.

No Apple network access, personal data, credentials, release signing or target merge. Exact integrated verification is separate from successful prior-stage CI.

## CI transition (Stage 3 candidate)

The six Stage 2 standalone workflows at G0 remain immutable history; their Gradle tasks and fixture-only generators no longer describe migrated app variants. In the integration candidate only, replace those six paths with stage3-unified-suite.yml: all six apps, four variants each, per-variant unit/lint/assemble, both native ABIs, release/fixture isolation, compiled manifest/backup/provenance/signature verification, actual co-install and instrumentation, plus old Photos audit regression and D1 validator. Preserve common Rust, Android Suite and Privacy workflows and their prior checks. Until the unified run succeeds, nothing is accepted.

## Stage 3 agent head inventory

| Owner / draft | Pinned source commit |
|---|---|
| Photos/JNI A1 #28 | d131fdb01bf9e6501dc9057b7bf6b90ccf788aa8 |
| Drive/storage A2 #27 | 298ba3f74e881851d831b1d9a04d6f0a8d1fa5cc |
| Notes/transport A3 #24 | 42ae59c00bdfe5b46fc3da567f50e05f5cd03319 |
| Calendar/QA A4 #23 | 7dcb48a2037bb52f86aebf73274c9279b7274107 |
| Contacts/lifecycle A5 #25 | d8d19c0205fe131bb35fc0b959362fed706296d3 |
| Reminders/package audit A6 #26 | 557ae3ada80c10c962341058cfbedbb20a523a6d |

All six fork-specific head trees are integrated on the separate candidate only. Root owns shared registration and regenerated lock. No service dependency is independently allowed to ship fixture code in release/live. Scope ABI uses a backward-compatible 1.1 extension and strict schemaVersion 2 scoped request, whilst maintaining the original v1 response/callback contracts. Scoped auth/service runtime remains fixture-feature-only. Exact provenance, tests and blocked functionality are described in the agent draft PRs and shared matrix. Photos/Drive downloads remain DENIED until the trusted native publication permit, file identity and cross-cache/revocation tests are proved. Do not infer Apple protocol compatibility, ADP/PCS access, or release safety from an offline fixture.

Final evidence must identify candidate SHA and tested tree, not simply assert prior agent results. Prior G0 local: 137 Rust tests, rustfmt, Clippy, Privacy source, 9 Photos audit mutations, 37 Drive fixture pairs / 23 validator tests passed. Final combined verification is pending until exact CI results.

Follow-up source audits: all 12 main/live manifests now pass exact source policy. Drive and Contacts live overlays only grant INTERNET; neither enables live runtime. Contacts variant directories are concrete Gradle paths. Integrated Rust at initial Stage 3 tree: 163 workspace tests, 25 feature-mode JNI regression tests (overlapping suite, not additive unique total), fmt and both strict Clippy runs passed; independently compiled pure Kotlin JNI classes and ran 18 host JVM tests with actual fixture cdylib under -Xcheck:jni. The manifest-only fixes did not alter those Rust/JVM sources. Final Android proof pending.
