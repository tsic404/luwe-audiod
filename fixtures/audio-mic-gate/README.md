# Physical microphone gate evidence fixtures

These tools let the acceptance rounds for the physical microphone gate be run
on a real deployment of this exact revision and name where each round is
observed. They are read-only unless a round explicitly exercises a real
hardware switch or a test-configured deployment.

| Tool | Purpose |
| --- | --- |
| `probe-physical-gate.sh` | Read-only inventory of readable hardware/firmware microphone-gate candidates: HDA codec GPIO lines, microphone-mute LEDs, switch input devices, WMI/ACPI candidates and sysfs gate attributes. Also states what is not proof. |
| `observe-grant-authority.sh [config]` | Prints the grant authority protected config digest, managed device grant record digest, v2 catalog copy digest and revision/kind fields, authority/audiod/publisher unit instances, and exchange socket directory/socket ownership and `0710`/`0660` modes. |
| `observe-publisher.sh [config]` | Prints the publisher protected deployment config digest, `grants_path`, v2 catalog copy digest and mapping, the publisher unit `InvocationID`/`MainPID`/`ActiveState`, the gate socket directory/socket ownership and `0710`/`0660` modes, `/proc/net/unix` entry and the consumer unit instance. |
| `luwe-audio-mic-gate-watch` | Read-only v1 subscription observer shipped with the publisher. It sends one `watch` packet, then prints each received `state` packet with its receive time and enforces exact target match, per-connection `sequence` starting at 1, non-decreasing `observed_at_ns` and no future observation time. |

`luwe-audio-mic-gate-watch` invocation (all references are 128-bit opaque
values as 32 lowercase hex characters):

```sh
luwe-audio-mic-gate-watch \
  --socket /run/luwe/audio-mic-gate/control.sock \
  --card-id 0102030405060708090a0b0c0d0e0f10 \
  --card-generation 2122232425262728292a2b2c2d2e2f30 \
  --endpoint-id 1112131415161718191a1b1c1d1e1f20 \
  --endpoint-generation 3132333435363738393a3b3c3d3e3f40 \
  --source 00112233445566778899aabbccddeeff \
  --count 3
```

`luwe-audio-mic-gate-watch` 不被生产订阅，它是故障排查与夹具观察器。生产 socket
只接受已配置的 `luwe-audiod` 身份。在测试配置部署（`consumer.uid` 设为观察器账号）
上使用它，或按授权观察流程观察，不要把生产 `consumer.uid` 改成观察器账号。

## Catalog admission and per-kind fixtures

The v2 catalog and exchange contract are in
[`docs/ref/audio-grant-catalog.md`](../../docs/ref/audio-grant-catalog.md). The
integration tests in `mic-gate/tests/catalog_exchange.rs` and
`mic-gate/tests/socket_delivery.rs` exercise the real `SOCK_SEQPACKET`
authority and publisher event loops with an injected managed device grant
record, gate, clock and system-manager boundary. They cover:

- 目录准入顺序：a watch before any candidate closes; a rejected candidate
  never registers catalog evidence; an accepted candidate returns a snapshot
  matching the same `group_generation`/`graph_revision`, writes the protected
  `grants_path` copy and pushes the same snapshot to the read-only publisher;
  unrelated catalog revisions keep unchanged subscriptions while affected
  targets close (`catalog_exchange::accepted_candidate_reply_matches_publisher_snapshot_and_unrelated_revision_keeps_subscriptions`).
- 目录字段与实际来源：all three `kind` values, explicit `null` fields,
  `upstream_microphones` completeness, duplicate/ref/graph-key counterexamples
  and unproven grant/input/source rejection
  (`catalog_exchange::catalog_serves_only_hardware_microphone_watches_and_carries_kind_fields`,
  `catalog_exchange::candidate_counterexamples_are_rejected_and_never_register_evidence`,
  `catalog::tests::kind_specific_null_and_upstream_rules_are_enforced`).
- 失证恢复：managed device grant change withdraws the catalog and removes the
  copy; missing/writable/v1 catalog copy closes affected subscriptions;
  authority/publisher unit instance change and consumer exit close evidence;
  recovery requires a fresh candidate, subscription and watch
  (`catalog_exchange::device_grants_change_withdraws_catalog_and_requires_a_current_candidate`,
  `socket_delivery::missing_or_invalid_catalog_copy_closes_evidence_until_it_returns`,
  `socket_delivery::grant_authority_instance_change_stops_authority_and_invalidates_publisher_catalog`).

These fixtures do not replace the production `luwe-audiod` consumer. The
complete candidate/snapshot schema and error codes are in the reference doc;
`packaging/examples/audio-grant-catalog.json` and
`packaging/examples/audio-device-grants.json` are schema-valid templates.

## Production observation path

- `observe-publisher.sh` reads back the protected records and identity facts;
  use it before and after each round to keep the same deployment, grant and
  instance pinned to the tested revision.
- The publisher journal records every publication as
  `published pid=<peer pid> uid=<peer uid> packet=<exact v1 state packet>` and
  every close as `closed reason=<reason> pid=... uid=... endpoint=...`. The
  same publish packet's `publisher_generation`, `sequence`, `observed_at_ns`,
  target and state（同次发布包、序号与观测时刻）is the observation point to correlate
  with `luwe-audiod`'s request and receipt records (the audiod side is
  TSI-5523's consumer) and with the actual media endpoint sample.
- A fixture observer does not prove the production sender identity. Only the
  real `luwe-audiod` connected under its own configured identity proves that
  production subscriptions and receipts observe the same packet and sequence.

## Contract rounds and observation points

The publisher-side inputs and outputs that each round needs are covered by
developer contract tests in `mic-gate/tests/socket_delivery.rs` and
`mic-gate/tests/subscription_contract.rs`; they use a real `SOCK_SEQPACKET`
endpoint with an injected gate, clock, grant record and system-manager
boundary. The rounds below are where a real deployment is observed.

| TC-R5-P round | Preconditions and action | Expected publisher / audiod observation | Where to observe |
| --- | --- | --- | --- |
| T · 开放 / 封禁 | Deployment has a proven readable physical microphone gate (`sysfs`) and a reversible switch. Keep the strategy gate open and all capture prerequisites in place. Open the physical gate, then close it. | Publisher sends fresh `state=open` then `state=blocked` on the same subscription with increasing `sequence` and fresh `observed_at_ns`; `luwe-audiod` allows and captures on `open`, withdraws capture and returns `not_authorized` on `blocked`; policy receipt hardware gate reads `false` then `true`. | `observe-publisher.sh`; publisher and audiod journals; audiod open/stop receipts and media endpoint sequence numbers; `luwe-audio-mic-gate-watch` on a test-configured deployment; `probe-physical-gate.sh` for the wired switch. |
| T · 权威失证 / 换代 | Active subscription and active capture. In separate rounds kill/unwire the publisher, disconnect it, let a refresh reach `max_age_ns`, inject an invalid/out-of-order/expired packet in audiod contract tests, give a wrong subject, source, card or endpoint generation, or revoke/replace the protected grant record (static config and gate readback may stay unchanged). | Publisher closes on disconnect, stale proof, wrong subject/target, grant revocation or instance change; a legal `state=unknown` is immediate loss of evidence. `luwe-audiod` returns `authority_unavailable`, reports hardware gate `null` in policy receipts, closes capture and does not reuse the old ticket/offer/fd. After new proof and a new watch, a fresh readback is required. | Publisher journal and closed connection; `observe-publisher.sh` before/after (`grants.json` digest, `InvocationID`, `MainPID`, config digest); audiod receipts and media endpoint samples; for grant/generation change, the old and new card/endpoint generations and source in the grant record and audiod current route. |
| T · 适用性 | A proven non-microphone hardware input (for example line-in) and a software source with proven no hardware microphone samples are present; another software endpoint is proven associated with a hardware microphone. | Non-applicable endpoints are not subscribed, are allowed when other conditions hold, and read hardware gate `null` without blocking. The associated software endpoint follows its hardware microphone subscriptions: any associated blocked gate blocks capture, all associated open gates allow it. Missing source/association proof returns `authority_unavailable`, not not-applicable. | Grant-record source/card/endpoint mapping and static source wiring; audiod endpoint source/route readback; per-endpoint watch/no-watch observation; policy receipt hardware gate field (`null` vs `false`/`true`); media endpoint samples. |
| D · 真接线 | Production target host has a verified readable switch that distinguishes both states, a verified current grant and source mapping, production publisher/consumer identities, `0710` directory and `0660` socket modes, freshness settings, and reversible fault-test permission. Perform a real open and a real blocked round, then with the physical gate open and device grant/graph alive cut only the state publication chain. | Three rounds produce real capture, `not_authorized`, and `authority_unavailable`; policy receipts read `false`, `true`, `null`. After restoring the chain, a new proof and fresh readback are required and old fds do not resume. | Raw physical switch readback; `probe-physical-gate.sh`; `observe-publisher.sh` and the protected config/grant-record digests; publisher journal for the same published packet and observed time; audiod receipts; real media endpoint capture samples and an independent playback comparison; physical switch state. If any input cannot be produced independently, record missing evidence; do not substitute a fixture, mute state, jack event or a different deployment. |
| D · v2 目录真接线 | Production target host has distinct `luwe-audio-grant`, `luwe-mic-gate` and `luwe-audiod` accounts, a real managed device grant record and verified actual inputs, a current v2 candidate from real audiod, a verified readable switch, and reversible fault-drill permission. | A current candidate yields a same-version snapshot (`group_generation`/`graph_revision`/`revision`, all three kinds, complete `upstream_microphones`) and a real open/blocked capture round; cutting only the catalog/state chain yields `authority_unavailable`; restoring requires a new candidate, subscription and explicit request. | `observe-grant-authority.sh`, `observe-publisher.sh`, authority/publisher journals, protected catalog and device grant digests, audiod receipts and real media endpoint samples. Missing real-switch readback, separate accounts or reversible drill permission are recorded as missing evidence; fixtures never substitute. |
| U · 原入口 | 在同一 D 部署，用户从真实媒体应用原入口显式申请录制可识别的合成样本。维护者只操作私有发布链（授予记录、状态发布链、socket 身份），用户不需管理权限或新增页面。 | 物理门开放时用户实际收到样本；维护者触发封禁与失证后，用户从已有应用和获准声音状态确认不可录、旧流不再收到新样本，`unknown` 不冒报开放或已证停止。恢复门状态和权威后，只有显式重新申请才产生新样本。 | 同次应用请求、合成样本及其媒体端序号、用户声音状态读回，并与 D 的三个输入轮及恢复关联；不以录到静音或 UI 单独判通过。 |

Hardware capture admission also requires the protected `graph_bindings_path`
record written by the managed graph registrar, mapping the actual opened card
and capture inputs to their current grant, device instance and
`binding_generation`. Its positive/negative round, permissions and observation
script are documented in
[`fixtures/audio-graph-bindings/README.md`](../audio-graph-bindings/README.md);
a deployment that only accepts the v2 exchange without this binding wiring
cannot provide the `C-R4-P-M-B` proof and keeps affected capture paths closed.

## No readable physical gate on the target

If `probe-physical-gate.sh` finds no readable hardware gate, the real-wiring
`open` round cannot legitimately produce `open`. Record the probe output and
keep the deployment fail-closed: use `gates: [{"kind":"none"}]` (a matched watch
with a current catalog endpoint publishes `state=unknown`) or empty `sources`/catalog
(watches close). Observe that `luwe-audiod` returns `authority_unavailable` for
applicable microphone endpoints and reports hardware gate `null`, and that no
microphone is advertised as available. That is the compliant outcome for this
hardware; it is not a fixture failure and must not be replaced by fabricated
open evidence.

## Missing true-wiring inputs on this host

This development host has no readable physical microphone gate, no real
systemd deployment with the three separate service accounts, no real
PipeWire/WirePlumber graph or `luwe-audiod` runtime, and no reversible fault
drill permission. The `D · 真接线` and `D · v2 目录真接线` rounds therefore
remain unverified here; only the no-readable-gate fail-closed outcome and the
real-socket contract fixtures above are evidence from this repository. The real
`luwe-audiod` consumer implementation and its admission rounds belong to
TSI-5523; no `open` evidence is fabricated.
