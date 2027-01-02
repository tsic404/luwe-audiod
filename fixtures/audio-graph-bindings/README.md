# Managed graph binding fixtures

This directory supports the `TC-R5-P` round **`T · 受管映射来源与归属`**
(`luwe/design/system-audio.md` `C-R4-P-M-B`) for the release-side graph
binding registrar and grant authority. The wire contract and record schema are
in [`docs/ref/audio-grant-catalog.md`](../../docs/ref/audio-grant-catalog.md);
the deployment contract is in
[`docs/ops/audio-graph-registrar.md`](../../docs/ops/audio-graph-registrar.md).

## Contract rounds and observation points

The positive and negative cases below are executed by the developer
tests over the real protected record layout and the real `SOCK_SEQPACKET`
exchange (`mic-gate/tests/graph_bindings_spec.rs`,
`mic-gate/tests/registrar_spec.rs`, `tests/graph_bindings.rs`,
`tests/graph_observer.rs`, `tests/graph_change_wiring.rs`). The observer
exercises the managed PipeWire backend path: it runs a real backend process
holding the granted character devices open, checks the kernel device identity
(`fstat` + `/sys/dev/char`) against the authorization `card_device` /
`node_device` and the backend `/proc/<pid>/fd` open proof, probes the graph
through the `graph_probe_command` fixture (`pw-dump` shape), reports over
`backend_socket`, applies a change only through
`graph_change::apply_managed_graph_change` (seal, readback, then change) and
serves the pre-change `seal` over `change_gate` even while a bounded probe is
in flight. The round table below is where a real deployment is observed.

| TC-R5-P round | Preconditions and action | Expected observation | Where to observe |
| --- | --- | --- | --- |
| T · 受管映射来源与归属 · 正例 | A managed device grant is current and the managed PipeWire backend opened the granted card and its capture input. `luwe-audiod` reports only the card `grant` and each input `actual_input` (never `device_instance`). | The authority checks the candidate grant against the current device grant, requires a current card binding matching both `grant` and the grant's `device_instance`, and requires each `actual_input` to belong to that grant and a current input binding under the parent card serial. It returns a snapshot whose card/endpoint Refs match the proven graph. | `observe-graph-bindings.sh`; `docs/ref/audio-grant-catalog.md`; authority journal `catalog` record; `luwe-audiod` snapshot reply. |
| T · 受管映射来源与归属 · 错实例 / 绑定缺失 / 串卡 | Two same-named cards have different device instances, grants and inputs. Keep the legal grant and input but change the binding `device_instance` to another real instance, remove the binding, or move an input binding's `card_serial` to another card. | The authority rejects the whole candidate (`not_authorized`), registers no revision and publishes no new snapshot; the affected capture path stays closed. | Authority journal `candidate rejected` and `graph bindings rejected`; `observe-graph-bindings.sh`; `graph_bindings_contract` counterexample tests. |
| T · 受管映射来源与归属 · 换代与竞态 | Switch the active profile on one card while its `object.serial` stays the same; first send the `before-change` seal and observe the old affected binding withdrawn before the graph change; unplug and replug a card; or legally withdraw/replace the binding record after a candidate was reported without sending a new candidate. | The registrar renews only affected `binding_generation` values, withdraws the affected old binding through the before-change seal before registering the new generation, never reuses a retired generation or grant/instance, and removes the record on unplug or loss of proof. The authority withdraws affected catalog evidence immediately, keeps only unrelated unchanged paths, does not treat the old `graph_revision` as an idempotent receipt, and requires a higher `graph_revision` after withdrawal; audiod must resubmit with a higher `graph_revision`, and unaffected objects keep their Refs. | `observe-graph-bindings.sh` before/after (`serial`, `binding_generation`, `registrar_generation`); authority journal; registrar journal; `graph_bindings_spec` profile/unplug/withdrawal tests; `graph_observer` and `graph_change_wiring` pre-change seal and unplug tests. |
| T · 受管映射来源与归属 · 封存与失证 | Keep the old graph after a `sealed` receipt (failed switch), let the observer keep polling without changing the profile, stall the graph probe past `graph_probe_timeout_ms`, or lose the last hardware card while an unrelated self-generated software source remains. | The registrar holds the seal: old observations cannot restore the affected bindings; only a new profile/source/grant proof registers. A stalled probe withdraws the record after `observation_max_age_ns` (and the registrar alone enforces this freshness). The self-generated software source stays readable with its Ref while the card evidence is withdrawn; a full withdrawal retires withdrawn software generations and rejects the old Ref later. | Registrar journal (`affected_binding_withdrawn`, `observation_expired`, `graph_unavailable`); `registrar_spec` `failed_switch_keeps_*` and `observation_freshness_*`; `tests/graph_bindings.rs` `same_card_number_*`, `input_without_a_real_parent_card_*`, `stalled_graph_probe_*`, `managed_change_entry_*`; `graph_bindings_spec` `full_card_loss_*`, `full_evidence_loss_*`, `a_withdrawal_between_*`, `a_legal_registrar_withdrawal_*`. |
| T · 受管映射来源与归属 · 权限 | Registrar, audiod and grant authority use distinct accounts; `graph_bindings_path` lives under a registrar-owned `0750` directory with mode `0640`. | Only the registrar unit writes or atomically replaces the record. `luwe-audiod` and the grant authority read it successfully and cannot write, rename or replace it. A symlink or group/world-writable path is rejected and leaves capture closed. | `observe-graph-bindings.sh`; `identity_connectivity` graph binding permission test; protected path owner/mode checks. |
| D · 真接线 | A target host with real managed PipeWire devices, the managed WirePlumber graph carrying the registrar and the managed PipeWire backend carrying `luwe-audio-graph-observer`, the protected device policy authorization and device grants, distinct `luwe-graph-registrar` / `luwe-audiod` / `luwe-audio-grant` accounts, and reversible fault-drill permission. | A real opened card/input yields a current binding record, a candidate snapshot and a real capture round; unplug, profile switch, binding withdrawal or registrar restart makes the old binding/receipt unusable and recovery needs a fresh proof and explicit request. | `observe-graph-bindings.sh`, `observe-grant-authority.sh`, `observe-publisher.sh`, registrar/observer/authority journals and real media endpoint samples. |

## Missing true-wiring inputs on this host

This development host has no real managed PipeWire/WirePlumber graph, no
systemd deployment with the four distinct service accounts and no reversible
fault-drill permission. The `D · 真接线` round therefore remains unverified
here; contract tests use real protected files, real opened character devices
and real backend process open fds with a real `SOCK_SEQPACKET` exchange and an
injected graph probe input, system-manager boundary and identifier generator.
Fixtures never substitute for a real deployment, and no `open` evidence is
fabricated on this host.
