# Managed audio grant catalog and exchange (v2)

Design anchor: `tsic/luwe-design@77aa7ee97b4b89be2c6ed46b4056fc8cf6bda307`
(`luwe/design/system-audio.md` C-R4-P / C-R4-P-M / C-R4-P-M-B / C-R4-P-A, and
`luwe/verification/system-resources.md` AC/TC-R5-P).

This contract replaces the v1 `grants.json` record with the v2 grant catalog
and its authenticated exchange protocol. The release-side managed audio device
grant authority (`luwe-audio-grant-authority`, shipped from this repository)
is the only writer of the catalog and of the `grants_path` copy. `luwe-audiod`
submits candidate graph facts; the physical gate publisher
(`luwe-audio-mic-gate`) is read-only on the catalog exchange. The gate state
socket keeps its v1 `watch`/`state` wire format; only the `card`/`endpoint`
References and `source` now come from the v2 catalog.

The v1 grant record (`{"v":1,"grants":[...]}`) is not positive proof and is
never accepted as a fallback or cache. A missing, invalid, disconnected,
instance-changed or revision-mismatched catalog is loss of evidence.

## Roles and transport

The exchange is a deployment-fixed system-private Unix `SOCK_SEQPACKET`
endpoint specified by the protected authority deployment record. Every packet
is exactly one UTF-8 JSON object (at most 1 MiB) and carries no file
descriptors. Both directions verify:

- the connection peer with `SO_PEERCRED` and the peer's live process with
  `pidfd` (or equivalent kernel process identity);
- every received packet's per-message `SCM_CREDENTIALS` against the fixed
  connection peer; any missing/changed credential or `SCM_RIGHTS` descriptor is
  rejected and closes the connection (delivered descriptors are released);
- the peer's service identity (`uid`) and the system-manager-reported current
  unit instance (`InvocationID` and `MainPID`), both at connect and while
  serving.

Only the configured current `luwe-audiod` instance may submit `candidate`
messages. Only the configured current gate publisher may send `subscribe` and
receive snapshots. The catalog socket is a `0660` socket owned by the grant
authority with the designated consumer group, inside a protected `0710`
directory owned by the grant authority with the same group.

## Protected authority deployment record

All fields are required; there are no defaults:

| Field | Type | Constraint |
| --- | --- | --- |
| `socket.path` | string | Absolute normalized path, at most 107 bytes, not under `/proc`, `/sys` or `/dev`, differing from `grants_path` and `device_grants_path`. |
| `socket.group` | string | Existing system group that owns the socket and socket directory with the authority. |
| `authority.unit` | string | The grant authority's own systemd `.service` unit. It must be active with the grant authority's PID as `MainPID`; its `InvocationID` proves the current authority instance. |
| `authority.uid` | integer | The grant authority's effective UID. It owns the catalog copy and socket; it must differ from `audiod.uid` and `publisher.uid`. |
| `audiod.unit`, `audiod.uid` | string, integer | `luwe-audiod`'s service unit and UID. Only this current instance may submit a candidate. |
| `publisher.unit`, `publisher.uid` | string, integer | `luwe-audio-mic-gate`'s service unit and UID. Only this current instance may subscribe read-only. |
| `grants_path` | string | Absolute normalized path to the protected v2 catalog copy. Its parent directory must be owned by `authority.uid`, not group- or world-writable and not a symlink; only the grant authority atomically replaces this file. |
| `device_grants_path` | string | Absolute normalized path to the protected current managed device grant record read by the authority. |
| `graph_bindings_path` | string | Required absolute normalized path under `/run`, with no default value, differing from `grants_path`, `device_grants_path` and the socket paths. The authority and `luwe-audiod` read the protected registrar record here; only the managed graph registrar writes it. |
| `registrar.unit`, `registrar.uid` | string, integer | The managed graph registrar's systemd `.service` unit and UID. Its current active `InvocationID` must match the record's `registrar_generation`; it must differ from the authority, audiod and publisher units and UIDs. |

The four service units and four UIDs must be distinct. The authority removes a
stale `grants_path` copy at startup and never trusts an old copy as current
catalog.

### Protected `device_grants_path` delivery

`device_grants_path` is a deployment-fixed protected record written only by the
`M-R1` managed device policy (`root:root` mode `0644`, or equivalent without
group/world write bits, in a non-writable directory, never a symlink). The
grant authority and `luwe-audiod` both read **the same** path; `luwe-audiod`
is read-only and gains no direct device access or grant-write permission. The
authority remains the sole writer of `grants_path`; the registrar never writes
either record.

## Managed device grant record

The authority verifies candidates only against this protected record (the
`M-R1` managed device policy input). All fields are required, duplicate JSON
keys are rejected, and there are no defaults:

```json
{
  "v": 1,
  "grants": [
    {
      "grant": "ffeeddccbbaa99887766554433221100",
      "device_instance": "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1",
      "inputs": [
        {
          "actual_input": "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1",
          "capability": "microphone",
          "source": "00112233445566778899aabbccddeeff"
        },
        {
          "actual_input": "d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3",
          "capability": "non_microphone_capture",
          "source": null
        }
      ]
    }
  ]
}
```

| Field | Type | Constraint |
| --- | --- | --- |
| `v` | integer | Exactly `1`. |
| `grants` | array | May be empty (fail-closed); each `grant` and `device_instance` is unique. |
| `grants[].grant` | 32 lowercase hex | Current managed device grant identifier. |
| `grants[].device_instance` | 32 lowercase hex | Actual device instance matched by the card's grant; unique in the current record. |
| `grants[].inputs` | array | May be empty for a playback-only card; each `actual_input` is globally unique across the record. |
| `inputs[].actual_input` | 32 lowercase hex | Actual device/driver capture input identifier. |
| `inputs[].capability` | string | `microphone` or `non_microphone_capture`. |
| `inputs[].source` | 32 lowercase hex or `null` | Required non-null for `microphone`; required explicit `null` for `non_microphone_capture`. |

An empty or invalid device grant record, or any change to it, withdraws the
current catalog and closes the active exchange connections; `luwe-audiod` must
submit a candidate against the new record.

## Managed graph binding record (`graph_bindings_path`)

The `C-R4-P-M-B` managed graph registrar maps the actual card and capture
input objects the managed PipeWire backend opened under one current grant. It
is a separate protected record at the deployment-fixed `graph_bindings_path`
(required, normalized `/run` absolute path, no default, distinct from
`grants_path` and `device_grants_path`). Deployment must isolate write and
directory-replacement capability: **only the managed registrar unit writes**;
`luwe-audiod` and the grant authority read only (group `luwe-audiod`, record mode `0640` inside a registrar-owned `0750` directory); a symlink or a path writable by another subject is rejected. The file itself grants no device, graph
management or media permission.

The record is:

```json
{
  "v": 1,
  "group_generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "registrar_generation": "1a1b1c1d1e1f20010203040506070809",
  "cards": [
    {
      "serial": 100,
      "grant": "ffeeddccbbaa99887766554433221100",
      "device_instance": "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1",
      "binding_generation": "3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a"
    }
  ],
  "inputs": [
    {
      "serial": 200,
      "card_serial": 100,
      "actual_input": "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1",
      "binding_generation": "3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b"
    }
  ]
}
```

All fields are required, there are no defaults, extra fields and duplicate
JSON keys are rejected, and `null` is never accepted for a field in this
record. An empty `cards`/`inputs` table is valid and proves no binding; the
registrar does not add default entries.

| Field | Type | Constraint |
| --- | --- | --- |
| `v` | integer | Exactly `1`, independent of the catalog and exchange versions. |
| `group_generation` | 32 lowercase hex | Verified current C-R5-S/E group generation. Readers verify it matches the candidate group generation and belongs to the same admission as the current registrar instance. |
| `registrar_generation` | 32 lowercase hex | System-manager-proven `InvocationID` of the current registrar unit. Readers verify it equals the active registrar unit's current instance; a record cannot self-attest currency. |
| `cards[].serial` | `uint64` | `object.serial` of the card in this group's managed PipeWire server; unique within cards and across inputs. |
| `cards[].grant` | 32 lowercase hex | Current managed device grant; unique and matching a current device grant. |
| `cards[].device_instance` | 32 lowercase hex | Actual device instance matching **that** grant's `device_instance`; unique. |
| `cards[].binding_generation` | 32 lowercase hex | Registrar-allocated non-reused generation for the card binding; kept while binding and source are unchanged. |
| `inputs[].serial` | `uint64` | `object.serial` of the hardware capture endpoint in the same server; unique across cards and inputs. |
| `inputs[].card_serial` | `uint64` | Must name the real parent card binding's `serial` in this record. |
| `inputs[].actual_input` | 32 lowercase hex | Unique and belonging to that parent card grant's inputs. |
| `inputs[].binding_generation` | 32 lowercase hex | Registrar-allocated non-reused generation for the input binding; kept while binding and source are unchanged. |

The managed observer carried by the PipeWire backend generation opens the
granted ALSA nodes and reports its proven-binding observation to the registrar
over the protected `backend_socket` (`SOCK_SEQPACKET`, `0660` in a `0750`
directory). That observation carries the actual opened card/input
`object.serial`, the granted `grant` / `device_instance` / `actual_input`
association, the explicit source, direction `capture` and `profile_revision`.
The authorization and device-grant inputs are protected read-only records;
the registrar is the only writer of `graph_bindings_path`. It is internal to
the release wiring: it is not part of the exchange `candidate` envelope, the
catalog snapshot v2 or the gate state v1 wire format, and no version is bumped
for it.

The observer never signs a binding from ordinary graph attributes alone. The
M-R1 authorization result names each granted node with its kernel device
identity (`card_device`/`node_device`: `major`, `minor` and the canonical
`/sys/devices/...` instance path and the opened device node's `node_inode`).
The observer opens the node with `O_NOFOLLOW`, derives the kernel identity from
`fstat`, `/sys/dev/char` and the node inode, and requires equality with the
authorization identity, so the same ALSA card number or path with a different
device instance or recreated node inode is rejected. The managed PipeWire
process (`pipewire.unit` `MainPID`) must hold an fd for the exact authorized
node (matching `/proc/<pid>/fdinfo` inode and fd link), the graph card object
must carry the exact node path and card number, each capture input node must
carry `device.id` equal to the card object's real `id`, and for an ALSA
capture node the kernel PCM substream must be `OPEN` with `owner_pid` equal to
the backend PID. The node's runtime state must be `running` or `idle`. A
missing parent id, an unopened granted device, an ordinary-property match
without a backend open used by that object, a different process owning the
PCM stream, or a swapped device instance never registers.

### Generation rules

- The registrar registers only currently proven bindings. Before an active route
  or profile switch, `luwe-audiod` runs the managed `luwe-audio-graph-change`
  entry as its child; it authenticates to the observer's `before-change` seal
  gate and waits for the registrar to atomically write an intermediate record
  without the affected bindings; only then is the change
  applied. An external unplug or loss of the proof is void as soon as it is
  observed, without waiting for replacement data; a new proof is required
  before a new generation is registered.
- The seal is held, not a one-time table edit: the registrar remembers the
  withdrawn card/input proofs and refuses to re-register any observation whose
  proof is still the sealed pre-change proof. A switch failure or a stale
  ongoing observation therefore cannot restore the affected binding; only a
  genuinely new proof (for example a changed profile/source revision, or a new
  grant/device instance) registers a fresh generation. The shipped managed
  switch entry (`graph_change::apply_managed_graph_change`) sends the seal,
  verifies the protected record readback (affected bindings gone, unrelated
  kept) and only then applies the change.
- The registrar independently enforces an observation freshness deadline
  (`observation_max_age_ns`): if the observer stops producing fresh proven
  observations (for example a stalled graph probe), the record is withdrawn
  and stays closed until a fresh observation arrives. The observer's graph
  probe has its own bounded failure deadline (`graph_probe_timeout_ms`) and
  still serves the seal gate while probing.
- Unplug/replug, re-grant or loss of device-instance continuity re-verifies the
  actual device grant. A fault-group generation change or card/endpoint object
  rebuild never inherits an old graph binding.
- A profile or actual hardware source switch **renews the affected
  `binding_generation` even when `object.serial` does not change**. Unrelated
  bindings keep their generation.
- Device facts unchanged do not make the registrar rewrite
  `device_grants_path` for a graph-only change.
- `binding_generation` is not a C-R2 Ref. Receivers must treat any change as a
  new binding and any unreachable current record as loss of proof for all paths
  depending on it.

### Authority-side independent binding verification

The authority does not accept candidate graph keys as device identities and
does not trust the record's self-reported generations. For every candidate it
independently:

1. verifies the current `graph_bindings_path` schema, its `registrar_generation`
   against the active registrar unit's current manager-reported instance, and
   `group_generation` against the candidate's verified group generation;
2. looks up the candidate `grant` in the current `device_grants_path`, then
   requires a current card binding matching **both** that `grant` and that
   grant's `device_instance`;
3. requires each candidate hardware endpoint's `actual_input` to belong to that
   parent card grant and to have a current input binding whose `card_serial` is
   that card binding's `serial`.

If **any** candidate association is unproven (wrong instance, missing binding,
cross-card input, superseded/stale record, non-unique serial, input outside the
card grant, invalid capability/source combination, extra/duplicate fields or
keys, or non-current group/registrar generation), the authority rejects the
**whole candidate** with `not_authorized` (or `authority_unavailable` when the
binding input or current generations cannot be read), registers nothing and
publishes no snapshot. `device_instance` never appears in a candidate.

At the registration point the authority independently re-reads both current
protected records and confirms the bindings and the decided device facts used
by the candidate are still current, including the input `capability` and
`source` that determine the snapshot kind and upstream set. If a binding was
withdrawn, its generation changed, or those grant facts changed after the
candidate was reported, the old receipt is not admitted; `luwe-audiod` must
resubmit with a higher `graph_revision`. Retransmitting the old
`graph_revision` with unchanged candidate content after a binding change is a
`conflict`, not an idempotent receipt. After a valid withdrawal, the same
`graph_revision` remains a `conflict`; only a higher `graph_revision` can
register fresh evidence.

Withdrawal/replacement and the registration commit have an explicit order:
the registrar replaces or removes the record while holding an exclusive lock on
the verified protected directory, and the authority holds the shared lock
across its final readback, catalog write, in-memory commit and reply (with a
final readback right before the commit). A legal registrar withdrawal cannot
interleave between the last readback and the commit; a change that is not
ordered by that lock is caught by the final readback and the candidate is
rejected without writing or publishing an invalidated snapshot.

When a candidate keeps the same graph key while a card binding generation, an
input binding generation or the actual input changed, the authority replaces
only the affected C-R2 Ref `generation` and keeps unchanged objects' Refs.
Graph key renewal is treated as a new object with a new Ref; it never inherits
the old Ref. For a software endpoint, the full proven upstream relation and
the affected input/card binding generations decide whether its Ref generation
must be renewed, not just the hardware microphone Ref list: a line-input
source with no microphone ancestors still renews its downstream software Ref
when its upstream binding changes, while an unrelated software source keeps
its Ref.

### Protected file and failure behavior

- Readers walk every component from `/` and open with `O_NOFOLLOW |
  O_DIRECTORY`, reject symlinked ancestors or targets, reject non-canonical
  path aliases, reject a non-regular file, and reject a direct parent owned by
  another identity or any non-sticky ancestor writable by group/world. In
  production a higher ancestor must also be owned by root or the expected
  protected owner: an owner of a higher directory can rename or delete entries
  in that directory even without group/world write bits, so another identity
  (including `nobody`/overflow uid) owning an ancestor is rejected. Only the
  explicit user-namespace test helper uses a different owner policy. They
  reject records with group/world write bits. Writes use directory-relative
  atomic replacement on the same verified chain. No pre-opened old file or
  cached record may skip the current check.
- A missing, unreadable, invalid, stale-generation, group-mismatched, or
  registrar-instance-changed record withdraws the catalog and closes the
  exchange connections; affected capture paths stay closed until fresh proof.
  A valid replacement or legal withdrawal of a current record also withdraws
  the affected old catalog evidence immediately, without waiting for a new
  candidate, while unrelated unchanged paths stay published.
- An unrelated, still-current valid revision of the binding record does not
  interrupt unrelated catalog entries. A profile switch on one card changes
  only that card's and its inputs' generations; independent objects keep their
  Ref.
- A software source with a proven self-generated sample (no hardware upstream)
  does not depend on any hardware card: losing the last unrelated card withdraws
  that card's evidence but keeps the self-generated software endpoint readable
  with its existing Ref instead of withdrawing the whole catalog.
- A full withdrawal (for example the last card and every dependent software
  upstream losing proof, or a missing/invalid record) retires the withdrawn
  software endpoint generations as well as hardware refs. After recovery with a
  higher `graph_revision`, resubmitting an old software Ref generation is a
  `conflict`; only a fresh generation is accepted.
- `luwe-audiod` performs its own local verification against the actual graph
  and both protected records before and at its admission point; receiving a
  snapshot never replaces that check. The exchange `candidate` envelope,
  catalog snapshot v2 and gate state v1 wire formats are unchanged — no field
  is added and no version is bumped. A deployment that supports only the v2
  messages without this binding wiring cannot provide this proof and keeps
  affected capture paths closed.

## Candidate submission (audiod -> grant authority)

`luwe-audiod` first holds effect gates closed for a new candidate and submits
the candidate over the authenticated exchange connection. The candidate is not
a device fact; the authority derives every kind, source and `upstream_microphones`
entry from the current device grant record and the candidate's source
relations. All fields are required, extra fields are rejected, duplicate JSON
keys are rejected, and there are no defaults.

```json
{
  "v": 2,
  "op": "candidate",
  "id": "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
  "group_generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "graph_revision": 1,
  "cards": [
    {
      "graph_card": {
        "group_generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "instance": "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1"
      },
      "grant": "ffeeddccbbaa99887766554433221100"
    }
  ],
  "hardware_endpoints": [
    {
      "graph_endpoint": {
        "group_generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "instance": "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
      },
      "graph_card": {
        "group_generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "instance": "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1"
      },
      "actual_input": "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1"
    }
  ],
  "software_endpoints": [
    {
      "graph_endpoint": {
        "group_generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "instance": "b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5"
      },
      "endpoint_ref": {
        "kind": "capture_endpoint",
        "id": "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1",
        "generation": "e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2"
      },
      "upstream_inputs": [
        {
          "actual_input": "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1",
          "source": "00112233445566778899aabbccddeeff"
        }
      ]
    }
  ]
}
```

| Field | Type | Constraint |
| --- | --- | --- |
| `v` | integer | Exactly `2`. |
| `op` | string | Exactly `"candidate"`. |
| `id` | 32 lowercase hex | Caller-generated request identifier; echoed in the reply. |
| `group_generation` | 32 lowercase hex | Verified current C-R5-S/E group generation. All graph keys in the candidate must use this value. |
| `graph_revision` | `uint64` | Monotonic in the current audiod instance and never wrapping. Higher revisions replace the catalog; lower revisions are `stale_revision`; the same revision with identical content is idempotent; the same revision with different content is `conflict`. |
| `cards` | array | Playable cards; each `graph_card` is unique and each `grant` is unique and current in the managed device grant record. |
| `cards[].graph_card` | graph key | `{group_generation, instance}` with the candidate group generation; `instance` is allocated by audiod, not reused within the group and unique across cards and endpoints. |
| `cards[].grant` | 32 lowercase hex | Current managed device grant identifier matching the actual device instance. |
| `hardware_endpoints` | array | Hardware capture inputs. Each `graph_endpoint` and `actual_input` is unique; `graph_card` must match a candidate card; `actual_input` must belong to that card's grant. |
| `hardware_endpoints[].actual_input` | 32 lowercase hex | Actual input identifier that the authority resolves against the card grant's proven inputs. |
| `software_endpoints` | array | Software capture endpoints. The C-R2 `capture_endpoint` Ref is assigned by audiod; the authority confirms the graph instance and source relation. |
| `software_endpoints[].endpoint_ref` | `Ref` | `{"kind":"capture_endpoint","id":32hex,"generation":32hex}`; unique within the snapshot; for an unchanged graph instance the same Ref is retained, and a changed upstream relation must use a new generation. |
| `software_endpoints[].upstream_inputs` | array | Reachable actual input edges, no duplicate `actual_input`. Each must match a candidate hardware endpoint and its proven `source` (the explicit `source` in the candidate must equal the proven source; non-microphone inputs use `null`). |
| `upstream_inputs[].source` | 32 lowercase hex or `null` | Required explicit value; must match the proven device source. |

A graph key is `{group_generation, instance}`; both fields are 32 lowercase
hex. Graph keys are private to audiod and the authority, never appear in public
projections, and can never be used as a `Ref`, device grant or `source`.

## Snapshot reply and catalog snapshot (grant authority -> audiod/publisher)

For an accepted candidate the authority atomically registers the catalog
snapshot, writes the protected `grants_path` copy, and replies on the same
authenticated connection. The `id` echoes the candidate `id`. The `snapshot`
object is also the exact JSON stored at `grants_path` (without the envelope).

```json
{
  "v": 2,
  "op": "snapshot",
  "id": "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
  "snapshot": {
    "group_generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "graph_revision": 1,
    "revision": 1,
    "cards": [
      {
        "card_ref": {
          "kind": "audio_card",
          "id": "0102030405060708090a0b0c0d0e0f10",
          "generation": "2122232425262728292a2b2c2d2e2f30"
        },
        "graph_card": {
          "group_generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "instance": "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1"
        },
        "grant": "ffeeddccbbaa99887766554433221100"
      }
    ],
    "endpoints": [
      {
        "endpoint_ref": {
          "kind": "capture_endpoint",
          "id": "1112131415161718191a1b1c1d1e1f20",
          "generation": "3132333435363738393a3b3c3d3e3f40"
        },
        "graph_endpoint": {
          "group_generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "instance": "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
        },
        "kind": "hardware_microphone",
        "card_ref": {
          "kind": "audio_card",
          "id": "0102030405060708090a0b0c0d0e0f10",
          "generation": "2122232425262728292a2b2c2d2e2f30"
        },
        "graph_card": {
          "group_generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "instance": "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1"
        },
        "source": "00112233445566778899aabbccddeeff",
        "upstream_microphones": []
      },
      {
        "endpoint_ref": {
          "kind": "capture_endpoint",
          "id": "5152535455565758595a5b5c5d5e5f60",
          "generation": "6162636465666768696a6b6c6d6e6f70"
        },
        "graph_endpoint": {
          "group_generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "instance": "b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4"
        },
        "kind": "hardware_non_microphone",
        "card_ref": {
          "kind": "audio_card",
          "id": "0102030405060708090a0b0c0d0e0f10",
          "generation": "2122232425262728292a2b2c2d2e2f30"
        },
        "graph_card": {
          "group_generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "instance": "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1"
        },
        "source": null,
        "upstream_microphones": []
      },
      {
        "endpoint_ref": {
          "kind": "capture_endpoint",
          "id": "7172737475767778797a7b7c7d7e7f80",
          "generation": "8182838485868788898a8b8c8d8e8f90"
        },
        "graph_endpoint": {
          "group_generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "instance": "b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5"
        },
        "kind": "software",
        "card_ref": null,
        "graph_card": null,
        "source": null,
        "upstream_microphones": [
          {
            "kind": "capture_endpoint",
            "id": "1112131415161718191a1b1c1d1e1f20",
            "generation": "3132333435363738393a3b3c3d3e3f40"
          }
        ]
      }
    ]
  }
}
```

All snapshot fields are required, no field has a default, `null` cannot be
omitted for nullable fields, and arrays cannot repeat a Ref. Card and endpoint
tables each have bijective uniqueness for both `Ref` and graph key; graph-key
`instance` values are unique across both tables within the group generation.

| Field | Type | Constraint |
| --- | --- | --- |
| `group_generation` | 32 lowercase hex | Current verified group generation. |
| `graph_revision` | `uint64` | The accepted audiod graph revision this snapshot belongs to. |
| `revision` | `uint64` | Monotonic in the current authority instance and never wrapping; incremented on every accepted registration. |
| `cards[].card_ref` | `audio_card` Ref | Authority-issued C-R2 Ref; unique in the table. |
| `cards[].graph_card` | graph key | Unique in the table and matched by referencing hardware endpoints. |
| `cards[].grant` | 32 lowercase hex | Current device grant. |
| `endpoints[].endpoint_ref` | `capture_endpoint` Ref | Hardware Refs are issued by the authority; software Refs are audiod's and confirmed by the authority. Unique in the table. |
| `endpoints[].graph_endpoint` | graph key | Unique in the table. |
| `endpoints[].kind` | string | `hardware_microphone`, `hardware_non_microphone` or `software`. |
| `endpoints[].card_ref` | `audio_card` Ref or `null` | Hardware kinds: non-null, exactly one current card entry. `software`: explicit `null`. |
| `endpoints[].graph_card` | graph key or `null` | Hardware kinds: non-null and equal to that card entry's `graph_card`. `software`: explicit `null`. |
| `endpoints[].source` | 32 lowercase hex or `null` | `hardware_microphone`: non-null proven source. `hardware_non_microphone`: explicit `null`. `software`: explicit `null`. |
| `endpoints[].upstream_microphones` | array of `capture_endpoint` Refs | Hardware kinds: `[]`. `software`: complete set of current hardware microphones reachable from the endpoint, each naming a `hardware_microphone` entry in the same snapshot, no duplicates; `[]` when no hardware microphone is reachable. |

### Kind-specific rules

| `kind` | `card_ref` / `graph_card` | `source` | `upstream_microphones` |
| --- | --- | --- | --- |
| `hardware_microphone` | Non-null, exactly one current card entry and matching graph key | Non-null proven source | `[]` |
| `hardware_non_microphone` | Non-null, exactly one current card entry and matching graph key | Explicit `null` | `[]` |
| `software` | Both explicit `null`; no hardware parent | Explicit `null` | Current `hardware_microphone` Refs reachable from the endpoint, possibly `[]` |

The authority does not accept a line input as non-microphone on name, mute
state, empty list or missing field alone; the `non_microphone_capture`
capability in the managed device grant record is required.

### Ref and generation issuance

The authority issues `AudioCard` and hardware `CaptureEndpoint` C-R2 Refs.
Each newly allocated `id` and `generation` is an independent random 128-bit
opaque value represented as 32 lowercase hex characters and never reused.
For an unchanged object in the same graph instance (same graph key, grant,
card Ref generation, source and kind) the authority keeps the exact Ref so
unrelated catalog revisions do not interrupt subscriptions. A profile or
source change that keeps the graph key replaces the affected Ref generation;
a replaced or rebuilt object (new graph key) receives a new Ref and does not
inherit the old Ref. A software endpoint keeps its supplied Ref while its
reachable microphone set is unchanged, and must change its generation when the
relation changes.

## Read-only publisher subscription

The physical gate publisher connects to the same exchange socket and sends:

```json
{"v": 2, "op": "subscribe", "id": "1234567890abcdef1234567890abcdef"}
```

It is read-only: a `candidate` from the publisher identity, or a `subscribe`
from the audiod identity, is rejected. After `subscribe`, the authority sends:

- the current `snapshot` message (same schema as above, `id` equal to the
  subscribe `id`) when a catalog exists; otherwise an `error` with
  `code="authority_unavailable"` and the subscribe `id` (the connection stays
  subscribed so a later snapshot is pushed);
- every subsequently accepted catalog revision as a `snapshot` message on the
  same connection, reusing the subscribe `id`;
- on withdrawal (device grant change/unavailability), the authority closes the
  publisher connection, which invalidates the catalog.

A second packet on a subscribed publisher connection closes it as a protocol
violation. The publisher applies a snapshot only when its schema and all
kind/uniqueness rules validate, its `revision` is monotonic compared with the
connection's previous snapshot, the protected `grants_path` copy parses to the
same snapshot, and the authority's current manager-reported unit instance and
pidfd still match the connection. It closes every affected gate subscription
immediately when the catalog is withdrawn, disconnected, invalid, mismatched
or generated by a replaced authority instance. An unrelated catalog revision
closes only subscriptions whose target no longer resolves to the same gate
wiring; unaffected subscriptions continue.

## Error messages

```json
{"v": 2, "op": "error", "id": "0f1e2d3c4b5a69788796a5b4c3d2e1f0", "code": "invalid_argument"}
```

`id` echoes the request identifier when it could be parsed and is `null`
otherwise. Errors do not change any catalog state.

| `code` | Meaning |
| --- | --- |
| `invalid_argument` | Malformed/duplicate JSON, wrong `v` type, missing/extra fields, bad types, invalid graph keys/Refs, duplicate graph keys or inputs, or a shape-invalid candidate. |
| `protocol_mismatch` | `v` is not the integer `2`. |
| `unsupported` | Unknown `op`. |
| `not_authorized` | The connection identity is not allowed for that operation, or a candidate object, grant, actual input, source or software upstream edge cannot be proven from the current managed device grant record. |
| `stale_revision` | `graph_revision` is lower than the current audiod instance's accepted revision. |
| `conflict` | Same `graph_revision` with different candidate content, unstable/retired software endpoint Ref, or reuse of a previously used identifier. |
| `authority_unavailable` | The authority has no managed device grant record, could not write the protected catalog copy, or has no current catalog yet for a subscription. |

Malformed JSON, duplicate keys, non-object packets, wrong credentials,
descriptors and instance changes close the connection. A valid JSON error
response is sent first when a request identifier can be parsed.

## Loss of proof and recovery

- Disconnect, authority unit-instance change, authority process exit, catalog
  schema/copy invalidity, revision mismatch or `grants_path` mismatch stops use
  of the affected catalog evidence immediately; old files, snapshots and
  cached values are never reused.
- `luwe-audiod` rechecks the current catalog against its actual graph and
  grants at its co-ordered admission point; receiving a snapshot does not skip
  local verification. On any loss of proof it closes affected capture gates,
  returns `authority_unavailable` for contemporary open requests, voids
  existing Capture Leases/offers and does not reuse old fds.
- Recovery requires a new authenticated connection, a current verified
  candidate registered by the authority, a fresh publisher subscription and
  snapshot, and an explicit new capture request.
- A v1 `grants.json`, a v1 symbol or a legacy label is never accepted as proof.

## Gate socket boundary

The publisher's gate state socket is unchanged v1: the `watch`/`state` packet
fields, `sequence`, `observed_at_ns`, `publisher_generation` and `state`
semantics remain as documented in [`audio-mic-gate.md`](audio-mic-gate.md).
Only the source of `card`, `endpoint` and `source` changes: they are the
authority-issued v2 Refs and proven source from the current catalog. The
publisher provides gate readback only for an exact `hardware_microphone`
endpoint match (current card entry, card graph key, endpoint generation and
source plus static `sources[]` wiring). Software and non-microphone hardware
endpoints are never served gate state; `luwe-audiod` resolves their
applicability from the snapshot fields and its own graph trace.
