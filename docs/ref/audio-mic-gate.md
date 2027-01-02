# Physical microphone gate delivery (v1)

> **v1 boundary notice.** The `watch`/`state` wire format on the gate socket
> remains v1 and is unchanged. The v1 grant record (`grants.json`) described
> in this historical document is not positive proof under C-R4-P-M and is not
> accepted by the current publisher. Current deployments use the v2 grant
> catalog and exchange protocol in
> [`audio-grant-catalog.md`](audio-grant-catalog.md); `card`, `endpoint` and
> `source` now come from authority-issued v2 References, and a v1 catalog is
> never used as a fallback.

This is the contract between the release-side physical microphone gate
publisher (`luwe-audio-mic-gate`, shipped from this repository) and its only
consumer, `luwe-audiod`. The publisher owns the physical gate fact for the
managed audio profile; `luwe-audiod` owns reading the published fact, checking
its source and generations, deciding capture admission, closing capture on loss
of proof and protected diagnostics.

`luwe-audiod` only consumes the published physical gate state. It never reads
devices or firmware, never writes the physical gate, and adds no user write
entry for gate state. The publisher never writes a physical gate, never grants
media or device access and never answers with a gate value supplied by the
consumer.

When a deployment has no readable physical microphone gate, the publisher stays
fail-closed: it publishes no `open` evidence. `luwe-audiod` then treats every
applicable microphone capture endpoint as `authority_unavailable` and does not
advertise the microphone as available. That is a compliant deployment result,
not a blocker.

## Protected deployment records

The deployment has two protected records:

- `/etc/luwe/audio-mic-gate.json` — the deployment configuration below.
- the current device grant record named by `deployment.grants_path`, default
  `/etc/luwe/audio-mic-gate/grants.json`.

Both files must be regular files owned by `root` (uid 0), must not be group- or
world-writable, and must live in a `root`-owned parent directory that is not
group- or world-writable and is not a symlink. A symlink final component,
missing file or invalid document is rejected. The publisher runs read-only
against both paths and refuses to start with an invalid deployment
configuration. If a running
deployment configuration or grant record later becomes invalid or unavailable,
the publisher closes every subscription and rejects new watches until a valid
record is installed. Address, authority unit, device-source mapping, current
grants and the freshness bound come only from these protected records, never
from the environment, a request or a user preference.

### Deployment configuration

All fields of `/etc/luwe/audio-mic-gate.json` are required; there are no
defaults:

| Field | Type | Constraint |
| --- | --- | --- |
| `socket.path` | string | Absolute normalized path, at most 107 bytes, not under `/proc`, `/sys` or `/dev`. Its parent directory must be owned by the publisher's runtime identity and must not be group- or world-writable. The publisher binds the `SOCK_SEQPACKET` socket here with owner `publisher.uid`, group `socket.group` and mode `0660`. It also sets the socket directory to mode `0710` with the same owner and group: the consumer group may traverse but not list or write the directory, and unrelated identities cannot traverse it. |
| `socket.group` | string | Existing system group that owns the socket and socket directory with the publisher. The publisher must be a member of this group, and `luwe-audiod` must be a member of it. The `0660` socket mode is intentional and required: a pathname Unix socket connection requires write permission, which the designated group receives. |
| `authority.unit` | string | The publisher's own systemd `.service` unit. The publisher verifies that this unit is active with its own PID as `MainPID` and publishes its system-manager `InvocationID` as `publisher_generation`. |
| `publisher.uid` | integer | Must equal the publisher's effective UID at runtime and must differ from `consumer.uid`. |
| `consumer.unit` | string | `luwe-audiod`'s systemd `.service` unit. |
| `consumer.uid` | integer | UID that owns the accepted connection. The peer PID must equal the active unit's `MainPID` reported by the system manager and is bound to the connection with `pidfd` or an equivalent kernel identity. |
| `max_age_ns` | integer | Positive freshness limit in `CLOCK_BOOTTIME` nanoseconds. Age must be strictly smaller than this value for evidence to be valid. |
| `refresh_ns` | integer | Positive and at most half of `max_age_ns`, so a refresh completes before evidence expires. Upper bound between fresh readbacks on an open connection. |
| `grants_path` | string | Absolute normalized path to the protected current device grant record. Must not be on `/proc`, `/sys` or `/dev`, must not equal `socket.path`, and must satisfy the protected-file rules above. |
| `sources` | array | Static physical-gate wiring for each actual microphone source. May be empty; an empty array matches no target and therefore closes every watch (fail-closed). |

Each `sources[]` entry contains only static wiring:

| Field | Type | Semantics |
| --- | --- | --- |
| `source` | 32 lowercase hex | Opaque 128-bit value identifying the actual microphone source. Card numbers, device names and graph node IDs cannot substitute for it. |
| `gates` | Gate array | Non-empty list of physical gates that apply to this source and its endpoints. |

Current card and endpoint generations and the proven device grant are not
static deployment data; they live in the protected grant record below.

### Current device grant record

The managed device or audio authority updates `grants_path` atomically. The
publisher never treats a missing, stale or revoked record as proof:

```json
{
  "v": 1,
  "grants": [
    {
      "grant": "ffeeddccbbaa99887766554433221100",
      "source": "00112233445566778899aabbccddeeff",
      "card": {
        "kind": "audio_card",
        "id": "0102030405060708090a0b0c0d0e0f10",
        "generation": "2122232425262728292a2b2c2d2e2f30"
      },
      "endpoints": [
        {
          "kind": "capture_endpoint",
          "id": "1112131415161718191a1b1c1d1e1f20",
          "generation": "3132333435363738393a3b3c3d3e3f40"
        }
      ]
    }
  ]
}
```

Each grant entry carries a 128-bit `grant`, the 128-bit opaque `source` that
identifies the actual microphone source, the current `AudioCard` reference, and
a non-empty list of current hardware `CaptureEndpoint` references covered by
the same proven device grant. A physical switch covering a whole card or
several inputs lists every affected endpoint; endpoints on the same card are
not assumed to share a gate. Each capture endpoint belongs to exactly one
current grant entry and maps to that grant's source; duplicate grants, repeated
endpoints, an endpoint claimed by two grants, an empty endpoint list or a
malformed reference is invalid. An empty `grants` array is valid but matches no
target, so every watch closes fail-closed.

The publisher watches the grant record's directory and re-reads it on every
poll cycle. When the record changes, is revoked, disappears or becomes invalid,
the publisher immediately closes every active and pending subscription, even
when the static deployment configuration and the physical gate readback remain
unchanged. It never refreshes `open` for an old association. A new card,
endpoint or source generation must be published in the grant record and then
matched by a new subscription with a fresh readback.

### Gate kinds

| `kind` | Fields | Behavior |
| --- | --- | --- |
| `none` | none | No readable physical gate is wired. Every readback is unreadable, which aggregates to `state=unknown`. Never `open`. |
| `sysfs` | `path`, `open`, `blocked` | Reads a read-only hardware/firmware attribute. `path` must be under `/sys/devices/` or `/sys/bus/`, must not be under `/sys/devices/virtual/` and must not cross a `sound` segment. `open` and `blocked` are distinct non-empty tokens without whitespace. The attribute is read fresh on every publish; an I/O error, non-regular file, symlink final component, or any value other than the two tokens is unreadable. |

ALSA mixer controls, PipeWire node or mute state, jack-presence events, device
online state and default configuration are not physical gate proofs and are not
accepted as `sysfs` gate paths (`sound/` trees are rejected). Duplicate gates,
gates with equal `open`/`blocked` tokens, or a source without a gate are
invalid.

`packaging/examples/audio-mic-gate.json` is the current publisher deployment
template and `packaging/examples/audio-grant-catalog.json` is the v2 catalog
example. The old `grants.json` v1 example is removed and rejected; keep
`gates: [{"kind":"none"}]` or empty sources/catalog when no readable gate
exists.

## References

`card`, `endpoint` and the entries in the grant record use the C-R2 `Ref` form:

```json
{"kind":"audio_card","id":"0102030405060708090a0b0c0d0e0f10","generation":"2122232425262728292a2b2c2d2e2f30"}
```

`kind` is the fixed object kind (`audio_card` or `capture_endpoint`). Both `id`
and `generation` are 128-bit opaque identifiers represented on the wire as 32
lowercase hex characters. Short labels such as card numbers, device names,
source labels or graph node IDs are never valid references.

## Transport and identity

- The publisher serves a system-private Unix `SOCK_SEQPACKET` socket in a
  protected directory owned by the publisher and its designated consumer group
  with mode `0710`; the socket itself has mode `0660`. The `0710` directory
  grants group traversal only (no listing or directory write), and `0660`
  grants the designated consumer group read/write access needed to connect.
  Unrelated identities have neither directory traversal nor socket access.
- The publisher authenticates the connection with `SO_PEERCRED`: the peer UID
  must equal `consumer.uid`, and the peer PID must equal the active
  `consumer.unit` instance's `MainPID` as reported by the system manager.
  The publisher binds that PID with `pidfd` (or equivalent kernel process
  identity) when accepting the connection and rechecks the original process
  liveness when accepting a watch, before every publication and on every poll
  tick. Process exit closes the subscription as `consumer_process_exited`; a
  different consumer instance closes it as `consumer_instance_changed`.
- The listening socket enables `SO_PASSCRED`. Every received packet must carry
  `SCM_CREDENTIALS` equal to the fixed connection peer (`pid`, `uid`, `gid`);
  a missing or changed credential closes the connection. This prevents an
  inherited or forwarded control descriptor from changing the subject.
- Any `SCM_RIGHTS` descriptor on a received packet is rejected. The receiver
  takes ownership of descriptors delivered by the kernel before every
  rejection path, including zero-length and truncated packets, and closes them
  instead of leaking file descriptors.
- The publisher verifies its own authority unit instance at startup and while
  serving: the unit must be active, its `MainPID` must equal the publisher PID,
  and its `InvocationID` is the `publisher_generation` published in every state
  packet. Loss of that proof closes every subscription and terminates the
  daemon fail-closed.
- The consumer verifies the socket location, owner UID, group and modes against
  the same protected configuration: a `0660` socket owned by `publisher.uid`
  with `socket.group` inside a protected `0710` directory is valid and
  required. The consumer also binds the publisher's `SO_PEERCRED` PID with
  `pidfd` or equivalent kernel identity, checks that the publisher process
  remains alive, and verifies that `publisher_generation` equals the current
  active `InvocationID` of `authority.unit`. Environment variables are
  discovery only and cannot override any of these values.
- The consumer enables `SO_PASSCRED` on its connection and verifies that every
  received packet carries `SCM_CREDENTIALS` matching the fixed publisher
  connection subject (publisher UID and the publisher unit's `MainPID`), so a
  forwarded or inherited descriptor cannot change the publisher subject.
- Each hardware microphone capture endpoint uses one connection. One
  subscription targets one endpoint; the connection carries a single `watch`
  packet and then only publisher-to-consumer `state` packets.

## Watch packet

The first and only packet sent by the consumer on a connection is:

```json
{"v":1,"op":"watch","card":{"kind":"audio_card","id":"0102030405060708090a0b0c0d0e0f10","generation":"2122232425262728292a2b2c2d2e2f30"},"endpoint":{"kind":"capture_endpoint","id":"1112131415161718191a1b1c1d1e1f20","generation":"3132333435363738393a3b3c3d3e3f40"},"source":"00112233445566778899aabbccddeeff"}
```

Validation is strict: exactly the five fields `v`, `op`, `card`, `endpoint`,
`source`; `v` is the integer `1`; `op` is `"watch"`; `card` and `endpoint` each
contain exactly `kind`, `id` and `generation` with the kinds shown above, and
both `id` and `generation` are 32 lowercase hex characters (128-bit opaque
values); `source` is 32 lowercase hex characters. Missing fields, extra fields,
duplicate JSON keys, another version, another operation, wrong types or an
`"open"`/`"state"` packet sent as the first packet are rejected.

The publisher matches the target against both protected records: a current
grant entry must carry the exact `card` (including generation), `endpoint`
(including generation) and `source`, and `sources[]` must wire the physical
gates for that source. A target with no matching grant or static wiring, a
stale generation, a revoked grant, a different source or an unproven
association closes the connection without sending any evidence. A second
packet of any kind on a connection, or a connection that sends no watch within
5 seconds, is closed.

## State packet

After a matching watch, the publisher performs one fresh readback and sends:

```json
{"v":1,"op":"state","card":{"kind":"audio_card","id":"0102030405060708090a0b0c0d0e0f10","generation":"2122232425262728292a2b2c2d2e2f30"},"endpoint":{"kind":"capture_endpoint","id":"1112131415161718191a1b1c1d1e1f20","generation":"3132333435363738393a3b3c3d3e3f40"},"source":"00112233445566778899aabbccddeeff","publisher_generation":"0102030405060708090a0b0c0d0e0f10","sequence":1,"observed_at_ns":123456789,"state":"open"}
```

All fields are mandatory and appear exactly once:

| Field | Type and semantics |
| --- | --- |
| `v` | Integer `1`. |
| `op` | String `"state"`. |
| `card` | The watched `AudioCard` reference, including its current generation. The consumer rechecks it against current grants and route. |
| `endpoint` | The watched hardware `CaptureEndpoint` reference, including its current generation. The consumer rechecks it against current grants and route. |
| `source` | The watched 128-bit source value as 32 lowercase hex characters; matches the watch and the current grant. |
| `publisher_generation` | 32 lowercase hex `InvocationID` of the active publisher unit instance verified by the system manager. |
| `sequence` | `uint64`; starts at `1` on each connection and increments by exactly one per published packet on that connection. It never continues across connections and never wraps; overflow closes the connection. |
| `observed_at_ns` | `uint64` `CLOCK_BOOTTIME` nanoseconds sampled immediately before the fresh physical gate readback. It is never earlier than the watch receive time, never later than the current time and never decreases on the same connection. A refresh must perform a new readback and carry its new observation time; a cached value is never re-timestamped. |
| `state` | Only `"open"`, `"blocked"` or `"unknown"`. `blocked` wins if any applicable gate is blocked; `open` requires every applicable gate to be confirmed open; anything else is `unknown`. A `none` gate is always unreadable and therefore yields `unknown`. |

`max_age_ns` is strict: the consumer accepts evidence only while
`current_boottime_ns - observed_at_ns < max_age_ns`. The publisher refreshes at
least every `refresh_ns` (which is configured at most half of `max_age_ns`) and
closes the subscription if it cannot publish a fresh observation before
evidence would reach `max_age_ns`. This freshness bound never changes the
500 ms C-R5 accounting/quarantine bound.

## Publication schedule

1. Immediately after a matching watch, the publisher reads every applicable
   gate for the endpoint and sends the first `state` packet with `sequence=1`.
2. On the same connection it keeps reading the gates; it sends a packet when
   the aggregated state changes or when `refresh_ns` since the last published
   observation is reached. Every packet follows a fresh readback.
3. A legal `state=unknown` packet is sent immediately when a gate becomes
   unreadable or proof of the actual source is lost. The consumer treats any
   legal `unknown` as immediate loss of evidence, without waiting for the
   previous `open` packet to age out. The same subscription may later publish a
   newly proven state only after a fresh readback.

No gate event, device-online indication, default configuration, ALSA/PipeWire
mute state or silent capture sample is ever turned into `open`.

## Loss of proof and generation changes

The publisher closes the connection, without sending further evidence, when:

- the consumer connection closes or sends anything after `watch`;
- a received packet lacks matching per-message credentials or carries a
  descriptor (delivered descriptors are released before rejection);
- the original consumer process bound at accept exits (`pidfd` liveness), the
  consumer unit instance changes (`InvocationID` or `MainPID`), or the
  consumer becomes inactive or unverifiable;
- the protected grant record changes, is revoked, disappears or becomes
  invalid, including any grant, source, card generation or endpoint generation
  change (unplug/replug, profile switch or graph rebuild). Old `open` evidence
  is never refreshed even if the static configuration and physical gate
  readback remain unchanged;
- the publisher's own authority instance changes or becomes unverifiable;
- the protected deployment configuration becomes invalid or its static gate
  wiring changes;
- the socket path or authority unit changes (the publisher exits non-zero so
  the system manager restarts it with the new deployment);
- a fresh readback cannot be published before `max_age_ns`, the clock regresses
  below an earlier observation, or the sequence cannot advance without wrap.

After any close, the consumer must not reuse the old value or attach it to a new
target. A changed device grant, source, card or endpoint generation requires a
new subscription for the current reference and a fresh readback. A `watch`
using an old generation no longer matches the current grant and is closed.

Resulting consumer behavior (`luwe-audiod`):

| Published or observed fact | `open_capture` result | `set_privacy_block` readback hardware gate |
| --- | --- | --- |
| Effective `state=open` for the current evidence | Eligible to proceed when other C-R4-F conditions hold | `false` |
| Effective `state=blocked` | `not_authorized` | `true` |
| `state=unknown`, connection closed, expired, sequence/packet invalid, wrong generation/source/subject, revoked grant, or no mapping | `authority_unavailable` | `null` |
| Endpoint proven not to use a hardware microphone (for example a proven line input or software source with no microphone association) | No subscription required; not blocked by physical gate | `null`, and does not block recording |
| Association or actual capture source unproven | `authority_unavailable`; never classified as not-applicable | `null` |

## Consumer verification checklist

`luwe-audiod` performs all of the following on its own side:

1. Read the protected deployment configuration and the protected grant record
   at `grants_path`, applying the same owner, write-bit, regular-file and
   parent-directory protections.
2. Accept the published socket as a `SOCK_SEQPACKET` socket at the declared
   path, owned by `publisher.uid` with group `socket.group` and mode `0660`,
   inside a protected `0710` directory that is not group- or world-writable.
   Mode `0660` is required for the designated group to connect; a directory
   writable by the consumer group or unrelated identities is rejected.
3. Bind the publisher's `SO_PEERCRED` PID with `pidfd` or an equivalent kernel
   identity, check the publisher process remains alive, and require
   `publisher_generation` to equal the active `InvocationID` of
   `authority.unit`; a process exit or changed generation invalidates all prior
   packets immediately.
4. Enable `SO_PASSCRED` and verify each received packet's `SCM_CREDENTIALS`
   matches the fixed publisher connection subject; reject any `SCM_RIGHTS`
   packet.
5. Send one watch per hardware microphone endpoint and require the first
   `state` packet on that connection; verify `card`, `endpoint` and `source`
   match the watch and current grants/route generations.
6. Enforce `sequence` starts at 1 and increments without gaps or wrap, and
   `observed_at_ns` is not before the watch send time, not later than
   `CLOCK_BOOTTIME` now, and non-decreasing on the connection.
7. Enforce age strictly below `max_age_ns`; treat expiry, disconnect, malformed
   packet, revoked grant or legal `unknown` as immediate loss of evidence.
8. Re-subscribe with the current card/endpoint reference after any grant,
   device, card, endpoint, profile or graph generation change; never reuse an
   old ticket, offer or descriptor.
9. Keep the consumer read-only against the physical gate: only consume
   published state, never read devices or firmware, never write the physical
   gate, and provide no user write entry for gate state.
