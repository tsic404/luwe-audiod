# Managed graph bindings (C-R4-P-M-B production wiring)

This page covers the managed graph binding delivery at frozen design
`tsic/luwe-design@77aa7ee97b4b89be2c6ed46b4056fc8cf6bda307` (`C-R4-P-M-B`,
`AC-R5-P` / `TC-R5-P`): object-level open evidence, the real managed change
entry, and the M-R1 device policy publication entry. The grant authority,
microphone gate, v2 catalog exchange and graph registrar are shipped from
`mic-gate/` in this repository; see
[`audio-mic-gate.md`](audio-mic-gate.md),
[`audio-grant-authority.md`](audio-grant-authority.md),
[`audio-graph-registrar.md`](audio-graph-registrar.md),
[`../ref/audio-grant-catalog.md`](../ref/audio-grant-catalog.md) and
[`../ref/audio-mic-gate.md`](../ref/audio-mic-gate.md).

## Installed files

| Path | Purpose |
| --- | --- |
| `/usr/bin/luwe-audio-graph-observer` | Managed PipeWire backend observer. Reads the protected producer config (default `/etc/luwe/audio-graph-producer.json`), derives object-level proven bindings from the actual graph and M-R1 authorization, reports `observe`/`unavailable` to the registrar over the backend socket and serves the before-change seal gate. |
| `/usr/bin/luwe-audio-device-policy` | M-R1 audio device policy entry. Proves each capture input's category from actual device/driver facts, allocates `grant`/`device_instance`/`actual_input` and microphone `source`, pins the granted ALSA nodes through an `O_PATH` reference for their kernel identity, and writes `device_grants_path` + `backend_authorization_path` under the co-ordered protected write protocol. |
| `/usr/lib/systemd/system/luwe-audio-graph-observer.service` | Observer unit carried by `luwe-audio-pipewire.service`; runs as `luwe-audiod:luwe-audiod` with `RuntimeDirectory=luwe/audio-graph-producer` (`0710`) and `ProtectSystem=strict`. |
| `/usr/lib/systemd/system/luwe-audio-pipewire.service.d/20-luwe-graph-observer.conf` | Makes the managed PipeWire backend unit want the observer. |
| `/usr/lib/tmpfiles.d/luwe-audiod.conf` | Creates the root-owned, non-group/world-writable `/run/luwe` and `/run/luwe/audio-device` directories so the protected authorization path passes the directory-ownership check on boot. |
| `/usr/share/luwe/audio-graph/producer.json.example` | Example protected deployment configuration (`producer.unit` = `luwe-audio-graph-observer.service`). |

The protected `graph_bindings_path` record (`/run/luwe/audio-graph/bindings.json`)
is written only by `luwe-audio-graph-registrar` in this repository's `mic-gate/`
package; `luwe-audiod`, the observer, the change entry and the grant authority
read it. `device_grants_path` and `backend_authorization_path`
are owned and written by the M-R1 device policy (root). The authorization
result is written `0640` with its group set to the managed audio account's
primary group (`producer.uid`), so the unprivileged `luwe-audiod` observer can
read it while the file stays root-owned; device grants remain `0644`
root-owned. `luwe-audiod`, the observer and the grant authority read them.
None of these paths follow symlinks, and every protected directory component
must be owned by root or the declared writer and not group/world writable.

## Object-level open proof

`build_proven_binding` (`src/graph_bindings.rs`) signs a card or input only
when:

- the M-R1 authorization entry matches the current device grant
  (`grant` + `device_instance`);
- the granted node's kernel identity is inspected through an
  `O_PATH|O_NOFOLLOW` reference (`fstat` + `/sys/dev/char/<major>:<minor>`,
  including `node_inode`) and equals the authorization result; this pins the
  lifecycle inode without opening the ALSA driver, so an active capture PCM
  held by PipeWire does not answer with `EBUSY` and the unprivileged observer
  needs no raw device read grant;
- a managed backend process holds the exact node identity in its fd table
  (`/proc/<pid>/fd` link target + `/proc/<pid>/fdinfo` inode); both managed
  holders are checked independently so WirePlumber may hold the card control
  node while PipeWire holds the capture PCM node;
- exactly one graph device object carries the real PipeWire ALSA device
  properties: its normalized `device.sysfs.path` is the card directory that
  contains the authorized control node, `api.alsa.card` (or `alsa.card`)
  matches the card number, and the current `info.params.Profile` entry is
  present; exactly one capture node object has its real parent `device.id`,
  `api.alsa.pcm.card` (or `alsa.card`) equal to the card, `alsa.device`
  equal to the device, `api.alsa.pcm.stream=capture`, and a unique
  `object.serial`;
- the object is actually used: `state=running`, or `state=idle` with an active
  link; and the kernel PCM substream (open/prepared/running; not closed,
  missing or suspended) corroborates the open. The observer never claims the
  open from a driver open of its own; the backend's fd table plus the live
  substream are the open evidence.

Names, ordinary graph properties, ALSA card numbers and unopened nodes never
sign. `profile_revision` hashes only current Profile/source facts from the
real object shape: the device's normalized `device.sysfs.path`, ALSA card and
`api.alsa.path`, current `info.params.Profile` names and optional
`Props.profile`; and the node's media class, `device.id`, ALSA card/device/
PCM stream, `api.alsa.path`, `device.profile.name`, `card.profile.device`,
`object.path` and current Profile names. An unrelated property, description,
nickname or volume/mute change keeps the revision while a real Profile switch
changes it even when `object.serial` is unchanged.

## Managed change entry

`SystemBackend::set_profile`, `switch_route` (capture) and `set_session_default`
route the actual graph write through `luwe-audio-graph-change` when the
protected producer config is installed (`LUWE_AUDIOD_GRAPH_PRODUCER_CONFIG`,
default `/etc/luwe/audio-graph-producer.json`). The command is wrapped as:

```text
luwe-audio-graph-change --cards <csv> --inputs <csv> -- <apply command...>
```

Before any mutation the entry re-reads and validates the protected
`graph_bindings_path` record (`ManagedGraphChange::verified_bindings`). A
missing or malformed record refuses the change without applying the graph
command; a rejected seal or a failed apply returns an error and leaves the
affected bindings sealed. Unconfigured deployments keep the legacy direct
write path.

## M-R1 device policy entry

```sh
luwe-audio-device-policy [--config <path>] grant --card /dev/snd/controlC0 \
    --input microphone:/dev/snd/pcmC0D0c
luwe-audio-device-policy [--config <path>] revoke <grant>
luwe-audio-device-policy [--config <path>] revalidate
luwe-audio-device-policy [--config <path>] list
```

The policy runs as root, takes `group_generation` from
`LUWE_AUDIOD_SUPERVISOR_GROUP`, and holds the exclusive advisory lock on the
`device_grants_path` directory across both record replacements. That is the
same directory lock the grant authority holds shared across its final readback
and commit. The authorization record gets the primary group of the managed
audio account declared by `producer.uid`, so the observer can read the
protected result after the root-owned policy writes it. `revalidate` re-proves
every granted node's kernel identity through an `O_PATH` reference and
withdraws any grant whose identity or capability proof no longer holds. An
occupied capture PCM still has a valid kernel identity, so a managed backend
holding the device does not withdraw its grant. `list` reads the protected
grant record without running startup revalidation or rewriting either record.

The requested `<capability>` on each `--input` is only a claim. `grant` asks
`SystemInputCapabilityProbe` to prove the category from the kernel driver's own
device description before allocating `source`:

- HDA codecs are read from `/proc/asound/card<N>/codec#*`: input-capable pins
  currently configured as inputs are classified by the `Pin Default` device
  field (`AC_DEFCFG_DEVICE`: Mic In and Telephony are microphone-capable; Line
  In, Aux, CD, SPDIF In and Digital In are positive non-microphone inputs).
- USB Audio devices are read from the USB `descriptors` file above the card's
  sysfs device: AudioControl input terminals are classified by their
  `wTerminalType` (microphone/headset types versus line/external non-microphone
  types).

Display names, mute state, card defaults and missing/ambiguous driver facts
are never proof. A request that contradicts the driver facts fails with
`invalid_argument`; a device whose category cannot be positively proven fails
with `authority_unavailable`. Neither writes the protected records. `start`
and `revalidate` repeat the capability proof for every stored input.

When `start` finds an authorization record from another `group_generation`
(for example after a managed group restart), it revalidates the grants and
republishes the surviving entries under the current generation instead of
leaving the old-generation record in place for the graph observer to reject.

## Unverified at this anchor

The graph fixtures match the object shape emitted by PipeWire 1.6.12 /
WirePlumber 0.5.21 `pw-dump` (including a checked-in real `pw-dump` capture
shape for the mounted HDA card): Device `device.sysfs.path`, `api.alsa.card`,
`api.alsa.path`, and source node `device.id`, `alsa.card`, `alsa.device`,
`api.alsa.pcm.card`, `api.alsa.pcm.stream`, `api.alsa.path`,
`device.profile.name` and `card.profile.device`, with no legacy
`device.path`/`api.alsa.pcm` keys. Tests cover a card control fd held only by
WirePlumber and a capture PCM fd held only by PipeWire, and fail closed when
only one holder is present. The O_PATH proof is exercised against an
unreadable character device and a busy capture-open fixture, and protected
writes assert the authorization group read access without write access. No
live PipeWire/ALSA hardware, real HDA/USB
driver proc/sysfs facts, real `luwe-audio-graph-registrar` or real systemd
deployment was exercised in this repository. The fixtures still use real
host character devices (`/dev/zero`, `/dev/full`, ...), real protected files
and real `SOCK_SEQPACKET` sockets with the graph probe, open proof and
driver-fact roots injected at the boundary.
