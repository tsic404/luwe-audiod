# Managed graph bindings (C-R4-P-M-B production wiring)

This page covers the `luwe-audiod` side of the managed graph binding delivery
at frozen design `tsic/luwe-design@9233c42d88390615335594cd01e92e8fb4d82bb2`
(`C-R4-P-M-B`, `AC-R5-P` / `TC-R5-P`): object-level open evidence, the real
managed change entry, and the M-R1 device policy publication entry.

## Installed files

| Path | Purpose |
| --- | --- |
| `/usr/bin/luwe-audio-graph-observer` | Managed PipeWire backend observer. Reads the protected producer config (default `/etc/luwe/audio-graph-producer.json`), derives object-level proven bindings from the actual graph and M-R1 authorization, reports `observe`/`unavailable` to the registrar over the backend socket and serves the before-change seal gate. |
| `/usr/bin/luwe-audio-device-policy` | M-R1 audio device policy entry. Allocates `grant`/`device_instance`/`actual_input` and microphone `source`, opens the granted ALSA nodes for their kernel identity, and writes `device_grants_path` + `backend_authorization_path` under the co-ordered protected write protocol. |
| `/usr/lib/systemd/system/luwe-audio-graph-observer.service` | Observer unit carried by `luwe-audio-pipewire.service`; runs as `luwe-audiod:luwe-audiod` with `RuntimeDirectory=luwe/audio-graph-producer` (`0710`) and `ProtectSystem=strict`. |
| `/usr/lib/systemd/system/luwe-audio-pipewire.service.d/20-luwe-graph-observer.conf` | Makes the managed PipeWire backend unit want the observer. |
| `/usr/share/luwe/audio-graph/producer.json.example` | Example protected deployment configuration (`producer.unit` = `luwe-audio-graph-observer.service`). |

The protected `graph_bindings_path` record (`/run/luwe/audio-graph/bindings.json`)
is written only by the registrar in the `luwe` package; `luwe-audiod` and the
grant authority read it. `device_grants_path` and `backend_authorization_path`
are owned and written by the M-R1 device policy (root); `luwe-audiod`, the
observer and the grant authority read them. None of these paths follow
symlinks, and every protected directory component must be owned by root or the
declared writer and not group/world writable.

## Object-level open proof

`build_proven_binding` (`src/graph_bindings.rs`) signs a card or input only
when:

- the M-R1 authorization entry matches the current device grant
  (`grant` + `device_instance`);
- the granted node opens (`O_NOFOLLOW`) and its `fstat` / `/sys/dev/char`
  identity (including `node_inode`) equals the authorization result;
- the managed backend process holds the exact node identity in its fd table
  (`/proc/<pid>/fd` link target + `/proc/<pid>/fdinfo` inode);
- exactly one graph device object carries the authorized `device.path` and
  ALSA card, with an active Profile, and exactly one capture node object has
  its real parent `device.id`, matching ALSA card/device/PCM, and a unique
  `object.serial`;
- the object is actually used: `state=running`, or `state=idle` with an active
  link; and the kernel PCM substream (open/prepared/running; not closed,
  missing or suspended) corroborates the open.

Names, ordinary graph properties, ALSA card numbers and unopened nodes never
sign. `profile_revision` hashes only Profile/source facts (active profile
names, `Props.profile`, ALSA card/device/PCM, media class and device path), so
an unrelated property or volume change keeps the revision while a real Profile
switch changes it even when `object.serial` is unchanged.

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
and commit. `revalidate` re-opens every granted node and withdraws any grant
whose open proof no longer holds.

## Unverified at this anchor

No live PipeWire/ALSA hardware, real `luwe-audio-graph-registrar` or real
systemd deployment was exercised in this repository. The contract fixtures use
real host character devices (`/dev/zero`, `/dev/full`, ...), real protected
files and real `SOCK_SEQPACKET` sockets with the graph probe and open proof
injected at the boundary.
