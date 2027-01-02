# Managed audio graph binding registrar operations

`luwe-audio-graph-registrar` publishes the protected `graph_bindings_path`
record for the TSI-5523 grant authority and `luwe-audiod`. It is the managed
graph registrar named by `C-R4-P-M-B`: the managed WirePlumber generation
carries it, and it atomically replaces only that one JSON record from bindings
proven by the managed backend observer.

`luwe-audio-graph-observer` is carried by the managed PipeWire backend
generation. It reads the M-R1 authorization result, opens the granted ALSA
character devices, reads the actual graph through `pw-dump`, and reports only
opened objects whose device and input association is proven. The observer
checks the kernel device identity (`fstat` + `/sys/dev/char`) against the
authorization's `card_device`/`node_device`, confirms that the managed PipeWire
process actually holds each granted device open via its `/proc/<pid>/fd` open
proof, and requires the graph node's real parent `device.id`. Names, ALSA card
numbers, node numbers or ordinary graph properties never sign an association.
The graph probe and observation freshness have bounded deadlines
(`graph_probe_timeout_ms` and `observation_max_age_ns`); a stalled probe
withdraws the record and keeps the affected paths closed.

The authority reads `graph_bindings_path` read-only and independently verifies
candidate `grant` and `actual_input` associations against both
`device_grants_path` and this record. The record proves graph object identity
and binding generation; it never grants device, graph management or media
access, and the physical gate publisher still consumes only the v2 catalog.

The wire contract and complete schema are in
[`docs/ref/audio-grant-catalog.md`](../ref/audio-grant-catalog.md). The record
schema is version `1`, independent of the catalog and exchange versions.

## Installed files and identities

| Path | Purpose |
| --- | --- |
| `/usr/bin/luwe-audio-graph-registrar` | Registrar daemon. It takes no arguments, reads `/etc/luwe/audio-graph-registrar.json` and requires the supervised `LUWE_AUDIOD_SUPERVISOR_GROUP` group generation. |
| `/usr/bin/luwe-audio-graph-observer` | Managed backend observer. It takes no arguments, reads `/etc/luwe/audio-graph-producer.json`, runs as the managed `luwe-audiod` backend identity and reports observations over the protected backend socket. |
| `/usr/bin/luwe-audio-graph-change` | Managed change entry. Run as a child of the `luwe-audiod` unit; it reads `/etc/luwe/audio-graph-producer.json`, seals the named card/input serials through `change_gate.path`, verifies the protected readback and only then runs the supplied apply command. |
| `/usr/lib/systemd/system/luwe-audio-graph-registrar.service` | System unit bound to `luwe-audio-wireplumber.service` and `luwe-audio-group.target`, running as `luwe-graph-registrar:luwe-audiod`, `Restart=on-failure`, `ProtectSystem=strict`, `RuntimeDirectory=luwe/audio-graph luwe/audio-graph-backend`. |
| `/usr/lib/systemd/system/luwe-audio-graph-observer.service` | Managed backend unit bound to `luwe-audio-pipewire.service` and `luwe-audio-group.target`, running as `luwe-audiod:luwe-audiod` with its own `RuntimeDirectory=luwe/audio-graph-producer` (`0710`). It is not a member of `luwe-audio.slice`. |
| `/usr/lib/systemd/system/luwe-audio-wireplumber.service.d/20-luwe-graph-registrar.conf` | Drop-in that wants the registrar in the same managed graph generation and cgroup lifecycle. |
| `/usr/lib/systemd/system/luwe-audio-pipewire.service.d/20-luwe-graph-observer.conf` | Drop-in that wants the observer in the same managed PipeWire generation. |
| `/usr/lib/sysusers.d/luwe-audio-graph-registrar.conf` | Declares the `luwe-graph-registrar` system account. |
| `/etc/luwe/audio-graph-registrar.json` | Required protected registrar configuration; `root:root` mode `0644` without group/world write bits. It carries the required `observation_max_age_ns` freshness deadline. |
| `/etc/luwe/audio-graph-producer.json` | Required protected backend configuration (`producer` identity block plus observer, PipeWire and registrar identities); `root:root` mode `0644` without group/world write bits. It carries the required `graph_probe_timeout_ms` failure deadline. |
| `/etc/luwe/audio-device-grants.json` | Protected current managed device grant record at `device_grants_path`, read by the registrar and the observer. Only the `M-R1` managed device policy updates it atomically. |
| `/run/luwe/audio-device/authorization.json` | Protected M-R1 authorization result for the managed backend at `backend_authorization_path`. It carries the issued `grant`, `device_instance`, concrete opened ALSA node paths and their kernel device identities (`card_device`/`node_device`). |
| `/run/luwe/audio-graph-backend/backend.sock` | Protected `SOCK_SEQPACKET` backend channel (`backend_socket`), owner `luwe-graph-registrar`, group `luwe-audiod`, mode `0660` in a `0750` directory. |
| `/run/luwe/audio-graph-producer/change.sock` | Protected `SOCK_SEQPACKET` before-change seal gate (`change_gate`), owner `luwe-audiod`, group `luwe-audiod`, mode `0660` in a `0710` directory. |
| `/run/luwe/audio-graph` | Protected registrar directory at `graph_bindings_path`'s parent; owned by `luwe-graph-registrar:luwe-audiod`, mode `0750`. The reader group may enter and read, but cannot list, create, rename or replace entries. |
| `/run/luwe/audio-graph/bindings.json` | Default protected `graph_bindings_path` record; owned by `luwe-graph-registrar`, group `luwe-audiod`, mode `0640`. The registrar is its only writer and atomically replaces the whole record. |

`luwe-graph-registrar` is a distinct account from `luwe-audiod`,
`luwe-audio-grant` and `luwe-mic-gate`. `graph_bindings_path` is a required
`/run` absolute path with **no default value**: it must be configured
identically in `/etc/luwe/audio-grant-authority.json`
(`graph_bindings_path`) and `/etc/luwe/audio-graph-registrar.json`. It differs
from `grants_path`, `device_grants_path`, `backend_socket.path`,
`change_gate.path` and `backend_authorization_path`. The registrar never
writes `grants_path`, `device_grants_path` or the authorization file.

### Protection model

Every loss of proof leaves capture paths fail-closed: the registrar removes
the protected record and readers treat the missing or stale record as no
evidence.

- The registrar directory and record are owned by the registrar UID and group
  `luwe-audiod`, so `luwe-audiod` and the grant authority (a member of the
  `luwe-audiod` group) can read them but cannot write, rename or replace the
  record.
- The directory is not group- or world-writable; no unprivileged identity and
  no other service can replace or create entries in it. The registrar is the
  only writer of the record and of its containing directory.
- Readers and writers walk every component from `/` with `O_NOFOLLOW |
  O_DIRECTORY`, reject symlinked ancestors and targets, reject non-canonical
  path aliases, reject a parent or higher ancestor that is group/world-writable
  unless it is a sticky higher ancestor, reject a higher ancestor owned by an
  identity other than root or the expected protected owner (its owner can
  rename/delete entries even without group/world write bits), and reject a
  record owned by another UID or with group/world write bits. The unprivileged
  user-namespace allowance exists only in the explicit test helper; production
  always uses the strict owner policy. Writes use directory-relative atomic
  replacement (`renameat`) on the verified chain. No reader uses a pre-opened
  old descriptor or a cached copy after a change.
- The registrar takes an exclusive advisory lock on the verified protected
  directory for every replace/remove; the grant authority holds the shared lock
  across its final readback, catalog write, commit and reply. Withdrawal and
  registration commit are therefore ordered, and a legal withdrawal cannot
  slip in between the authority's last readback and commit.
- The `M-R1` device policy takes the exclusive lock on the verified
  `device_grants_path` directory through `write_protected_device_grants` /
  `remove_protected_device_grants`; the grant authority holds shared locks on
  both the device-grants and graph-bindings directories across its
  registration-point readback, catalog write, commit and reply. A legal grant
  withdrawal either precedes the authority's first readback (the candidate is
  rejected, nothing is written, returned or published) or waits for the commit
  and invalidates the published catalog afterwards.
- Config and runtime paths are normalized before mutual-exclusion checks, so
  duplicate separators, `.` segments, `..` segments and trailing separators
  are rejected rather than collapsed into another protected path.

## Build, check and install

```sh
make check
make test
make build
sudo make install
sudo systemd-sysusers /usr/lib/sysusers.d/luwe-audio-graph-registrar.conf
sudo systemctl daemon-reload
```

`make check` runs `cargo fmt --check` and
`cargo clippy --all-targets --locked -- -D warnings`; `make test` runs
`cargo test --locked`; `make install` installs the managed binaries, units,
drop-ins, sysusers declarations and the protected-record examples.
CI also syntax-checks every fixture script under `fixtures/audio-mic-gate` and
`fixtures/audio-graph-bindings`.

## Proven binding input (managed PipeWire backend)

The managed observer reports a strict internal observation over
`/run/luwe/audio-graph-backend/backend.sock`. Each observation carries the
observer unit `InvocationID` as `backend_generation`, the opened card/input
`object.serial`, the granted `grant` / `device_instance` / `actual_input`
association, the explicit source, direction `capture` and `profile_revision`:

```json
{
  "v": 1,
  "group_generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "backend_generation": "2a2b2c2d2e2f30010203040506070809",
  "cards": [
    {
      "serial": 100,
      "grant": "ffeeddccbbaa99887766554433221100",
      "device_instance": "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1",
      "profile_revision": "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a"
    }
  ],
  "inputs": [
    {
      "serial": 200,
      "card_serial": 100,
      "actual_input": "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1",
      "direction": "capture",
      "source": "00112233445566778899aabbccddeeff",
      "profile_revision": "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a"
    }
  ]
}
```

All fields are required, duplicate JSON keys and extra fields are rejected,
and there are no defaults. `serial` is the managed PipeWire server
`object.serial` (`uint64`), `card_serial` names the real parent card
observation, and all identifiers are 32 lowercase hex.

The observer opens the actual ALSA character nodes named by
`/run/luwe/audio-device/authorization.json`, keeps those descriptors open, and
matches them to the current graph read through `pw-dump`
(`graph_probe_command` with `PIPEWIRE_RUNTIME_DIR`). The authorization names
each node's kernel device identity (`major`, `minor`, canonical
`/sys/devices/...` path and the device node lifecycle `node_inode`); the
observer derives the identity from the actually opened fd (`fstat` +
`/sys/dev/char` + `fstat` inode) and rejects a mismatch, the same card number
or path with a recreated node inode, a regular file, or an unopened node.

The evidence chain is authorization result → backend actual open → graph
object. The managed PipeWire process (`pipewire.unit` `MainPID`) must hold an
fd for the exact authorized device node (matching `/proc/<pid>/fdinfo` inode
and fd link), the card device object's real `id` must be present and equal to
each input node's `device.id`, the node's runtime state must be `running` or
`idle`, and for an ALSA capture node the kernel PCM substream
(`/proc/asound/card<N>/pcm<D>c/sub*/status`) must be `OPEN` with `owner_pid`
equal to that backend PID. A backend fd that no graph object uses, another
process owning the PCM stream, a suspended/errored node or a reused device
node inode cannot sign a binding. Names, serials, ALSA card numbers or
ordinary graph properties alone never prove an association. The M-R1
authorization is published through `BackendAuthorization::publish_protected`
with the same `card_device`/`node_device` identity fields.

`profile_revision` is derived only from the profile/source facts (active
profile names, `Props.profile`, ALSA card/device/PCM indices, media class and
device path), never from unrelated properties such as `node.nick`,
`device.description` or volume parameters. A real profile/source switch that
keeps `object.serial` therefore changes `profile_revision`, while an unrelated
property change leaves it unchanged and cannot unseal a held binding.

## Before-change seal

The observer serves a protected `before-change` seal gate at
`change_gate.path`. Before switching a profile or route, `luwe-audiod`
authenticates to the gate and sends a `seal` request naming the affected card
and input serials. The observer forwards the seal to the registrar, which
atomically replaces the current record with an intermediate record that omits
only the affected card/inputs and preserves unrelated entries. The gate
replies `sealed` only after that write and readback succeed. `luwe-audiod`
must not apply the actual profile or graph change before receiving `sealed`.
The registrar remembers the withdrawn proofs and keeps them sealed: ongoing
observer observations of the still-unswitched graph, a failed switch, or any
other replay of the old proof cannot restore the affected bindings. Only a
genuinely new proof (a changed profile/source revision or a new grant/device
instance) registers a new `binding_generation`. The shipped managed switch
entry is `graph_change::run_managed_graph_change_entry`, invoked by the
managed `luwe-audio-graph-change` binary as a child of the `luwe-audiod` unit:
it sends the seal, checks the protected record readback (affected bindings
gone, unrelated preserved) and only then runs the supplied apply command; if
sealing or the command fails, the affected paths stay sealed. Unrelated paths
keep their generation and Refs throughout. If the observer's graph probe
stalls or closes stdout without exiting, the bounded probe terminates and
reaps it, reports unavailable and withdraws the record; the observer keeps
serving the seal gate while waiting, and the registrar's
`observation_max_age_ns` remains the independent fallback.

## Record generation and withdrawal rules

- **Proven association only.** A card record needs a current device grant with
  the same `grant` and `device_instance`; an input record needs
  `actual_input` belonging to the parent card's current grant, the matching
  proven `source` nullability, and a capture direction. Any missing
  association withdraws the whole record rather than registering a partial
  one.
- **Unchanged keeps its generation.** If the card/input binding and its source
  did not change, `binding_generation` stays the same and the record is not
  rewritten.
- **Withdraw before replace.** On a profile or source change, pull or backend
  change that affects bindings, the registrar first atomically writes an
  intermediate record without the affected card/inputs (through the
  `before-change` seal when driven by `luwe-audiod`), then writes the complete
  new record with fresh `binding_generation`s for the affected bindings.
  Unrelated bindings keep their original generation and stay in the
  intermediate record.
- **Retired generations and grants are never reused.** The registrar keeps
  every generation it has allocated (and any generation found in a previous
  record at startup) and never reissues it. Grants and device instances of a
  withdrawn or unproven association are retired: the same old grant or device
  instance cannot restore a binding after an unplug. Startup removes any stale
  record so a previous instance's binding cannot survive a restart.
- **Loss of proof withdraws immediately.** Missing or invalid
  `device_grants_path`, missing or invalid authorization, an unproven
  association, mismatched group generation, a backend or registrar unit
  instance change, or a backend channel loss removes the record without
  waiting for replacement data. The existing reader sees the record
  disappear.
- **Group generation.** The registrar is launched with the supervised
  `LUWE_AUDIOD_SUPERVISOR_GROUP` value and records it as `group_generation`.
  A group generation change requires a new process and a new record; old
  records are never inherited.

## Initial install

1. Provision the accounts: `luwe-audiod` from the audio deployment, then the
   `luwe-graph-registrar` user from the sysusers file. Both the registrar and
   the grant authority must be members of the `luwe-audiod` group; the shipped
   units set `Group=luwe-audiod` or `SupplementaryGroups=luwe-audiod`
   accordingly.
2. Have the `M-R1` managed device policy write
   `/run/luwe/audio-device/authorization.json` and the current
   `/etc/luwe/audio-device-grants.json` atomically. Keep both protected,
   non-symlinked and not group/world-writable. The observer reads them
   read-only. Publish the authorization through
   `BackendAuthorization::publish_protected` and populate each
   `card_device`/`node_device` identity with `major`, `minor`, canonical
   `/sys/devices/...` `sysfs_path` and the actually opened node's `node_inode`.
3. Write `/etc/luwe/audio-graph-registrar.json` from
   `packaging/examples/audio-graph-registrar.json` and
   `/etc/luwe/audio-graph-producer.json` from
   `packaging/examples/audio-graph-producer.json`, replacing the UIDs and unit
   names with the current deployment. Keep both `root`-owned with no
   group/world write bit. The registrar and observer must agree on
   `backend_socket.path` and `graph_bindings_path`.
4. Add the matching `graph_bindings_path` and `registrar` identity to
   `/etc/luwe/audio-grant-authority.json` (see
   [`docs/ops/audio-grant-authority.md`](audio-grant-authority.md)). The
   authority, registrar and observer must agree on the path, the registrar and
   observer unit names and the `luwe-audiod` group.
5. Start the audio failure group through its supervisor, or start the
   registrar in the same generation as the managed WirePlumber unit and the
   observer in the same generation as the managed PipeWire unit. The units'
   `RuntimeDirectory` creates `/run/luwe/audio-graph` (`0750`),
   `/run/luwe/audio-graph-backend` (`0750`) and
   `/run/luwe/audio-graph-producer` (`0710`). The registrar removes any stale
   record and writes the first complete record only after all proofs hold.
6. Verify readback:

   ```sh
   bash fixtures/audio-graph-bindings/observe-graph-bindings.sh
   ```

   Confirm `graph_bindings_path` is a regular file (`0640`, owner
   `luwe-graph-registrar`), its directory is `0750`, the group can read but not
   write, and the observer, registrar, audiod and authority unit instances are
   the expected current generations.

## Upgrade, change and failure behavior

| Change | Procedure | Observable result |
| --- | --- | --- |
| Registrar or observer binary/unit upgrade | Restart the audio failure group through the supervisor. | New `InvocationID`s remove the old record at startup and write a new one with fresh `binding_generation`s for all bindings. The authority withdraws the old catalog until a new candidate is registered. |
| Profile switch or actual hardware source change | `luwe-audiod` sends a `before-change` seal, waits for `sealed`, then switches the profile. | The observer changes `profile_revision` for the affected card/inputs while keeping `object.serial`. The registrar withdraws the affected old entries before the switch is applied, then registers new generations only for affected bindings; unrelated bindings keep their generation and Refs. `luwe-audiod` must resubmit with a higher `graph_revision`. |
| Switch fails or old observation is replayed after seal | Nothing to configure; keep the sealed state. | The registrar keeps the withdrawn proofs sealed across ongoing observer observations: the affected paths stay closed and only a genuinely new proof registers a new generation. |
| Graph probe stalls or backend stops reporting | Check `pw-dump`/the managed PipeWire backend; restart the audio failure group through its supervisor if needed. | The bounded probe (`graph_probe_timeout_ms`) fails and reports unavailable; the registrar also withdraws the record when no fresh observation arrives within `observation_max_age_ns`. Affected capture paths stay closed until a fresh probe proves the current graph again. |
| Unplug or device loss | Nothing to configure. | The observer drops the affected opened object and the registrar removes its binding immediately; the old grant and instance are retired. A replug requires a new `device_instance` and `grant` re-verification through the protected records before a fresh binding is registered. |
| `device_grants_path` or authorization change | Atomic replacement by the managed device policy. | The registrar withdraws the record, the authority withdraws the catalog, and both require fresh proof. Unchanged device facts do not require the grant record to be rewritten for graph-only changes. |
| Managed profile/route change | `luwe-audiod` runs `luwe-audio-graph-change --cards <csv> [--inputs <csv>] -- <apply-command>` as its child. | The entry seals and verifies the readback before executing the command; a failed seal or command leaves the affected bindings sealed until a new proof registers. |
| Registrar or observer unit instance change | Restart through the supervisor. | Old record/catalog evidence stops immediately; the new current generation must register and publish fresh evidence. |
| `graph_bindings_path` removed, invalid, symlinked or writable | Fix the protected file/directory; do not hand-edit the record. | The authority withdraws the catalog and keeps affected capture paths closed; a new candidate and a current record are required. |

## Diagnostics

- `systemctl status luwe-audio-graph-registrar.service` and the journal show
  `bindings registered` (`group_generation`, `registrar_generation`, counts) and
  `bindings withdrawn` with the reason (`device_grants_unavailable`,
  `proven_bindings_unavailable`, `graph_unavailable`, `observation_expired`,
  `unproven_association`,
  `group_generation_mismatch`, `backend_instance_changed`,
  `registrar_instance_changed`, `affected_binding_withdrawn`).
- `systemctl status luwe-audio-graph-observer.service` and the journal show
  probe failures, authorization reads, opened-node rejections and seal-gate
  replies. A missing opened device or a failed `pw-dump` reports `unavailable`
  and leaves capture fail-closed.
- `bash fixtures/audio-graph-bindings/observe-graph-bindings.sh` prints the
  registrar and observer config digests, `graph_bindings_path` and directory
  modes, the current record (`serial`, `grant`, `device_instance`,
  `actual_input`, `binding_generation`, `group_generation`,
  `registrar_generation`), the backend authorization and device-grants digests
  and the unit instances.
- The authority journal reports `graph bindings rejected` and `candidate
  rejected` when a record or candidate cannot be proven.
