# Managed audio grant authority operations

`luwe-audio-grant-authority` is the dedicated system service that owns the v2
managed audio grant catalog and the protected catalog copy at `grants_path`.
It is the audio responsibility of the `M-R1` managed device policy, runs
outside the `M-R2` audio failure group, and does not join
`luwe-audio.slice`. Its wire contract and complete JSON schemas are in
[`docs/ref/audio-grant-catalog.md`](../ref/audio-grant-catalog.md).

The authority authenticates `luwe-audiod` and `luwe-audio-mic-gate` on a
system-private Unix `SOCK_SEQPACKET` socket, verifies their live system-manager
unit instances, and verifies submitted candidates against the protected
managed device grant record. It never reads devices or firmware directly,
never writes a physical gate, and never grants media or device access.

## Installed files and identities

| Path | Purpose |
| --- | --- |
| `/usr/bin/luwe-audio-grant-authority` | Grant authority daemon. It takes no arguments and always reads `/etc/luwe/audio-grant-authority.json`. |
| `/usr/lib/systemd/system/luwe-audio-grant-authority.service` | System unit running as the dedicated non-login `luwe-audio-grant` user with `SupplementaryGroups=luwe-audiod`, `RuntimeDirectoryMode=0710`, `StateDirectory=luwe-audio-grant` and `ProtectSystem=strict`. |
| `/usr/lib/sysusers.d/luwe-audio-grant-authority.conf` | Declares the `luwe-audio-grant` system user and its `/var/lib/luwe-audio-grant` state directory. |
| `/etc/luwe/audio-grant-authority.json` | Required protected deployment configuration; `root:root` mode `0644` or equivalent without group/world write bits. |
| `/etc/luwe/audio-device-grants.json` | Required protected current managed device grant record at `device_grants_path`; `root:root` mode `0644` in a root-owned non-writable directory. Only the managed device policy updates it atomically. |
| `/etc/luwe/audio-graph-registrar.json` | Required protected registrar deployment configuration; `root:root` mode `0644`. See [`docs/ops/audio-graph-registrar.md`](audio-graph-registrar.md). |
| `/run/luwe/audio-graph/bindings.json` | Protected `graph_bindings_path` record written only by the managed graph registrar; owner `luwe-graph-registrar`, group `luwe-audiod`, mode `0640` in a `0750` registrar-owned directory. The authority and `luwe-audiod` read the same path read-only. |
| `/var/lib/luwe-audio-grant/catalog.json` | Protected v2 catalog copy at `grants_path`; owned by `luwe-audio-grant`, mode `0644` in a `luwe-audio-grant`-owned non-writable directory. The authority is its only writer and replaces the whole snapshot atomically. |
| `/var/lib/luwe-audio-grant/authority-state.json` | Protected grant authority registry bookkeeping owned by `luwe-audio-grant`, mode `0600` in the `luwe-audio-grant`-owned state directory. It records issued Refs, used values, binding facts and withdrawal retirements so an authority restart preserves Refs for unchanged bindings and never reuses retired generations. |
| `/run/luwe/audio-grant` | Protected exchange socket directory owned by `luwe-audio-grant:luwe-audiod`, mode `0710`. |
| `/run/luwe/audio-grant/catalog.sock` | Default system-private `SOCK_SEQPACKET` exchange socket, owner `luwe-audio-grant`, group `luwe-audiod`, mode `0660`. |

The authority reads `device_grants_path` and `graph_bindings_path` read-only. The authority account is distinct from `luwe-audiod`, `luwe-mic-gate` and
`luwe-graph-registrar`.
`luwe-audiod` must be a member of the `luwe-audiod` group to submit
candidates, and the gate publisher is a member of that group to read snapshots.
File permissions only protect the catalog copy; they never replace the
authenticated live exchange and current unit-instance checks.

## Build, check and install

```sh
make check
make test
make build
sudo make install
sudo systemd-sysusers /usr/lib/sysusers.d/luwe-audio-grant-authority.conf
sudo systemctl daemon-reload
```

CI runs the repository checks, contract tests over real `SOCK_SEQPACKET`
endpoints, the packaging assertions and every fixture script syntax check.

## Initial install

1. Provision the system accounts and groups: `luwe-audiod` from the audio
   deployment, `luwe-mic-gate` from the publisher deployment,
   `luwe-graph-registrar` from the registrar sysusers file, then
   `luwe-audio-grant` from the authority sysusers file. Ensure
   `luwe-audio-grant` and `luwe-mic-gate` are members of the `luwe-audiod`
   group and the registrar's runtime directory is group-owned by `luwe-audiod`.
2. Write `/etc/luwe/audio-device-grants.json` from
   `packaging/examples/audio-device-grants.json`, replacing the placeholder
   grant, device instance, actual inputs and proven capabilities with the
   current managed device policy facts. A card with no proven capture inputs
   may have an empty `inputs` list; an empty `grants` list is valid but proves
   nothing and therefore keeps capture closed.
3. Install the managed graph registrar, its backend observer and their
   protected records (see
   [`docs/ops/audio-graph-registrar.md`](audio-graph-registrar.md)). Ensure
   `graph_bindings_path` is under `/run`, is not a symlink and is writable only
   by `luwe-graph-registrar`; `luwe-audiod` and the authority must be able to
   read it but not write it.
4. Write `/etc/luwe/audio-grant-authority.json` from
   `packaging/examples/audio-grant-authority.json`, replacing all UIDs
   and service units (including `registrar` and `graph_bindings_path`)
   with the current deployment's distinct accounts. Keep the file `root`-owned
   with no group/world write bit and no writable parent directory.
5. Create the catalog parent directory owned by `luwe-audio-grant` and not
   group- or world-writable (the shipped unit's `StateDirectory` does this at
   `/var/lib/luwe-audio-grant` with mode `0755`). `grants_path` must not be a
   symlink and its parent must be owned by the authority UID.
6. Start the authority, registrar and publisher through the system manager:

   ```sh
   sudo systemctl enable --now luwe-audio-grant-authority.service
   sudo systemctl enable --now luwe-audio-mic-gate.service
   ```

   The graph registrar and its managed backend observer are started as part of
   the managed audio failure group (`luwe-audio-graph-registrar.service`,
   `luwe-audio-graph-observer.service`), not as standalone units. Verify their
   unit instances and record with
   `fixtures/audio-graph-bindings/observe-graph-bindings.sh`.

   The authority verifies that its own unit is active with itself as
   `MainPID`, removes any stale catalog copy at `grants_path`, and binds
   `catalog.sock` (`0660`, group `luwe-audiod`) inside the `0710` directory. If
   that proof is missing or the catalog parent is not protected, it exits
   non-zero without serving.
7. Verify readback:

   ```sh
   bash fixtures/audio-mic-gate/observe-grant-authority.sh
   bash fixtures/audio-mic-gate/observe-publisher.sh
   bash fixtures/audio-graph-bindings/observe-graph-bindings.sh
   ```

   Confirm the authority/publisher/audiod unit instances, socket directory and
   socket ownership (`0710`/`0660`), catalog copy owner/mode/digest and that
   the catalog copy is absent or matches the live authority snapshot. Then
   start or restart `luwe-audiod` through its supervised entry; audiod
   submits a current candidate and receives the matching snapshot reply.

## Upgrade, change and failure behavior

| Change | Procedure | Observable result |
| --- | --- | --- |
| Authority binary/package upgrade | Install files and restart `luwe-audio-grant-authority.service` through the system manager. | A new `InvocationID` is the current authority instance. Old catalog evidence and exchange connections stop immediately, and the restarted authority does not serve the predecessor catalog copy until a fresh registration commits. The restarted authority restores its protected Refs and withdrawal retirements, so a candidate with unchanged bindings keeps the same Ref id and generation while changed bindings or actual inputs renew the affected Ref generation. `luwe-audiod` must submit a current candidate again at a higher `graph_revision`; the publisher must re-subscribe and receive the new same-version snapshot. |
| Managed device grant change (grant revocation, re-grant, unplug/replug, profile or source change) | Atomically replace `/etc/luwe/audio-device-grants.json`. | The authority withdraws the current catalog, removes the protected copy, and closes every exchange connection. Both audiod and publisher drop old catalog evidence; capture stays closed until audiod submits a current candidate against the new record. |
| Graph binding change (profile/source switch, unplug/replug, backend/registrar generation) | The managed graph registrar atomically replaces `/run/luwe/audio-graph/bindings.json`; never hand-edit it. | On a valid replacement or legal withdrawal, the authority immediately stops serving affected old catalog evidence and withdraws the affected catalog copy entries while unrelated unchanged paths stay published. A proven self-generated software source survives the loss of the last unrelated hardware card with its Ref. A full withdrawal retires withdrawn software generations too: after recovery the old Ref generation is a `conflict`, and only a fresh generation is accepted. The next candidate must declare a higher `graph_revision`; affected card/input bindings and Refs change generations, and a withdrawn revision conflicts instead of re-registering. A missing, invalid, stale or registrar-changed record withdraws the catalog entirely and closes connections until fresh proof arrives. |
| Registration-point race (binding or grant withdrawal/replacement after the candidate was reported) | The registrar and the `M-R1` device policy replace or remove their records under the exclusive directory locks (`write_protected_graph_bindings` / `remove_protected_graph_bindings` and `write_protected_device_grants` / `remove_protected_device_grants`); the authority holds shared locks on both protected directories across its final readback, catalog write, commit and reply. | A legal withdrawal cannot interleave between the last readback and the commit: if it precedes the authority's readback the candidate is rejected without writing, replying or publishing; if it is committed first, the withdrawal waits and then invalidates the published catalog. An uncoordinated change is caught by the final readback and the candidate is rejected without writing or publishing an invalidated snapshot. |
| Registrar or observer unit instance change | Restart the managed audio failure group through its supervisor. | The new registrar or observer `InvocationID` invalidates the old record; the authority withdraws the old catalog because the record's `registrar_generation` or group facts are no longer current. Capture stays closed until a new candidate is registered. |
| `graph_bindings_path` removed, invalid, symlinked or group/world-writable | Restore the protected directory/file; do not write the record by hand. | The authority rejects graph bindings (`graph_bindings rejected`), withdraws the catalog and keeps affected capture paths closed. |
| Authority deployment config, socket path, group or peer identity change | Update `/etc/luwe/audio-grant-authority.json` and restart the authority. | The running authority exits non-zero on config change instead of hot-swapping; old connections are gone. Update the publisher config's `catalog` block and the gate deployment to match. |
| `grants_path` copy removed, invalid or world-writable | Restore the protected file / permissions; do not hand-edit it. | The publisher detects the mismatch with the live snapshot and closes affected gate subscriptions; the authority rewrites the copy from the current accepted snapshot on the next registration. |
| Audiod restart or unit instance change | Restart through the audio failure group supervisor. | Old audiod connections close; new candidates must come from the new current unit instance. `luwe-audiod` never reuses an old snapshot, ticket, offer or fd. |
| Authority failure/unwind | Stop and disable the service, or let the system manager restart it. | No current catalog/snapshot evidence exists; affected capture endpoints are `authority_unavailable` and the gate publisher emits no evidence. This is the safe fail-closed state. |

Remote or stale copies, v1 `grants.json` records, cached snapshots and old
leases/offers/fds are never used as proof. A `grants.json` v1 file at
`grants_path` is rejected and cannot arm capture.

## Diagnostics

- `systemctl status luwe-audio-grant-authority.service` and the journal show
  catalog registrations (`revision`, `group_generation`, `graph_revision`,
  counts), catalog withdrawals, rejected candidates with request id and code,
  and closed connections with peer `pid`/`uid` and reason.
- `bash fixtures/audio-mic-gate/observe-grant-authority.sh` prints the
  protected authority config, device grants digest, catalog copy digest and
  revision fields, socket directory/socket modes and the three unit instances.
- `bash fixtures/audio-graph-bindings/observe-graph-bindings.sh` prints the
  registrar config, `graph_bindings_path` and directory modes, the current
  binding record (`serial`, `grant`, `device_instance`, `actual_input`,
  `binding_generation`, `group_generation`, `registrar_generation`), the
  backend authorization and device-grants digests and the registrar, observer,
  audiod and authority unit instances.
- The journal reports `graph bindings rejected` with the rejected field and
  `candidate rejected` with `not_authorized` or `authority_unavailable` when a
  candidate association cannot be proven.
- `bash fixtures/audio-mic-gate/observe-publisher.sh` prints the publisher
  config, catalog copy digest and mapping, authority/publisher/consumer unit
  instances and gate socket modes.
- Candidate and snapshot packet schemas, validation rules, error codes and the
  full examples are in
  [`docs/ref/audio-grant-catalog.md`](../ref/audio-grant-catalog.md).
