# Managed audio supervisor operations

`luwe-audio-supervisor` is the serial, out-of-group coordinator for the
`luwe-audiod`, `luwe-audio-pipewire` and `luwe-audio-wireplumber` failure
group. It owns the private control socket, the boot-scoped protected deployment
record, the three admission evidence categories and the single start path for
the fixed member units.

## Installed files

The supervisor crate lives in `supervisor/` and builds
`/usr/bin/luwe-audio-supervisor`. `supervisor/Makefile` installs the binary and
the system units:

- `/usr/lib/systemd/system/luwe-audio-supervisor.service` (root, outside the
  failure group, `Restart=no`)
- `/usr/lib/systemd/system/luwe-audio.slice`
- `/usr/lib/systemd/system/luwe-audio-group.target` (no `[Install]`; started
  only by the supervisor)
- `/usr/lib/systemd/system/luwe-audio-pipewire.service`
- `/usr/lib/systemd/system/luwe-audio-wireplumber.service`
- `/usr/lib/systemd/system/luwe-audiod.service.d/10-luwe-audio-managed.conf`
  (drop-in for the `luwe-audiod.service` unit shipped by the audiod package)

Runtime state lives in `/run/luwe/audio-supervisor/`:

- `control.sock` — `SOCK_SEQPACKET` v1 control endpoint, root:luwe-audiod
  `0660` inside a root:luwe-audiod `0750` directory.
- `current-group.env` — supervisor-written candidate environment consumed by
  the three member units; removed as soon as a stop is registered, which seals
  the unit start path before any `StopUnit` is issued.
- `launch/current.json` — maintainer-readable launch record for the current
  candidate.
- `admission-members.json` — supervisor-written, atomically replaced
  `0640 root:luwe-audiod` projection of the sealed current admission
  (`{v,boot,group,supervisor,epoch,audiod,wireplumber,pipewire}`). It is
  published only after all three fixed member instances are confirmed from
  the manager and kernel; audiod only reads it.
- `admission-members.epoch` — the fixed, eight-byte little-endian `uint64`
  authoritative epoch port for that projection. The supervisor updates it in
  place, never by replacing the file; it writes an odd value before any stop,
  revocation or generation switch, then publishes the new JSON and only then
  writes the next nonzero even value. Zero or odd means no valid projection.
  A missing or invalid epoch file in the same boot is never recreated.
  If the invalidation write or fixed-file identity check fails, the supervisor
  removes the projection JSON fail-closed, blocks candidate preparation and
  relaunch, and still completes the necessary stop of the old group.
- `evidence/<previous_group|cold>/<candidate_group>/{members,devices,connections}.json`
  — private `0600` evidence artifacts referenced by `ReadAdmission.evidence`.

The protected deployment record lives in
`/var/lib/luwe/audio-supervisor/deployment.json` (directory `0700`, file
`0600`) and is retained across supervisor restarts until the next boot.
`last-launch-boot` in the same directory prevents a lost record from being
mistaken for a cold start in the same boot. `deployment.json` is the single
durable record read by `fixtures/audio-restart/read-supervisor-record.sh` and
`supervisor-request-audit.sh`; it keeps each authenticated `StopGroup` /
`ReadAdmission` request alongside its group stop receipt or admission verdict
and evidence references.

`RuntimeDirectoryPreserve=yes` keeps the runtime directory, including the
evidence artifacts, across supervisor restarts until the boot ends.

## Declared policy and windows

The built-in policy is:

| Setting | Default | Accepted range |
| --- | --- | --- |
| `stop_window_ms` | `1000` | `1..=5000` |
| `kill_window_ms` | `500` | `1..=2000` |
| `quarantine_window_ms` | `500` | `1..=500` (C-R5 window measured from the authoritative close; config cannot make it later) |
| `launch_window_ms` | `3000` | `1..=30000` |
| `tick_interval_ms` | `50` | `1..=1000` |
| `monitor_interval_ms` | `250` | `1..=2000` |
| `external_substitute_units` | `pipewire.service`, `pipewire.socket`, `pipewire-pulse.service`, `pipewire-pulse.socket`, `wireplumber.service`, `wireplumber.socket` | non-empty; may not name a fixed unit |
| `cold_start_journal_check` | `true` | must remain `true` |
| `kill_disposition.disposition_path` | `null` | absolute path; authoritative evidence that old `KillUnit` requests no longer threaten a same-name instance |

`/etc/luwe/audio-supervisor.json` is optional. When present it must be a
regular file owned by root and must not be group- or world-writable. All
fields are optional; omitted fields keep the defaults.

```json
{
  "stop_window_ms": 1000,
  "kill_window_ms": 500,
  "quarantine_window_ms": 500,
  "launch_window_ms": 3000,
  "tick_interval_ms": 50,
  "monitor_interval_ms": 250,
  "managed_endpoints": [
    "/run/luwe-audiod/control.sock",
    "/run/luwe-audiod/role.sock",
    "/run/luwe-audio/pipewire-0",
    "/run/luwe-audio/pipewire-0-manager"
  ],
  "external_substitute_units": [
    "pipewire.service",
    "pipewire.socket",
    "pipewire-pulse.service",
    "pipewire-pulse.socket",
    "wireplumber.service",
    "wireplumber.socket"
  ],
  "cold_start_journal_check": true,
  "device_confirmation": {
    "require_authority_confirmation": false,
    "confirmation_path": null
  },
  "kill_disposition": {
    "disposition_path": null
  }
}
```

The deployed unit graph uses `BindsTo=` rather than `PartOf=` from the
supervisor down to the three fixed members: stopping the supervisor stops the
whole group, an unexpected supervisor exit stops the members instead of
leaving them running, and `systemctl restart luwe-audio-supervisor.service`
does not propagate a restart job into the old members. At supervisor startup
the stale `current-group.env` is removed before any manager I/O or durable
state is trusted, so its presence never proves reconciliation. The next start
waits for the old generation's three complete evidence files before preparing
a candidate.

Window behavior:

- On `StopGroup` (or a synthetic stop for member exit, launch failure,
  authority loss or supervisor reconciliation), the supervisor registers the
  stop, removes `current-group.env`, persists the record and returns
  `accepted`. Removing the start gate and persisting the registration both
  happen before the reply; if either fails, the supervisor records
  `quarantined`, starts nothing and returns `ERR_AUTHORITY_UNAVAILABLE`
  instead of `accepted` (an already accepted request id still replays as
  accepted).
- `StopGroup` may carry `close_timing: {issued_at_ns, deadline_ns}` in
  `CLOCK_MONOTONIC` nanoseconds. `audiod` captures `issued_at_ns` when it
  issues the round's close and sets `deadline_ns` to that instant plus `500 ms`
  or the applicable shorter platform hard deadline, whichever is earlier. It
  does not recalculate the fields when the request is retried or replayed.
  The supervisor trusts the values only for an authenticated current-instance
  request bound to the same boot, group and audiod invocation, with
  `issued_at_ns` between group creation and stop registration and
  `deadline_ns` between `issued_at_ns` and `issued_at_ns + 500 ms` (or the
  supervisor's verified shorter hard deadline), never later. A missing,
  malformed or out-of-range field is recorded as missing/invalid/rejected and
  never authorizes a kill; an out-of-range report is rejected rather than
  clamped into an accepted value. It does not reject the takeover or normal
  stop.
  Same request id and parameters return the original receipt and never update
  the recorded timing; changed parameters are `conflict`.
- The deployment kill window ends at first stop registration plus the
  declared stop and kill phases. The C-R5 deadline (`c_r5_deadline_ns`) is the
  authoritative close time plus `500 ms` or the applicable shorter hard
  deadline; it is recorded independently and never clipped by the deployment
  window. The effective kill deadline (`effective_kill_deadline_ns`) is the
  earlier of the deployment window end and that C-R5 deadline; the boundary
  itself is expired. Unknown C-R5 values stay missing; the separate
  registration-based conservative `accounting_deadline_ns` is only a fallback
  accounting bound and never masquerades as an authoritative close time. The
  values are persisted per boot and group and are never extended by later or
  missing evidence, or reset by member replacement, short writes, reconnects
  or supervisor restarts. A verified earlier deadline always tightens the
  window. If the deadline has already passed at takeover, the round has no
  kill budget while normal `StopUnit` and quarantine still proceed.
- Without an audiod request the supervisor reuses any verified close timing
  already recorded for the generation. For a fixed stop linkage triggered by
  a verified member exit, the nonzero `ExecMainExitTimestampMonotonic` for the
  original `InvocationID` is used as a conservative upper-bound start for the
  kill window only. The exit timestamp proves that exit, not that no audiod
  close happened earlier; the record keeps `first_close_proven=false` and
  `close_timing_status=observed_exit_timestamp_not_proven_first_close` so the
  source and uncertainty are explicit. When the supervisor itself first issues
  the close (for example authority loss while the group is active), it records
  the actual `StopUnit` issuance moment (`close_source=supervisor_stop_unit`,
  `first_close_proven=true`) in the same step as issuing the close, never the
  earlier registration time. A synthetic start or restart with no verified
  anchor leaves the close unproven and authorizes no kill while normal
  `StopUnit` and quarantine continue. If an earlier close cannot be ruled out
  and its deadline cannot be verified, there is no new kill round.
- It then issues `StopUnit` only to members whose current `InvocationID`
  and `ControlGroup` match the recorded instance. A same-name replacement is
  never stopped or killed, and never overwrites the recorded invocation, PID
  or cgroup; it is quarantined instead.
- An independent watchdog thread enforces the declared windows even when the
  serial coordinator loop is blocked in manager I/O. Every `systemctl` and
  `journalctl` call is bounded (300 ms / 500 ms) so a hung manager cannot
  extend the stop or evidence window.
- When `stop_window_ms` expires with verified recorded members or cgroups
  still populated, the watchdog attempts `KillUnit(unit, "all", SIGKILL)` only
  for members whose current invocation and cgroup still match the recorded
  ones and only inside the effective kill deadline. The request is sent
  directly to the systemd manager socket (`/run/systemd/private`). The
  connected peer is authenticated before use against the system manager
  credentials (`SO_PEERCRED` uid 0, pid 1, and `/proc/1/comm` `systemd`); a
  mismatch or an unverified target/deadline is not issued and sends no bytes.
- The KillUnit frame is written on a non-blocking socket. Before the first
  write and before every continuation of a short write, the supervisor samples
  the monotonic clock once, compares that same sample with the absolute
  deadline, and records the first sample as `write_started_at_ns`; a readiness
  wait is only a short slice bounded by that deadline and never a blocking
  write. When that same sample is at or after the deadline, it sends zero bytes
  and records `Expired`. When an observed deadline passes, the supervisor
  stops initiating or continuing, abandons a partial frame and closes the
  connection without retrying. The submission outcome is one of four mutually
  exclusive states:
  - `Committed`: the complete frame write was observed and reply validation
    completed strictly before the deadline, and the reply was a valid success
    reply from the authenticated manager for the same request serial.
  - `Expired`: the verified deadline passed and zero bytes of the KillUnit
    frame were written.
  - `Unconfirmed`: bytes may have been written without an in-window
    confirmation, for example after a partial write was abandoned, a complete
    write was observed at or after the deadline, a reply timed out, or a
    reply was rejected/malformed.
  - `Not issued`: the target or deadline was not verified and no byte was
    written.
  A late reply never changes the recorded outcome and no request is retried.
  `reply_observed_at_ns` is recorded only for an actual manager reply or error
  frame; skipped signal frames leave it missing. A reply observed before the
  deadline but validated at or after it is `Unconfirmed`, not `Committed`.
  The per-member verification and submission run on a separate worker so a
  slow or blocked manager call cannot delay the quarantine deadline check.
- **Clock authority and non-revocable boundary.** Timing is judged at the
  systemd manager side: the manager accepting and executing `KillUnit` is the
  platform action. `KillUnit` has no deadline parameter, so a scheduling gap
  after the last deadline check, or execution after a complete frame was
  queued, cannot be revoked by closing the client connection. This deployment
  therefore does not promise that a kill request is never sent or executed
  after a client-side deadline. The observable guarantee is the client-side
  contract above: no new bytes after an observed deadline, `Committed` only
  for an in-window frame write and validated in-window success reply, and
  `Unconfirmed` recorded instead of `Committed` when execution or a reply is
  observed late. Hard rejection of late execution would have to be checked by
  systemd or another lifecycle submission authority at the point where it
  applies effects to the verified instance.
- **Diagnostics and protected record.** `deployment.json` retains per boot and
  group: first stop registration, close issuance time and source,
  `first_close_proven`, the reported close timing and its validation status,
  the deployment window end, the separately recorded C-R5 deadline, effective
  kill deadline and conservative accounting bound, and per stop a kill round
  plus a list of attempts keyed by `attempt_id`, request id, unit and recorded
  `InvocationID`. Each attempt records the observed send stage and time, bytes
  written, reply observation and validation completion times, final outcome
  and reason. A `Pending` attempt is persisted before any `KillUnit` byte is
  sent and replaced by the final outcome, so late diagnostics are written
  directly to the protected record even if quarantine was already persisted.
  Facts that were not observed are `null`/missing rather than inferred; a
  missing timestamp means the client did not observe that point, not that the
  manager did not execute or that no byte was sent. Manager execution time is
  not observed, so absence of a recorded execution timestamp is not evidence
  that the manager executed or skipped the kill. Use the protected record
  (`/var/lib/luwe/audio-supervisor/deployment.json` via the deployment's
  maintenance access) to reconcile an old generation; `Committed` confirms
  the request only, never that the group is `stopped`, and closure evidence
  plus the C-R5 quarantine rules still decide `stopped` versus `quarantined`.
  A broken connection, timeout or late receipt is not a basis for restarting
  a generation or reopening a quarantined stop.
- **Restart, old-request disposition and new generations.** A supervisor
  restart inside the original window keeps the recorded `kill_round` and
  attempts and does not reset the watchdog send state; the same round is not
  retransmitted. A new generation is refused while any old group has a kill
  round without zero-byte proof per attempt, or any attempt that is `Pending`,
  `Committed`, `Unconfirmed`, or wrote bytes: `KillUnit` names the unit, so
  cleared old objects or a broken connection do not rule out a later effect on
  a same-name instance. Admission resumes only after an authoritative
  disposition document at `kill_disposition.disposition_path` matches the same
  boot and group and sets `all_requests_disposed: true` (JSON
  `{source,boot,group,observed_at_ns,all_requests_disposed}`), with the full
  closure evidence still required; the accepted disposition is stored on the
  group record. A missing, malformed, wrong-boot/group or negative disposition
  keeps the start gate closed, and the 500 ms accounting is never extended to
  wait for an old reply.
- The accounting/quarantine deadline is independent of the declared stop and
  kill windows: for a proven close it is the earlier of the C-R5 deadline and
  the declared stop+kill window end; for an unproven close it is the separate
  registration-based accounting bound. In both cases it never exceeds
  `quarantine_window_ms` / the frozen `500 ms`, and configuration can only
  shorten it. When that deadline passes, the watchdog independently persists
  `quarantined` for any remaining residue or missing closure evidence even if
  the serial coordinator is blocked in manager I/O, and stop evidence is not
  accepted after the deadline. The same request and group generation stay
  `quarantined` and are never turned into `stopped` or restarted by a later
  tick. If the serial coordinator observes the deadline first, it persists
  `quarantined` before collecting evidence, and the watchdog stays active
  until the terminal record, including a completed `stopped`, is durable.
  The watchdog re-samples the monotonic clock after dispatching work and
  never reuses a timestamp sampled before a manager or kill call. When the
  declared kill window and the quarantine deadline end together, the watchdog
  orders that boundary against any closure proof recorded under the same
  deadline state instead of waiting on a separate wall-clock timer.
- Closure proof inside the `500 ms` deadline covers the fixed units and their
  invocation pairing, recursive cgroup emptiness, ALSA substream state,
  managed endpoint/socket closure, open `/proc/<pid>/fd` descriptor holders,
  journal history for every member that was never recorded as started, and
  any required device-authority confirmation.
  For such an unrecorded member the probe reads its journal history within
  the same deadline: activity in this boot or a failed/blocked journal
  readback is a closure reason, never deferred to a later evidence stage. One
  shared manager/cgroup observation drives stop issuance, member verification
  and the closure decision; the closure-only facts are added to that same
  snapshot. Process metadata for descriptor holders and ALSA owners, and the
  authority confirmation document, are captured into that snapshot as well,
  so the decision and the evidence builders judge the same facts instead of
  re-reading `/proc`, `/proc/asound` or the confirmation path afterwards.
  The descriptor table is scanned in parallel with a fixed four-worker batch
  (independent of host CPU count) and process metadata is read once per
  scanned process, not per matching holder.
  After the last decision-bearing readback completes, the supervisor compares
  a freshly sampled monotonic clock with the absolute quarantine deadline
  before marking closure proven; crossing it persists `quarantined` even when
  the late fact would have been affirmative, and never launches a new
  candidate. Once closure is proven inside the deadline, the frozen snapshot
  is only serialized into the
  `members`/`devices`/`connections` evidence files, so neither the unit/job
  reads, the descriptor scan nor the confirmation read is repeated between
  decision and evidence.
  If any decision-bearing fact is missing, unreadable or still shows a
  residual holder when the `500 ms` deadline passes, the supervisor persists
  `quarantined` at that deadline (the watchdog does so independently of the
  serial loop) and never writes `stopped`. When the serial coordinator
  reaches the deadline first it persists `quarantined` before any blocking
  forensics call. `stopped` is written only for complete evidence with no
  residual closure reason and only when the absolute deadline has not passed.
- `launch_window_ms` bounds how long a candidate group may take to bring all
  three fixed members to active with captured invocations, PIDs and cgroups.

The declared stop and kill windows bound supervisor-side process termination
but never extend the `500 ms` accounting/quarantine deadline. Audiod also
seals its control admission, media delivery and effect gates and bounds its
own driver and local cleanup within that deadline, independently of the
supervisor reply. The supervisor never waits for a blocked driver before
issuing the fixed `StopUnit` jobs.

### Device authority confirmation

By default the device evidence reads each substream's real
`/proc/asound/.../status` document, including the kernel's literal `closed`
state and the `-----` section separator in open-substream documents, and
matches open file descriptors by card, PCM, direction and node aliases. Any
state other than `closed` remains an open substream and blocks closure. A
recorded substream that is missing from `/proc/asound` is rejected unless an
affirmative confirmation file proves closure. A deployment that
requires an independent device-authority confirmation for every stop sets
`device_confirmation.require_authority_confirmation` to `true` and supplies
`confirmation_path` (absolute). The file must be a deployment-owned JSON
document refreshed for each stop. It is read once as part of the bounded
closure snapshot before the deadline is judged, and its result is what the
evidence files serialize:

```json
{
  "source": "alsa-driver-confirmation",
  "boot": "<32 lowercase hex kernel boot id>",
  "previous_group": "<32 lowercase hex previous group>",
  "all_handles_closed": true,
  "copies_reclaimed": true,
  "close_stops_immediately": true,
  "observed_at_ns": 123456789
}
```

## Managed graph ALSA device authorization

Formal initial install and every declared upgrade share one deployment
precondition and ordering. The managed graph must have an effective ALSA PCM
device grant before it touches ALSA and before a managed audio profile is
published, but that grant must not take effect for the current-generation
graph members until the old generation is closed: either a cold start has
proven no residue (`previous_group: null`), or an upgrade or recovery has
settled the old generation's complete `members`/`devices`/`connections`
evidence. The frozen design `luwe-audiod/design/system-audio.md` (§M-R1; anchor
`tsic/luwe-design@77aa7ee97b4b89be2c6ed46b4056fc8cf6bda307`) assigns this to
the administrator and the managed device policy: it grants the exact device
type, instance and access direction at the minimum granularity the platform
supports, and leaves unknown devices closed.

The formal policy may be pre-staged before deployment (the administrator
declares the served instances and directions ahead of time), but a staged
policy is not an effective grant and must not apply to the current-generation
graph members before closure. C-R5-E forbids any old member from re-starting,
re-acquiring or attaching between closure evidence and the new group start;
granting a new generation early would reopen a window for old handles or old
members to re-acquire access. The required order is:

1. **Prove closure or a clean cold start.** On a cold start the supervisor
   proves `previous_group: null`: all three fixed units never started in this
   boot, no in-flight jobs, empty cgroups, no journal activity, no external
   substitute graph residue and no ALSA substream/handle or managed endpoint
   residue. On an upgrade or recovery the old generation's complete
   `members`/`devices`/`connections` evidence shows the old entry, old graph
   and device I/O stopped. `ReadAdmission` `verified` only proves that old
   ledger; it does not grant devices.
2. **Apply the effective grant to the current-generation graph members.**
   Only after step 1 does the distribution's managed device policy make the
   per-instance and per-direction grant effective for the graph members'
   identity/session. Before the grant the candidate generation may be
   prepared (the fixed units may be started by the supervisor) but must not
   touch ALSA; a staged policy or an openable device node does not replace
   this step.
3. **Admit, then serve and publish.** With the effective grant in place,
   admission is verified for the same boot and candidate group
   (`ReadAdmission` `verified`), and only then is the managed audio profile
   published. Without the grant the graph is empty and cannot perform real
   ALSA playback or capture.

- **Who grants.** The system administrator through the distribution's managed
  device policy for the graph members' identity/session. This repository does
  not hardcode device numbers, ship udev ACL rules, or give `luwe-audiod` raw
  device access; the `luwe-audiod` account stays unprivileged and the grant is
  applied by the deployment policy. Adding the shared account to an `audio`
  group by hand is a diagnostic workaround, not a supported installation path.
- **What is granted.** The ALSA PCM instances and directions served by this
  deployment — for example on a `card0` HDA controller, playback `pcm0p`
  (`/dev/snd/pcmC0D0p`) and capture `pcm0c` (`/dev/snd/pcmC0D0c`) as separate
  direction grants for the graph members.
- **Readback: four distinct states.** Closure, effective grant, real I/O and
  readiness are separate facts; a staged policy or an openable device node
  proves neither an effective grant nor closure, and an admission `verified`
  receipt or the launch marker does not prove actual readiness. Record
  closure evidence before the effective grant and the effective grant before
  readiness. See the Evidence readback section for the selectors and
  commands.

Without this grant the managed graph is empty and cannot perform real ALSA
playback or capture: do not publish a managed audio profile. `verified`
admission only proves the old ledger, not device access. Per the same clause,
if the distribution cannot prevent unauthorized user processes from opening
raw ALSA nodes (including competing udev ACLs or group access), do not publish
the managed profile.

## Formal initial install

Follow the ordering in Managed graph ALSA device authorization: pre-stage the
managed device policy without making it effective for the graph members, let
the supervisor prove a clean cold start (`previous_group: null`, no residue),
then make the effective grant for the current-generation graph members, and
only then verify admission and publish the managed audio profile. Without the
grant the graph is empty and no managed audio profile may be published.

1. Provision the non-login `luwe-audiod` system account and group through the
   deployment's account management.
2. Install the audiod package (binary and `luwe-audiod.service`) and this
   supervisor package set.
3. Build, test and install the supervisor:

   ```sh
   cd supervisor
   make check
   make test
   make install
   ```

4. Make sure the single-member enablement from the audiod-only unit is not
   present:

   ```sh
   systemctl disable luwe-audiod.service
   rm -f /etc/systemd/system/multi-user.target.wants/luwe-audiod.service
   ```

   The drop-in clears `WantedBy=` for the unit, and the unit has
   `RefuseManualStart=yes`, so `systemctl start luwe-audiod.service` is refused.
5. Pre-stage the managed device policy (the declared card/PCM instances and
   directions) without making it effective for the `luwe-audiod` graph
   members.
6. Reload the manager and start the supervisor through the system manager:

   ```sh
   systemctl daemon-reload
   systemctl enable --now luwe-audio-supervisor.service
   ```

   The supervisor seals the start gate and proves the cold start before
   preparing the candidate generation; the candidate must not touch ALSA.
7. Verify the cold-start closure evidence (`previous_group: null`, complete,
   no residue) from the Evidence readback section, then make the effective
   grant for the current-generation graph members' identity/session.
8. Verify admission, real I/O and launch/evidence, then publish the managed
   audio profile:

   ```sh
   systemctl status luwe-audio-supervisor.service
   journalctl -u luwe-audio-supervisor.service -b --no-pager
   cat /run/luwe/audio-supervisor/current-group.env
   cat /run/luwe/audio-supervisor/launch/current.json
   cat /var/lib/luwe/audio-supervisor/deployment.json
   find /run/luwe/audio-supervisor/evidence -type f -name '*.json' | sort
   ```

The supervisor's first start in a new boot writes cold-start evidence
(`previous_group: null`) only after proving that all three fixed units were
never started in this boot, have no in-flight jobs, have empty cgroups and
have no journal activity in this boot, and that the declared external
substitute units (the default PipeWire/PulseAudio/WirePlumber system units)
were not started and left no cgroup or journal residue, and that no ALSA
substream/handle or managed endpoint residue exists. A missing or corrupt
durable record or launch marker is never treated as a cold start. Otherwise
the supervisor records `quarantined` and starts nothing.

## Declared upgrade combinations

Both upgrade sources below share the managed graph ALSA device authorization
order: pre-stage the formal policy, let the supervisor prove the old
generation's closure (or the clean cold start after reboot), then make the
effective grant for the current-generation graph members, then verify
admission, real I/O and readiness before publishing the managed audio
profile. Repeat the four-state readback in the Evidence readback section.

The managed release declares these upgrade sources:

1. **Fresh managed install** — the current audiod package plus this supervisor
   package set, installed before the first start in a boot.
2. **Upgrade from the audiod-only release** — the `luwe-audiod` package whose
   main unit had `Restart=on-failure`, `WantedBy=multi-user.target` and no
   supervisor or graph units. This is an offline upgrade:

   ```sh
   systemctl disable --now luwe-audiod.service
   # stop any manually started system pipewire/wireplumber under luwe-audiod
   # install the audiod package and this supervisor package set
   systemctl daemon-reload
   reboot
   # after reboot, with the old unit still disabled:
   systemctl enable --now luwe-audio-supervisor.service
   ```

   The reboot is part of the declared combination. It gives the supervisor a
   new kernel boot ID, and with the legacy unit disabled the cold-start
   evidence can prove that the old entry, old graph and device I/O did not run
   in the new boot. Run `fixtures/audio-restart/observe-*.sh` before and after
   the upgrade to retain the old entry, old graph, ALSA substream and managed
   endpoint readback. Apply the effective ALSA device grant only after the
   supervisor's cold-start (or old-generation closure) evidence is complete,
   then verify admission, real I/O and readiness.

   If the legacy unit already ran in the current boot, cold-start evidence is
   incomplete by design: the system manager reports the unit was started this
   boot, so the supervisor records `quarantined` and does not start a
   replacement graph. Do not treat a direct restart of `luwe-audiod.service`
   as recovery. Stop any old units, prove device I/O and endpoints are closed,
   then reboot and start the supervisor.

An upgrade from an unrecorded legacy start path that cannot prove the old
entry, graph and device I/O stopped is rejected with `quarantined`; it is
never admitted as a cold start.

## Maintenance and recovery

Use the supervisor unit as the only maintenance entry:

```sh
systemctl start luwe-audio-supervisor.service
systemctl stop luwe-audio-supervisor.service
systemctl restart luwe-audio-supervisor.service
```

- Stopping the supervisor stops all three members through the fixed systemd
  linkage (`BindsTo=luwe-audio-supervisor.service`) without depending on a
  socket reply.
- Restarting the supervisor loads the protected record for the same boot. If a
  group was left active, the stale start gate is removed first, the supervisor
  stops the verified recorded invocations, collects fresh
  `members`/`devices`/`connections` evidence and only then prepares one new
  candidate group. It does not reuse the old PipeWire/WirePlumber instances.
- A member exit or change, a launch failure or a lost authority stops the
  whole group; a member is never restarted by `Restart=` or by socket
  activation.
- Quarantine recovery: read `deployment.json` (`phase`,
  `quarantine_reasons`, `groups[].notes`, `groups[].stop.result_reasons`,
  `groups[].recovery`) and the evidence `reasons` fields, clear the residual
  unit/cgroup/ALSA/endpoint state, then restart the supervisor. The restarted
  supervisor reconciles the quarantined group in a separate
  `groups[].recovery` record (`status` from `reconciling` to `completed`,
  with its own `stage`, `reasons` and `evidence`). The original request
  settlement is preserved: `groups[].stop.status` stays `quarantined` with
  its original `result_reasons`, and the group `phase` is not rewritten to
  `stopped`. Only after recovery proves closure and collects complete
  evidence does the supervisor prepare one new candidate generation
  (`current_group` moves to the new candidate while the prior group entry
  keeps its `quarantined` facts and completed `recovery` record). If
  `record_lost` is set or the durable launch marker names the current boot,
  do not attempt a cold start: verify no old start path is enabled, reboot,
  and start the supervisor.

## Evidence readback

Each `ReadAdmission` response carries three non-empty protected references:
`members`, `devices` and `connections`, bound to the same boot, predecessor
(`previous_group`, or `null` for a verified cold start) and candidate group.
Each file contains the observation source, covered objects, completion flag,
reasons and timestamp. Useful commands:

```sh
RECORD=/var/lib/luwe/audio-supervisor/deployment.json
jq '.phase, .current_group, .previous_group, .last_evidence' "$RECORD"
jq '.groups[] | {group, phase, previous_group, stop, recovery, admission, last_evidence, notes}' "$RECORD"
jq '.requests' "$RECORD"
jq '{category, boot, previous_group, candidate_group, complete, reasons, observed_at_ns, covered}' \
  /run/luwe/audio-supervisor/evidence/*/*/members.json
```

The glob above is an inventory sweep across every boot and generation, not the
closure verdict. Select the current candidate's three referenced files as shown
in Device authorization readback below.

`members.json` records each fixed unit's recorded and current invocation,
termination state, in-flight jobs and recursive cgroup `populated`/process
readback. `devices.json` records ALSA substream state, open `/dev/snd/pcm*`
descriptor holders matched by card/PCM/direction and aliases, and optional
device-authority confirmation. `connections.json` records managed endpoint
paths, listener sockets and group-held server/bridge sockets; a vanished
listener does not prove closure while a recorded server copy or socket inode
remains in `/proc/net/unix` or in any process descriptor table.

### Device authorization readback: four states

Closure, effective grant, real I/O and readiness are distinct facts; a staged
policy, an openable device node, an admission `verified` receipt or the
launch marker proves none of them alone. Read them in this order and record
that closure evidence precedes the effective grant and graph readiness.

First select the current candidate's three evidence references from the
protected record — not a glob over every boot or generation — and verify each
document matches that same boot, predecessor and candidate group, with
`complete: true` and `reasons: []`:

```sh
RECORD=/var/lib/luwe/audio-supervisor/deployment.json
# boot, previous_group, candidate group, three paths, snapshot observed_at_ns
jq -r '
  . as $record
  | (.groups[] | select(.group == $record.current_group)) as $g
  | ($g.last_evidence // $record.last_evidence) as $e
  | [ $record.boot,
      ($g.previous_group // "null"),
      $g.group,
      $e.members,
      $e.devices,
      $e.connections,
      ($e.observed_at_ns | tostring) ]
  | @tsv
' "$RECORD"
```

Use those values as `$BOOT`, `$PREV`, `$CAND`, `$MEMBERS`, `$DEVICES`,
`$CONNECTIONS` and `$OBSERVED_AT_NS`, and check every file:

```sh
for file in "$MEMBERS" "$DEVICES" "$CONNECTIONS"; do
  jq --arg boot "$BOOT" --arg prev "$PREV" --arg cand "$CAND" \
     --arg observed "$OBSERVED_AT_NS" '
    { file: input_filename,
      same_boot: (.boot == $boot),
      same_previous: ((.previous_group // "null") == $prev),
      same_candidate: (.candidate_group == $cand),
      same_observed_at: ((.observed_at_ns | tostring) == $observed),
      complete: (.complete == true),
      empty_reasons: ((.reasons | length) == 0) }
  ' "$file"
done
```

All three must report `true` for every field; only then are the three
evidences complete for this candidate. `$OBSERVED_AT_NS` is the referenced
snapshot's `observed_at_ns` (this boot's `CLOCK_MONOTONIC` nanoseconds),
common to the three files, and is the closure timestamp to order against the
effective grant in state 2 within the same time domain.

1. **Closed (old generation, or cold-start no residue).** In `$DEVICES`, a
   recorded device is closed in one of two ways: `closed: true` (the kernel
   substream reads `closed`), or `closed: null` (the recorded PCM no longer
   appears in `/proc/asound`) with a valid `authority_confirmation`
   (`all_handles_closed`, `copies_reclaimed` and `close_stops_immediately`
   all true, with this file's `boot` and `previous_group`, and not predating
   the previous group). A cold start (`previous_group: null`) has no recorded
   device and must show no open present substream and no holder. Residual is
   any non-empty `open_fd_holders`, any `closed: false`, or `closed: null`
   without a valid authority confirmation:

   ```sh
   jq '
     . as $env
     | def authority_closed:
         (.authority_confirmation != null)
         and (.authority_confirmation.boot == $env.boot)
         and ((.authority_confirmation.previous_group // "null")
              == ($env.previous_group // "null"))
         and .authority_confirmation.all_handles_closed
         and .authority_confirmation.copies_reclaimed
         and .authority_confirmation.close_stops_immediately;
     { boot, previous_group, candidate_group, complete, reasons, observed_at_ns,
       verdicts: [ .observations[]
         | { node, direction, recorded, present, state, owner_pid, closed,
             open_fd_holders,
             verdict:
               (if (.open_fd_holders | length) > 0 then "residual:holder"
                elif .closed == false then "residual:substream-open"
                elif .closed == true then "closed"
                elif authority_closed then "closed:authority-confirmed"
                else "residual:missing-without-confirmation" end) } ] }
   ' "$DEVICES"
   cat /proc/asound/card*/pcm*/sub*/status
   fixtures/audio-restart/observe-alsa.sh
   ```

   Every verdict must be `closed` or `closed:authority-confirmed` (or no
   open substream/holder for a cold start), and the live `/proc/asound` and
   descriptor readback must agree.
2. **Effective grant (only after state 1).** Read the distribution's managed
   device policy for the graph members' identity/session and confirm the
   per-instance and per-direction entries together with their effective
   record. The effective record must bind the same `$BOOT` and `$CAND` and use
   the same time domain as `$OBSERVED_AT_NS` (`CLOCK_MONOTONIC` nanoseconds).
   The order is proven by `grant_ns > $OBSERVED_AT_NS`, or by an auditable
   event order in the same deployment record binding this boot and candidate
   and showing the grant strictly after the closure snapshot event. Equality
   (`grant_ns == $OBSERVED_AT_NS`) is not sufficient by itself; it is accepted
   only with that strict event order. A wall-clock timestamp or a monotonic
   value from another boot is not comparable to `$OBSERVED_AT_NS`, even when
   numerically larger. Without same-boot, same-candidate strict-ordering
   evidence, closure-before-grant is unproven and this state is not
   established. A staged-only declaration is not this state.
3. **Real I/O (only after state 2, while the graph runs).**

   ```sh
   PIPEWIRE_RUNTIME_DIR=/run/luwe-audio XDG_RUNTIME_DIR=/run/luwe-audio wpctl status
   grep -H . /proc/asound/card*/pcm*/sub*/status
   ```

   `wpctl status` lists the granted Devices/Sinks/Sources (with no grant it
   reports zero), and an open playback/capture stream shows a non-`closed`
   substream whose `owner_pid` belongs to `luwe-audio.slice` (check
   `/proc/<pid>/cgroup`). After stopping, the substream returns to `closed`.
4. **Ready (actual readiness, not admission).** An admission `verified`
   receipt and the candidate launch marker only associate the current
   admission and launch; they do not prove the graph is ready. The
   coordinator returns `verified` while the lifecycle is still `launching`
   with only audiod started (`read_admission_verifies_during_launch_for_live_audiod`),
   so `starting`/`launching` with `verified` is not Ready. Read actual
   readiness for the same boot and candidate group, and require all of:
   - the three fixed members are `active` under
     `/luwe.slice/luwe-audio.slice/` and each current `InvocationID` matches
     the candidate group's recorded member invocation (not merely started);
     this `active` state is a system-manager lifecycle condition, not graph
     readiness;
   - the effective device grant from state 2 is in place for this candidate;
   - the current lock state and bindings are re-verified for the candidate
     generation: after closure evidence is proven, holding back the new
     device authorization, the lock state or the binding respectively yields
     no readiness (AC-R5-S.2), and only when all are satisfied does the
     official service/user entry report the group ready and open media,
     leases and fds.

   ```sh
   jq -r '
     . as $record
     | (.groups[] | select(.group == $record.current_group)) as $g
     | { boot: $record.boot,
         current_group: $record.current_group,
         record_phase: $record.phase,
         group: { group: $g.group, phase: $g.phase, previous_group: $g.previous_group },
         members: [ ($g.members // [])[] | {unit, started, invocation, cgroup} ],
         granted_devices: ($g.granted_devices // []),
         admission: ($g.admission // null) }
   ' "$RECORD"
   systemctl show -p Id,ActiveState,SubState,InvocationID,ControlGroup \
     luwe-audiod.service luwe-audio-pipewire.service luwe-audio-wireplumber.service
   ```

   Ready requires the group `phase` to be `active`, and the three units must
   each show `ActiveState=active`, `ControlGroup` at
   `/luwe.slice/luwe-audio.slice/<unit>` and an `InvocationID` matching the
   recorded `members[].invocation` for this candidate. The supervisor sets
   `phase: active` only from the system-manager lifecycle: all three fixed
   units are `active`, no fixed-member job is in flight, and each recorded
   member has `started`, an `invocation`, a nonzero `main_pid` and
   `main_start_time`, and the fixed-unit cgroup path. It does not wait for
   graph services to become ready and does not check the current device
   authorization, lock state or bindings, so `active` is a necessary
   system-manager-layer condition, not a readiness signal. Actual Ready also
   requires the effective grant from state 2 and the current generation's
   lock state and bindings, read independently at the official entry: after
   closure evidence, holding back the new device authorization, the current
   lock state or the binding each leaves the official entry not ready and
   opens no media, Lease or fd (AC-R5-S.2). Read the lock state and binding
   from the current authority entry rather than inferring them from
   admission; `admission` being `verified`, the launch marker
   (`/run/luwe/audio-supervisor/launch/current.json`) or an `active` unit
   with a stale `InvocationID` is not readiness.

`fixtures/audio-restart/supervisor-request-audit.sh` reads the same protected
record by default and joins each authenticated request with its stop receipt
or admission verdict and evidence references for the same request, boot and
group generation.

## Unverified items

The repository's unit tests and packaging wiring tests are developer T-level
evidence. They use independent manager/kernel/device fixtures and a real
`SOCK_SEQPACKET` transport test; they do not run a live systemd deployment or
real ALSA hardware. D-level formal install/upgrade/restart exercises, real
ALSA playback/capture, two-seat/two-login checks and user-journey acceptance
belong to independent QA runtime acceptance, using the official entry above
and the fixtures in `fixtures/audio-restart/`.
