# Operations

## Install

Build and install with Cargo/Make:

```sh
make check
make test
make install
```

`make install` builds `target/release/luwe-audiod` and installs the binary to
`/usr/bin/luwe-audiod` and the system unit to
`/usr/lib/systemd/system/luwe-audiod.service` below `PREFIX` (default `/usr`).
An Arch Linux VCS package is described in `packaging/arch/PKGBUILD`.

The unit runs with `User=luwe-audiod`, `Group=luwe-audiod` and
`RuntimeDirectory=luwe-audiod`. Create/provision that non-login account through
the deployment's account management before starting the unit; no licence or
release distribution has been declared yet.

## Configuration and permissions

Defaults match `packaging/systemd/luwe-audiod.service`:

- `LUWE_AUDIOD_SOCKET=/run/luwe-audiod/control.sock`
- `LUWE_AUDIOD_ROLE_SOCKET=/run/luwe-audiod/role.sock`
- `LUWE_AUDIOD_SESSION_DIRECTORY=` (path to a deployment-owned trusted JSON
  session directory; empty resolves no sessions)
- `LUWE_AUDIOD_TRUSTED_ROLE_UIDS=` (comma-separated UIDs)
- `LUWE_AUDIOD_AUTHORIZATION_FILE=` (path to the root/service-owned
  authorization and consent document; empty rejects all system writes and
  capture/monitor consent)
- `LUWE_AUDIOD_EVENT_DIRECTORY=` (path to a deployment-owned lifecycle event
  spool directory; empty drains no external events)
- `LUWE_AUDIOD_DRIVER_INTERVAL_MS=50` (continuous expiry, reconciliation and
  event driver interval; must be positive, `0` is rejected so the driver
  cannot be disabled)
- `LUWE_AUDIOD_PIPEWIRE_RUNTIME_DIR` (falls back to `PIPEWIRE_RUNTIME_DIR`,
  then `XDG_RUNTIME_DIR`)
- `LUWE_AUDIOD_PIPEWIRE_REMOTE` (optional PipeWire remote name)
- `LUWE_AUDIOD_PIPEWIRE_BIN_DIR` (optional directory searched for the fixed
  PipeWire tools before `PATH`)
- `LUWE_AUDIOD_SUPERVISOR_SOCKET` (private supervisor control socket, default
  `/run/luwe/audio-supervisor/control.sock`)
- `LUWE_AUDIOD_SUPERVISOR_GROUP` (supervisor-assigned candidate group
  generation, 32 lowercase hex characters)
- `LUWE_AUDIOD_SUPERVISOR_UID` (expected supervisor UID, default `0`)
- `LUWE_AUDIOD_SUPERVISOR_INVOCATION` (optional pinned supervisor invocation
  identifier, 32 lowercase hex characters)
- `INVOCATION_ID` (systemd-injected audiod invocation identity, used when
  present)

Set `LUWE_AUDIOD_TRUSTED_ROLE_UIDS` to the UIDs of the system role issuer(s)
allowed to register Shell/Settings/proxy role records. An empty value accepts
no role registration. Do not use root or a shared user UID to widen this list.

`LUWE_AUDIOD_AUTHORIZATION_FILE` is re-read on every authorization query and
fails closed with `authority_unavailable` when missing or malformed. It is a
JSON document `{"permits":[...],"consents":[...]}` owned by root or the
service user. A permit binds the original peer UID and process, action, target
and exact intent; a consent binds UID, process, category and endpoint
generation. A matching record can be revoked or expired, which maps to
`revoked` or `expired`; no match maps to `not_authorized`. Replace the file
atomically to revoke or extend a record.

`LUWE_AUDIOD_EVENT_DIRECTORY` lets a trusted deployment integration submit
lock, logout and seat-retirement events as `*.json` files, each holding one
event or an array of events (`{"event":"lock_login","login_id":"..."}`,
`{"event":"logout","login_id":"..."}`,
`{"event":"seat_retired","seat_id":"..."}`). The continuous driver drains and
removes processed files. The driver also expires leases and re-resolves each
live connection against the session directory so a changed or removed entry
drops only the affected connection.

The deployment must also supply the trusted session directory that maps a
live peer process to its login/domain/seat/attachment context through
`LUWE_AUDIOD_SESSION_DIRECTORY`. The directory and each `*.json` entry must be
owned by root or the `luwe-audiod` service user and must not be group- or
world-writable. Each entry is
`{"peer":{"pid":u32,"uid":u32,"start_time":u64},"context":Context}` with
non-empty login/domain/seat/attachment generations and no scope. Only an exact
PID/UID/start-time match with a unique context resolves; malformed, insecure
or ambiguous entries resolve nothing. Leaving the variable unset keeps
session-scoped reads and writes fail-closed. Automatic Seatloom/logind
updates into this directory are not implemented yet, so the deployment's
authority integration must maintain it.

`LUWE_AUDIOD_SUPERVISOR_SOCKET` and `LUWE_AUDIOD_SUPERVISOR_GROUP` are both
required together: when either is set, the audiod instance binds to that
candidate group generation and starts quarantined with an empty graph until a
fresh `ReadAdmission` returns `verified` with complete old-group-stopped
evidence. A partial or malformed binding fails closed at startup instead of
silently running unsupervised. Without any supervisor binding the daemon keeps
the direct graph read path. The audiod-side client is implemented here; the
real `luwe-audio-supervisor.service`, its three-unit wiring and device/endpoint
forensics belong to the managed release maintainers and are not provided by
this repository. Do not announce the system audio profile from a stand-in
supervisor or from the audiod unit alone.

Sockets are owned by the `luwe-audiod` runtime directory. Every connection is
still authenticated with `SO_PEERCRED` and process start-time identity; file
permissions are not treated as authorization. Every frame segment (header and
body) is checked against `SO_PASSCRED`/`SCM_CREDENTIALS` so an inherited or
forwarded socket cannot change the sending subject for either part. The role
socket additionally checks the trusted UID allowlist. Media endpoints carry
their own `SO_PASSCRED`; confirmation is verified on the received endpoint
against the original creator process instance (PID, UID and `/proc` start
time) and direction. If the creator process start time cannot be read or no
longer matches, confirmation returns `unauthenticated`.

## Start and inspect

```sh
systemctl daemon-reload
systemctl start luwe-audiod.service
systemctl status luwe-audiod.service
journalctl -u luwe-audiod.service -b
luwe-audiod --version
```

`luwe-audiod --version` reports the package version and protocol major/minor.
A healthy socket accepts `negotiate` with major `1` and returns an
`authority_generation`. A `read` with no session context returns the empty
filtered projection; it does not invent a login or seat.

## Backend and graph state

The production `SystemBackend` controls the system PipeWire graph only through
the fixed tools `pw-dump`, `pw-cli`, `pw-link` and `pw-metadata` against the
configured confined runtime directory. It reads cards, profiles, ports,
playback/capture/monitor endpoints, hardware controls and `luwe.audio.*`
policy metadata from `pw-dump`; writes create confined managed nodes, link and
close streams, switch routes, publish session route defaults and privacy
policy, and set hardware level or profile. Each committed stream attaches a
`pw-cat` media bridge connecting the confined node with the delivered media
endpoint; start is transactional and reaps the child on setup failure. Close
is bounded inside the C-R5 500 ms window: buffered-close evidence is reported
only after endpoint shutdown, child exit and pump join succeed before the
deadline, while late or missing evidence returns incomplete evidence so the
authority quarantines the stream, and any unreaped child or blocked pump is
handed to a managed cleanup thread instead of blocking close or `Drop`.
Close-time graph commands (`pw-dump`, `pw-link -d`, `pw-cli destroy`) run
under the same close deadline; the production runner kills the command's
process group on timeout and the backend returns incomplete evidence without
waiting past the window. Deferred cleanup is enqueued on a channel owned by an
independent coordinator, so `close` and `Drop` do not share the coordinator
lock or wait for an existing backlog; the coordinator retries jobs without new
media traffic, and the continuous driver retries cleanup/reaper coordinator
startup each tick if the first spawn fails. A process that is still unreaped
when cancellation grace expires or `try_wait` errors is transferred to the
managed reaper, which keeps ownership until a confirmed reap or requests a
system supervisor stop; a permanently blocked cleanup job also requests that
stop disposition. A route switch reads back that
the old link is gone before creating the new link. Every write is confirmed by
a fresh
`pw-dump` readback; a command failure or a readback mismatch fails rather
than reporting success. Missing runtime directory or tools return
`authority_unavailable`.

`SystemBackend` never invents physical evidence: `physical_blocked` stays
unknown when PipeWire cannot report it, and a profile/hardware write is
verified from the new graph state instead of assuming the requested value.
The production daemon starts with `SystemBackend::new()`; deployments must
provision the PipeWire runtime and tools for the service account.
Because the managed PipeWire unit starts after `luwe-audiod.service`, the
continuous driver re-reads the graph every 200 ms with each read bounded to
200 ms. PipeWire may publish cards, profiles, ports, playback/capture/monitor
endpoints and hardware controls in any order and at any time, so each
snapshot is merged additively: absent objects are inserted, existing
authority-owned objects are kept, late port/endpoint references on seen
profiles and ports are unioned, and `revision` advances only when something
new was added. There is no terminal readiness latch on any endpoint class.
Snapshots also carry process-local provenance (verified `object.serial` and
whether the active profile came from a Device `Profile` parameter) that never
enters the wire protocol or `read`/`subscribe` output. Same-ID replacement is
accepted only with positive evidence: an unconfirmed `p0` placeholder becoming
a confirmed active profile on the same serial, or both sides carrying verified
and different `object.serial` values. A generation string change alone, a
missing class in one snapshot or a fallback `p0` never replaces or rolls back
published objects. Authoritative removal, profile switch, replug and
positive-evidence replacement retire the old full `(kind, id, generation)`
references; tombstones are not cleared by TTL, capacity or snapshot omission,
and only `set_supervisor` or `restart_service` starts a new graph source epoch
that rejects older in-flight refreshes at commit. Replacement revokes old
bindings, leases, pending offers, routes and media descriptors before the
commit gate; backend close evidence runs outside the gate, and an unproven
close is recorded `quarantined` with its reservation kept. The final merge is
in-memory under the commit gate after rechecking epoch, admission and seal.
Late same-generation hardware controls attach only when the snapshot's
endpoint carries an exact matching control record, and acquire/execute verify
the full control reference. A sealed generation or closed admission gate
refuses the refresh, and authority-owned capture privacy state is preserved
across merges.

The fixture backend in tests uses pipe-backed media descriptors and a
controllable clock to prove lease, offer, close and revocation ordering.
`tests/system_backend.rs` drives `SystemBackend` with a fake PipeWire command
runner; neither establishes real hardware availability.

## Revocation and restart

The continuous driver applies trusted lifecycle events from the configured
event spool, re-resolves live connections against the session directory and
expires due leases even when no client is calling. Trusted in-process callers
also have the event methods listed in [the protocol reference](../ref/protocol.md):
`lock_login`, `logout`, `seat_retired`, `remove_card`, `replug_card`,
`set_profile`, `set_privacy_block`, `set_monitor_audience` and
`restart_service`.

- Lock seals the login's effect gate and discards media; it does not touch an
  independent seat. Unlock never auto-resumes old streams.
- Logout stops streams and drops routes/roles; seat retirement releases only
  the departing attachment.
- Unplug rotates card/endpoint generations and closes old media; replug does
  not migrate streams to same-named endpoints.
- `restart_service` replaces the authority generation, drops leases, requests,
  roles and offers, fences all live streams and calls backend restart under a
  single shared 450 ms C-R5 window, and leaves streams suspended with routes
  cleared until a new graph readback and fresh bindings exist. Returned
  revocation records and audit history report the same final result; a stream
  or graph restart without complete close evidence is recorded `quarantined`
  in both, keeps its capture/monitor reservation, and requests a supervisor
  stop instead of reporting `stopped`. The failure path creates one stop
  deadline shared by the `StopGroup` handshake and the daemon's evidence and
  bounded exit.

Without both link-closed and buffered-closed evidence the stream stays
quarantined, its capture/monitor reservation is retained, and a new grant on
the same source is refused with `conflict`. The configured service supervisor
restarts failed instances with backoff; a restarted instance never accepts
old capabilities or request IDs.

## Supervisor stop disposition

The production daemon installs a `SystemSupervisor` disposition before
spawning the control, role and driver loops. When a C-R5 cleanup or fault-group
path cannot prove that managed instances stopped and reports persistent missing
evidence, it requests a supervisor stop with the failing reason. The daemon
observes that request without waiting for a signal, seals the control and role
listeners first so no new client can enter, and then waits at most a bounded
window for the continuous driver's actual thread exit, whose sleep is
interruptible. A completion notification from the driver loop does not end the
wait before the thread exits, so a blocking lifecycle-source destructor cannot
extend the window. If the driver is blocked on authority or graph work or is
still exiting, the process entry point detaches it and still exits non-zero,
leaving the service supervisor to terminate the failure group. In-process
callers of `DaemonServers::stop` receive `DriverStop`: a driver that misses the
window is returned as `DriverStop::TimedOut(UnfinishedDriver)` so the caller
retains ownership and can keep observing its exit instead of losing the
handle. The
systemd unit uses `Restart=on-failure` with backoff and
`KillMode=control-group`, so the service manager terminates any remaining
managed `pw-cat` processes in the failure group before restarting a fresh
daemon. A first cleanup or managed-reaper coordinator spawn failure is
retried by the continuous driver; no further media traffic is required for
recovery. Real systemd start/restart of this disposition remains deployment
acceptance evidence.

When a supervisor binding is configured, the first observation of a supervisor
stop or supervision loss creates one absolute 500 ms deadline carried by a
one-shot stop event. The driver only seals `State`-independent local effects
(control admission, existing connection effect gates and media deliveries)
and publishes that event; the daemon owns listener sealing, the single bounded
`StopGroup` request (same request ID, boot, group and reason on every retry),
quarantine and stop evidence, and the bounded driver wait, all drawn from the
same deadline before the non-zero exit. A lost receipt does not revoke the
accepted stop or redirect it to a new generation. If `State` is held across
the diagnostic slice, the deferred quarantine and stop evidence remain
readable lock-free before exit and are flushed into the audit history by the
next `State` holder. A failed fault-group restart uses the same single
deadline and event for its `StopGroup` request and the daemon stop path rather
than a second send window. Fault-group restarts that cannot prove all managed
instances stopped keep the authority quarantined with the original request ID,
group generation and evidence fields in the diagnostic record;
`ReadAdmission` is re-requested for every operation, so a cached `verified`
result never authorizes a later graph or media request.

## Rollback

Stop the service, reinstall the previous package version, and restart. No
on-disk state is stored by `luwe-audiod`; streams, leases, roles, request
records and bindings are in memory and are rebuilt from current graph and
authorization state. If a live backend cannot provide closing evidence, keep
the affected device quarantined rather than claiming a rollback.

## Managed graph bindings

The managed PipeWire graph observer (`luwe-audio-graph-observer.service`),
the M-R1 device policy entry (`luwe-audio-device-policy`) and the managed
change entry (`luwe-audio-graph-change`) are documented in
[Managed graph bindings](audio-graph-bindings.md).

## Known gaps

- The daemon can read a configured session directory and trusted role UID
  allowlist, authorization/consent file and lifecycle event spool, but no
  live Seatloom/logind writer maintains those files yet, and the
  authorization source is file-backed rather than a live polkit adapter.
- Real PipeWire/WirePlumber/ALSA and formal package install/upgrade checks
  remain unverified deployment evidence. The `pw-cat` media bridge is
  exercised only through the fake PipeWire command runner; live
  PipeWire/WirePlumber is not verified.
- Physical privacy blocking has no live-hardware proof path yet and stays
  reported as unknown instead of inferred from policy metadata.
