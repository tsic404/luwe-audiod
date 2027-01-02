# luwe-audiod

`luwe-audiod` owns LUWE's system audio authority: the audio object graph,
per-seat bindings and session routing policy, revocable leases, and the local
control and role IPC sockets. Unprivileged clients and per-login fact
projection stay in `luwe-services`; this service never exposes raw graph
addresses or hardware control files.

## Status

Rust implementation of the frozen design at
`tsic/luwe-design@77aa7ee97b4b89be2c6ed46b4056fc8cf6bda307`
(`luwe-audiod/design/system-audio.md`: M-R2, C-R4, C-R4-F/R/I/S, C-R4-P,
C-R5, C-R5-S, C-R5-E;
`luwe/adr/ADR-001.md` accepted; identity matrix in
`luwe/design/system-resources.md`).

Implemented in this slice:

- Kernel `SO_PEERCRED` peer identity, process start-time instance checks, and
  per-segment `SO_PASSCRED`/`SCM_CREDENTIALS` verification that the header and
  every body chunk of a control or role frame come from the fixed connection
  subject; a header/body split across processes is rejected. A private role
  socket is limited to deployment-configured trusted UIDs (or an injected
  `RoleIssuer`).
- Daemon wiring through `DaemonConfig`: configurable control/role sockets, a
  trusted JSON session directory (`LUWE_AUDIOD_SESSION_DIRECTORY`) and a
  trusted role-issuer UID allowlist (`LUWE_AUDIOD_TRUSTED_ROLE_UIDS`), a
  re-read authorization/consent document (`LUWE_AUDIOD_AUTHORIZATION_FILE`),
  a lifecycle event spool (`LUWE_AUDIOD_EVENT_DIRECTORY`) and a continuous
  driver (`LUWE_AUDIOD_DRIVER_INTERVAL_MS`) that expires leases, reconciles
  live connections against the session directory and drains lifecycle events.
  Missing configuration stays fail-closed.
- Authoritative `AudioCard`, `AudioProfile`, `AudioPort`, playback, capture
  and monitor endpoint, `AudioStream`, `SessionRoute` and binding readback.
- `exclusive_card`, `shared_endpoint` and `stream_route` conflict rules.
- C-R2 leases with capabilities, request IDs, revocation epochs, one-shot
  five-second media offers, `SCM_RIGHTS` descriptor delivery, confirmation on
  the received media endpoint (kernel sender, direction, consent and creator
  process instance verification; an unreadable process start time is
  `unauthenticated`), renewal of the current media lease, and closing
  evidence that keeps a reservation quarantined when link or buffered close
  is unproven.
- C-R5 lock, logout, seat retirement, unplug/replug, profile switch, privacy
  block, monitor audience change and authority restart states and readback,
  plus continuous expiry and session-directory reconciliation in the daemon
  driver.
- C-R5-S/C-R5-E supervised stop handoff: a private `SOCK_SEQPACKET`
  supervisor client on `/run/luwe/audio-supervisor/control.sock` speaking
  `StopGroup`/`ReadAdmission` v1 (same-ID receipt replay, lost-receipt retry
  without a new generation, required error-code mapping), local sealing of
  admission, connection gates and media delivery before every `StopGroup`
  request, and admission of a new graph only from a fresh `verified` verdict
  with complete old-group-stopped evidence; blocked, wrong-generation,
  missing-field, late old receipt and lost-supervisor verdicts keep the
  authority quarantined with the original request ID, group generation and
  evidence fields in the diagnostic record. The real
  `luwe-audio-supervisor.service` and its device/endpoint forensics belong to
  the managed release maintainers.
- C-R4-S stream level, hardware level, profile and privacy system-write
  authorization using trusted roles plus explicit permits.
- C-R4-I route delegation: `role_instance`-bound direct and
  `services_route_proxy` paths, `register_route_delegate`,
  `register_route_request`, `get_route_delegation`,
  `prepare_route_delegation`, `finish_route_delegation`,
  `acquire_delegated_route` and `cancel_route_delegation`, with the 5 s
  handoff window, `prepared_until_ns`, `confirm`/`decline`, one-shot
  redemption and cancellation records.
- M-R2 system graph adapter: `SystemBackend` owns the system graph through
  fixed `pw-dump`, `pw-cli`, `pw-link` and `pw-metadata` tools against a
  confined runtime directory, with managed node creation, a `pw-cat` media
  bridge per committed stream (transactional start reaps the child on setup
  failure; close is bounded inside the C-R5 500 ms window and reports
  buffered close only after endpoint shutdown, child exit and pump join
  complete before the deadline, otherwise returning incomplete evidence for
  quarantine and handing any unreaped child or blocked pump to a managed
  cleanup owner; close-time `pw-dump`, `pw-link -d` and `pw-cli destroy`
  commands share that deadline. Deferred cleanup is enqueued on a channel
  owned by an independent coordinator, so `close`/`Drop` never share its lock
  or wait for the backlog; the coordinator retries without new media traffic,
  the continuous driver recovers a failed first coordinator spawn, and a
  permanently blocked job requests the production C-R5 system supervisor
  stop disposition. That stop request wakes the daemon, seals the control and
  role listeners before a bounded wait for the driver's actual thread exit
  (a completion notification alone does not end the wait), and exits non-zero
  so systemd stops the whole failure group; an in-process `DaemonServers::stop`
  returns `DriverStop` so a caller keeps ownership of a driver that misses the
  window instead of losing it. A command child or
  bridge process that is still unreaped after cancellation grace or a
  `try_wait` error is transferred to a managed reaper that keeps ownership
  until confirmed reap or supervisor escalation; the command runner bounds
  output draining, honors cancellation and reaps the command process group, a
  repeated close cannot gain buffered-close evidence while the original
  bridge is unresolved, and a fault-group restart shares one 450 ms window
  across all stream fences and the backend restart, recording `quarantined`
  consistently in both the return value and audit history without releasing
  reservations when close or graph evidence is missing), link commit and
  close, route switch that reads back old-link removal before creating the
  new link, session policy, hardware level, profile and privacy writes each
  confirmed by a fresh `pw-dump` readback.

The following paths remain environment-dependent or incomplete:

- The production daemon accepts a deployment-owned session directory and role
  issuer UID allowlist, but no Seatloom/logind writer populates the directory
  yet. Without configuration both stay closed: no session resolves and no
  role registration is authorized.
- `SystemBackend` needs a provisioned PipeWire runtime directory and the
  PipeWire tools from `PATH` or `LUWE_AUDIOD_PIPEWIRE_BIN_DIR`; when they are
  absent the backend returns `authority_unavailable` instead of pretending
  success. Physical privacy blocking is only reported as `physical_blocked`
  when PipeWire exposes evidence; otherwise it stays unknown.

## Managed graph and audio grant chain

- `mic-gate/`: the physical microphone gate publisher/watch CLI, grant
  authority (v2 catalog and candidate exchange), graph registrar, and the
  `luwe-audio-graph-change` switch entry. The managed graph observer in
  `src/graph_observer.rs` owns the backend socket and change gate; the
  retired `luwe`-side graph producer is not shipped.
- `src/graph_bindings.rs`, `src/device_policy.rs` and `src/graph_observer.rs`:
  object-level open proof, M-R1 grant publication/revocation and protected
  record updates, and proven binding observation with seal holds.
- `fixtures/audio-mic-gate/` and `fixtures/audio-graph-bindings/`:
  positive/negative same-version fixtures for the gate, authority, registrar,
  observer and switch entry.

## Build and test

Requires Rust 1.80 or newer.

```sh
cargo build --locked
cargo test --locked
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
```

`cargo test --locked` runs 110 tests (19 library unit tests and 91 integration
tests across seven suites), plus three ignored child-process entrypoints used
by the fd-handoff, split-frame body-credential and media-endpoint-transfer
tests, including real Unix-socket IPC, per-segment credential checks across
two processes, `SCM_RIGHTS` media handles and media-endpoint confirmation, two
different UID/session identities with fixture peers, mode conflicts, C-R4-I
delegated route handoff, C-R5 revocation/readback state machines and daemon
driver, file-backed authorization through the production entry, and
`SystemBackend` graph and media-bridge operations over a fake PipeWire command
runner.

`make` wraps the same commands. `make install` installs the binary and the
systemd system unit below `PREFIX` (default `/usr`). CI should run the same
checks on pull requests and `main`/`multica/**` pushes.

## Install and run

Arch Linux package metadata is in `packaging/arch/PKGBUILD` (testing-AUR style
VCS package from `main`; record the installed commit as evidence). No licence
has been declared yet, so distribution is not authorized.

```sh
make install
systemctl daemon-reload
systemctl start luwe-audiod.service
luwe-audiod --version
```

The system unit runs as the dedicated `luwe-audiod` user and owns
`RuntimeDirectory=luwe-audiod`. Runtime discovery uses:

- `LUWE_AUDIOD_SOCKET` (default `/run/luwe-audiod/control.sock`)
- `LUWE_AUDIOD_ROLE_SOCKET` (default `/run/luwe-audiod/role.sock`)
- `LUWE_AUDIOD_SESSION_DIRECTORY` (trusted JSON session directory; empty
  resolves no sessions)
- `LUWE_AUDIOD_TRUSTED_ROLE_UIDS` (comma-separated allowlist; empty refuses all
  role registrations)
- `LUWE_AUDIOD_AUTHORIZATION_FILE` (re-read authorization/consent document;
  empty rejects all system writes and capture/monitor consent)
- `LUWE_AUDIOD_EVENT_DIRECTORY` (lifecycle event spool; empty drains no
  external events)
- `LUWE_AUDIOD_DRIVER_INTERVAL_MS` (continuous driver interval, default 50 ms;
  must be positive, `0` is rejected)
- `LUWE_AUDIOD_PIPEWIRE_RUNTIME_DIR` (fallback `PIPEWIRE_RUNTIME_DIR`, then
  `XDG_RUNTIME_DIR`) and `LUWE_AUDIOD_PIPEWIRE_REMOTE`
- `LUWE_AUDIOD_PIPEWIRE_BIN_DIR` (optional directory searched for the fixed
  PipeWire tools before `PATH`)

Environment variables are discovery only; authorization always uses kernel
peer credentials, live process instances and trusted authority records.

## Layout

```text
src/protocol.rs        wire types, error codes, limits and request/response
src/model.rs           authoritative audio objects, leases and readback records
src/identity.rs        SO_PEERCRED identity, process liveness, session directory
src/lease.rs           capabilities, request generation checks and expiry
src/adapters.rs        graph backend boundary, PipeWire adapter and fixture
src/audio.rs           authority state machine, modes, leases, routing, C-R5
src/ipc.rs             authenticated control/role sockets and SCM_RIGHTS
src/authorization.rs   file-backed system-write and capture consent source
src/client.rs          luwe-services client connection and action helpers
src/daemon.rs          daemon entrypoint, sockets, lifecycle spool and driver
src/main.rs            CLI version flag and daemon startup
mic-gate/              audio grant catalog, physical gate, registrar, change entry
fixtures/              same-version audio gate and graph binding fixtures
tests/                 contract, isolation, modes, revocations and real IPC
packaging/             systemd unit and Arch Linux package metadata
docs/                  protocol, clause map, test coverage and operations
```

## Unverified scope

- Real PipeWire/WirePlumber linking, ALSA device control, profile activation,
  `pw-cat` media transport, physical privacy blocking and closing evidence
  were not run against a live graph; `tests/system_backend.rs` drives
  `SystemBackend` through a fake PipeWire command runner and the fixture
  backend proves policy, bridge routing and state sequencing only.
- No live Seatloom or logind synchronization writes into the trusted session
  directory or lifecycle event spool yet, and the authorization/consent source
  is file-backed rather than a live polkit adapter; `tests/daemon_wiring.rs`
  exercises the configured directory, role issuer, authorization file,
  lifecycle spool and driver with the current kernel peer identity.
- No formal package installation or systemd start/restart was performed on a
  supported test machine.
- Two-UID isolation is proven over real Unix sockets with fixture identities
  and a real `SO_PEERCRED` handshake from one process; two distinct kernel UIDs
  were not available in this workspace. Per-segment credential checks and the
  media-endpoint transfer rejection were exercised across two real kernel PIDs
  within one UID.

## Documentation

- [Protocol reference](docs/ref/protocol.md): sockets, methods, actions,
  readback, errors and limits.
- [Design clause map](docs/dev/map.md): frozen clause to code and named tests.
- [Test coverage](docs/dev/test-coverage.md): assertion coverage and gaps.
- [Operations](docs/ops/runbook.md): install, permission inputs, restart and
  rollback.
- [Physical microphone gate](docs/ops/audio-mic-gate.md) and
  [protocol reference](docs/ref/audio-mic-gate.md).
- [Grant authority and v2 catalog](docs/ops/audio-grant-authority.md) and
  [catalog reference](docs/ref/audio-grant-catalog.md).
- [Managed graph registrar](docs/ops/audio-graph-registrar.md) and
  [managed graph bindings](docs/ops/audio-graph-bindings.md).

## Contributing

Tests are required for behaviour changes; `cargo test --locked` must pass.
Keep the design repository read-only and follow the workspace commit-message
standard. No security policy or licence is published yet.
