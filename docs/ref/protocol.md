# Protocol reference (version 1)

This is the implementation's local Unix-socket protocol. Field semantics come
from frozen C-R2/C-R4/C-R5; the byte layout and method envelope are this
implementation's transport choice.

## Transport and identity

- Control socket: `LUWE_AUDIOD_SOCKET`, default
  `/run/luwe-audiod/control.sock`.
- Role socket: `LUWE_AUDIOD_ROLE_SOCKET`, default
  `/run/luwe-audiod/role.sock`.
- Each message is a 4-byte big-endian length followed by a UTF-8 JSON body.
  Frames are capped at 4 MiB. Up to four `SCM_RIGHTS` descriptors may accompany
  a message; media delivery sends exactly one.
- Each connection is authenticated with `SO_PEERCRED` plus the peer's
  `/proc/<pid>/stat` start time. A recycled PID never inherits the old process
  instance. Liveness and process instance are rechecked on operations.
- Both sockets enable `SO_PASSCRED` and read each frame through `recvmsg`.
  Every received segment (the 4-byte header and each body chunk) carries its
  own `SCM_CREDENTIALS`; the receive loop records the header and body sender
  credentials and flags a conflict when any two segments, or the header and
  the body, come from different senders. Verification then requires every
  present credential set to match the fixed connection peer's PID, UID and
  process start time. A frame whose header or body comes from another
  process, for example after the connected control descriptor is inherited or
  forwarded via `SCM_RIGHTS`, returns `unauthenticated` without dispatching
  the request and closes that connection.
- Media endpoints are `SOCK_SEQPACKET` pairs created with `SO_PASSCRED` on both
  ends. A confirmation datagram is read with `recvmsg` from the service end,
  and its `SCM_CREDENTIALS` must always match the original creator process
  instance (PID, UID and `/proc` start time). A missing, mismatched or
  unreadable start time returns `unauthenticated`.
- The role socket additionally requires the peer UID to be in
  `LUWE_AUDIOD_TRUSTED_ROLE_UIDS` (the default `RoleIssuer`). An empty list
  refuses all role operations.
- Environment variables are discovery/configuration inputs only. They never
  establish identity or authority.

## Session resolution and deployment wiring

`DaemonConfig` reads `LUWE_AUDIOD_SOCKET`, `LUWE_AUDIOD_ROLE_SOCKET`,
`LUWE_AUDIOD_SESSION_DIRECTORY`, `LUWE_AUDIOD_TRUSTED_ROLE_UIDS`,
`LUWE_AUDIOD_AUTHORIZATION_FILE`, `LUWE_AUDIOD_EVENT_DIRECTORY` and
`LUWE_AUDIOD_DRIVER_INTERVAL_MS` (default 50 ms; must be positive, `0` is
rejected so the continuous driver cannot be disabled). Missing values fail
closed: an empty session directory resolves no peer to a context, an empty
UID allowlist authorizes no role issuer, and an unset authorization file
rejects every system write and capture/monitor consent.

While running, the daemon spawns a continuous driver that repeatedly
(1) expires due leases and media offers, (2) re-resolves every established
connection against the current session directory and drops a connection whose
live process or resolved context changed, and (3) drains trusted lifecycle
events. `LUWE_AUDIOD_EVENT_DIRECTORY` is a deployment-owned spool directory of
`*.json` files, each containing one event or an array of events such as
`{"event":"lock_login","login_id":"..."}`,
`{"event":"logout","login_id":"..."}` or
`{"event":"seat_retired","seat_id":"..."}`. Drained files are removed.

`LUWE_AUDIOD_AUTHORIZATION_FILE` is re-read on every query. It contains
`{"permits":[SystemPermit...],"consents":[ConsentRecord...]}`. A matching,
unrevoked, unexpired record authorizes the action; a matching revoked record
returns `revoked`, an expired one `expired`, no match returns
`not_authorized`, and a missing or invalid document returns
`authority_unavailable`. System-write permits bind the original peer UID and
process, action, target and exact intent; consent records bind UID, process,
category and endpoint generation.

`LUWE_AUDIOD_SESSION_DIRECTORY` loads a file-backed trusted directory owned by
root or the service user and not writable by group or others. Each `*.json`
entry is a regular file with the same ownership and mode rule, containing
`{"peer":{"pid":u32,"uid":u32,"start_time":u64},"context":Context}`. A context
must carry non-empty login, domain, seat and attachment generations and no
scope. Entries are revalidated on each resolve; malformed, insecure or
ambiguous entries resolve nothing, and only an exact PID/UID/start-time match
is considered.

Requests are `{"id":u64,"method":string,"params":...}`. Responses are either
`{"id":u64,"result":...}` or
`{"id":u64,"error":{"code":string,"detail":string?}}`.

`negotiate` reports this implementation's `capabilities`; version 1 advertises
`audio.route_delegation_v1`, the optional capability under which a
capable client uses `get_route_delegation` and `finish_route_delegation`
without changing C-96 requests or responses.

## Control methods

| Method | Params | Result |
| --- | --- | --- |
| `negotiate` | `{major:uint16}` | `{major,minor,authority_generation,capabilities}`; unknown major returns `protocol_mismatch` |
| `read` | `{filter?:Ref}` | filtered authoritative readback |
| `subscribe` | `{cursor?:string}` | `{subscription,readback}`; stale or foreign cursor returns `resync_required` |
| `reserve_request_id` | `{}` | `{request_id}` valid for 30 s, bound to this connection and authority generation |
| `acquire` | `AcquireParams` | `{lease,capability,expires_at_ns,gate_id,revocation_epoch}` |
| `execute` | `ExecuteParams` | action result or rejection record |
| `release` | `{lease:Ref,capability}` | `{lease,state:"revoked",already_revoked}` |
| `take_media_handle` | `{media_offer}` | one `SCM_RIGHTS` fd plus `{stream,lease,handle_kind:"media_connection",category}` |
| `confirm_media` | `{media_offer}` | triggers confirmation after the client has sent a confirmation datagram on the received media endpoint; commits the graph stream and returns `state:"active"` |
| `register_route_delegate` | `{context}` | `{delegate:Ref,expires_at_ns}`; a `services_route_proxy` connection registers at most one delegate per process and context |
| `register_route_request` | `{sender:BusSender,request:RouteDelegationRequest}` | `{state:"received",request_id,accept_by_ns}`; records the original request for the proxy's authenticated sender and exact context |
| `get_route_delegation` | `{sender:BusSender,request_id}` | `RouteDelegationOffer`; `not_ready` until the proxy delegate exists and validation passes |
| `prepare_route_delegation` | `{offer:RouteDelegationOffer,request:RouteDelegationRequest}` | `{request_id,prepared_until_ns}`; original Shell/Settings connection checks both roles, authority generation, revision and route selection; creates no lease and does not touch the graph |
| `finish_route_delegation` | `{request_id,decision}` | `confirm` returns a locked `confirmed` receipt; `decline` returns `rejected`/`not_authorized`; another decision is `invalid_argument` and changing a locked decision is `conflict` |
| `acquire_delegated_route` | `{offer,request,origin_process}` | one-shot `AcquireResult` lease bound to the proxy connection, original connection and role, request and offer |
| `cancel_route_delegation` | `{offer,origin_process}` | idempotent `{status:"cancelled",request_id}`; only the same proxy connection, context, origin process and offer; later prepare/redeem stay closed through the handoff deadline |

`AcquireParams` contains `target:Ref`, optional `binding:Ref`, `action`,
`context`, optional `ttl_ms` (1 to 30000, default 30000) and optional `intent`.
`ExecuteParams` contains `meta` (`request_id`, `authority_generation`,
`context`, `expected_revision`), `target`, optional `binding`, `lease`,
`capability`, `revocation_epoch`, `action` and `payload`.

An issued lease is usable only on the connection, authority generation,
target, binding, action, intent and epoch it was issued for. `Execute` consumes
the one-shot request ID before evaluating the action. A retry of the same
request and parameters returns the stored result; changed parameters return
`conflict`. A new connection cannot recover an old request result.

## Actions

| Action | Acquire shape | Execute payload / effect |
| --- | --- | --- |
| `create_stream` | target `Domain:Ref`, no binding/intent | `{category:"playback"\|"capture"\|"monitor"}`; creates `created` stream, no device access |
| `authorize_route_endpoint` | target endpoint, current binding, no intent | Acquire-only short route permission; `Execute` returns `unsupported` |
| `route` | target owned stream, binding, no intent | `{endpoint,endpoint_lease,endpoint_capability,endpoint_epoch,follow_route?}`; applies only to `created`, `routed` or `suspended` streams |
| `open_playback` / `open_capture` / `open_monitor` | target owned stream of matching category, current binding | `{}`; returns `accepted` and `media_offer`; stream remains `routed` until confirmation on the media endpoint |
| `renew_media` | active owned stream, same route binding | `{previous_lease:Ref}`; replaces the active media lease without another fd |
| `stop_media` | owned stream, no binding/intent | `{}`; closes media delivery and returns `routed` or `suspended`; an unverified close returns `unknown`/`quarantined` |
| `close_stream` | owned stream, no binding/intent | `{}`; closes media and releases the stream as `stopped`; an unverified close returns `unknown`/`quarantined` |
| `set_session_route` | target `SessionRoute:Ref`, current endpoint binding | `{direction:"playback"\|"capture",endpoint:Ref}`; equals `Acquire.intent`; requires trusted Shell/Settings role and per-endpoint route permission |
| `set_stream_level` | owned or explicitly granted stream, current binding | exactly one of `{percent:uint8}` (0-100) or `{muted:bool}` |
| `set_hardware_level` | target endpoint with published `control_ref`, no binding | `{control_ref:Ref,percent:uint8\|muted:bool}`; `Acquire.intent` equals `Execute.payload`; requires trusted role and system permit |
| `set_profile` | target `AudioCard:Ref`, no binding | `{profile:Ref}`; same permit rule |
| `set_privacy_block` | target `CaptureEndpoint:Ref`, no binding | `{blocked:bool}`; same permit rule |

The three system-write actions are accepted only from the original peer with a
current trusted role and a matching system permit for the action, target and
exact parameter object. The permit is checked when the lease is acquired and
again at execution terminal; a client-supplied UID, binding ownership or role
label does not authorize them. Capture and monitor opens and their media
confirmations require a matching consent record.

Media offer deadlines are at most 5 s from acceptance. `take_media_handle` is
one-shot and returns a copy of the media descriptor. Confirmation is sent by
the client as a JSON datagram
`{"method":"confirm_media","media_offer":...,"direction":"playback|capture|monitor"}`
on the received media endpoint before the control `confirm_media` call. The
service end verifies the datagram's kernel sender, method, offer and direction,
then commits the actual graph link and moves the stream to `active`. A
control-only `confirm_media` (no datagram) returns `not_ready`; a closed media
endpoint returns `not_available`; a direction or offer mismatch returns
`not_authorized`; and a datagram sent by a process other than the original
creator, or whose process start time cannot be verified, returns
`unauthenticated`. Missing, expired, foreign or already-consumed offers fail
without opening a stream. Closing or revoking the stream closes the graph
link and discards buffered data; a close is only reported as `stopped` when
both the graph link and buffered data are proven closed (including child exit
and pump join for the `pw-cat` bridge), otherwise the stream is `quarantined`,
its capture/monitor reservation is retained and reopening is refused with
`conflict`.

## C-R4-I delegated route handoff

Delegation shapes:

- `BusSender` carries `bus_instance`, `unique_name`, `uid`, `process`
  (`pid`, `start_time`) and `login_generation`; it is only used to reject
  stale or second senders and never as role proof.
- `RouteDelegationRequest` carries `request_id`, `context`, `target`,
  `binding`, `intent` (`{direction,endpoint}`), `authority_generation` and
  `expected_revision`.
- `RouteDelegationOffer` repeats the request fields plus `delegate:Ref` and
  `accept_by_ns`.

The proxy path registers `services_route_proxy` with the role issuer, then
`register_route_delegate(context)`, `register_route_request(sender,request)`
and `get_route_delegation(sender,request_id)` on its own authenticated
control connection. A live delegate connection is unique per proxy process
and context: the same connection re-registering gets the original reference,
while a second live connection gets `conflict`. A replacement connection or
process invalidates the old delegate and its pending requests; attachment
revocation drops only that attachment's delegate.

The original Shell/Settings client prepares over its own control connection
with `prepare_route_delegation(offer,request)` and then calls
`finish_route_delegation(request_id,"confirm")` only after preparing. The
offer's `accept_by_ns` is the earlier of 5 s after the request reached
`received` and the proxy delegate deadline; `prepared_until_ns` is the earlier
of `accept_by_ns` and both role deadlines. `confirm` only unlocks redemption;
it does not change the graph. `decline` closes the handoff with a
`rejected`/`not_authorized` receipt. The first valid decision is locked:
repeating it returns the stored receipt and changing it returns `conflict`.

After confirmation the proxy calls
`acquire_delegated_route(offer,request,origin_process)` once. The returned
`set_session_route` lease is bound to the proxy connection, the original
connection and role instance, the request and the offer; it expires no later
than `accept_by_ns`, 30 s after delegate registration and both role deadlines.
The proxy then executes the route with that lease on the same connection.
The delegated lease is atomically bound to the first execution request ID: a
replay of that same ID returns the stored result without re-dispatching, while
any different request ID is rejected with `not_authorized` and does not invoke
the backend or advance the route audience revision.
The request ledger records `redeemed` for that single lease and its terminal
`applied` result; a second acquisition is `not_authorized`. Reaching
`accept_by_ns` before redemption closes the record as
`failed`/`backend_timeout` when C-96 never dispatched it, and late handoff
operations report `request_expired`.

`cancel_route_delegation` is accepted only from the delegate connection and
context with the matching origin process and full offer. It is idempotent and
also stores a cancellation record when the request was never registered,
which keeps late `register_route_request`, `prepare_route_delegation` and
`acquire_delegated_route` closed until the handoff deadline. A request that
was already redeemed is not rolled back: cancellation returns its current
receipt for reconciliation.

Role revocation, lock, logout, seat retirement and loss of either dependent
connection seal affected delegates and pending requests. Pending records keep
their terminal `failed`/`not_authorized` receipt rather than being reported as
generic expiry, and a revoked role cannot prepare, redeem or execute. Card
unplug and profile switches rotate generations and revision, so a prepared or
redeemed handoff fails validation instead of carrying over.

## Role and binding methods

The private role socket accepts:

| Method | Params | Result |
| --- | --- | --- |
| `register_role` | `{record:RoleRecord}` | registered `RoleInstance` |
| `revoke_role` | `{role_instance:string}` | `{revoked:bool}` |
| `install_binding` | `{seat:Ref,resource:Ref,mode:string}` | active `Binding` |
| `revoke_binding` | `{binding:Ref}` | retired `Binding` and revocation effects |

`RoleRecord` carries `role` (`shell`, `settings` or `services_route_proxy`),
`uid`, `process` (`pid`, `start_time`), `launch_generation`,
`issuer_generation`, `expires_at_ns`, optional `login:Ref`, and optional
`context`. Shell and Settings records require `login`; the proxy record rejects
it. One live process/role/context has at most one current record, and a
replacement invalidates the old proof.

`Binding` modes are `exclusive_card` (target `AudioCard`), `shared_endpoint`
(target `PlaybackEndpoint`) and `stream_route` (target playback, capture or
monitor endpoint). A second seat cannot bind or use a child endpoint of an
already bound exclusive card. Shared endpoint binding permits playback mixing
only; capture and monitor remain exclusive per source.

Direct `set_session_route` with a trusted Shell/Settings role remains
available; delegated handoff is the proxy path documented above.

## Readback

`Read` filters through the authenticated connection's current context and
returns only visible objects. It includes:

- `revision`, `observed_at_ns`
- `cards`, `profiles`, `ports`
- `playback_endpoints`, `capture_endpoints`, `monitor_endpoints`
- `streams`, `session_routes`, `bindings`
- `available_actions` for each visible object

Endpoint readback includes availability, card/profile/port relations,
direction, privacy gates, capture permission, optional `control_ref:Ref`,
optional `hardware_level` (`percent`, `muted`) and optional `scope`. A hardware
control without a published control reference does not advertise a hardware
write. The same physical control read through multiple endpoints reports the
same reference and value.

Stream readback includes the current state (`created`, `routed`, `active`,
`stopped`, `suspended`), category, explicit null or present endpoint, current
binding, route-following reference, level and open lease. Creator UID, process
and connection are internal ownership data and are not serialized.

## Private supervisor control protocol (v1)

`luwe-audiod` is the client on the deployment-owned private supervisor socket
`/run/luwe/audio-supervisor/control.sock` (`LUWE_AUDIOD_SUPERVISOR_SOCKET`).
The endpoint is `SOCK_SEQPACKET`; every datagram is one UTF-8 JSON object.
Each connection and every response are verified against the pinned supervisor
process instance (PID, UID and `/proc` start time) via `SO_PEERCRED` and
`SCM_CREDENTIALS`.

Both operations carry `v:1`:

- `StopGroup {id,boot,group,reason,close_timing?}` — requests that the
  supervisor stop the candidate group generation. `id` is the audiod-generated
  request identifier; `boot` is the kernel boot id; `group` is the
  supervisor-assigned candidate group; `reason` is one of `close_unproven`,
  `graph_failed` or `authority_lost`. `close_timing`, when present, is
  `{issued_at_ns,deadline_ns}` in `CLOCK_MONOTONIC` nanoseconds captured when
  audiod issued the close; `deadline_ns` is `issued_at_ns` plus `500 ms` or a
  shorter applicable hard deadline, not recalculated on retry. A deadline
  later than that bound is recorded as rejected, not clamped into an accepted
  value. Missing or invalid timing does not reject the takeover, but it does
  not authorize a kill. A receipt is `{v,op:"StopGroup",id,status:"accepted",boot,group,
  supervisor}`. Replaying the same request id with the same parameters
  (including identical `close_timing`) reads the original receipt and never
  updates the recorded timing; reusing the same id with changed parameters is
  `conflict`. A lost receipt is retried once with the identical id, boot,
  group, reason and close timing and never redirects the stop to a new
  generation.
- `ReadAdmission {id,boot,group}` — reads a fresh admission verdict for the
  candidate group. A new request id is generated for every call; no cached
  `verified` result is reused. `status` is `verified` or `blocked`; a
  `verified` response must carry `evidence` with `previous_group`
  (32-hex generation different from `group`, or legal `null` for a cold
  group), non-empty `members`, `devices` and `connections` references, and
  `observed_at_ns`. `blocked`, mismatched `boot`/`group`/`id`, a changed
  supervisor instance, missing fields or a `previous_group` equal to `group`
  keep the authority quarantined.

Supervisor error responses (`status:"error"`) carry `code`; `invalid_argument`,
`unauthenticated`, `not_authorized`, `stale_generation` and `conflict` map to
the corresponding daemon error codes, and an unreachable or silent supervisor
maps to `authority_unavailable`. Before any `StopGroup` request is sent,
control admission, existing connection effect gates and media delivery are
sealed locally; on the daemon stop path the control and role listeners are
sealed first. The supervisor service itself, its three-unit wiring and
device/endpoint forensics are deployment-owned and outside this repository.

## Errors and limits

Error codes follow C-R2-L: `protocol_mismatch`, `invalid_argument`,
`unsupported`, `unauthenticated`, `not_available`, `request_expired`,
`stale_generation`, `not_authorized`, `authority_unavailable`, `not_ready`,
`managed`, `revoked`, `expired`, `stale_revision`, `conflict`,
`resource_limit`, `resync_required`, `target_gone` and `failed`.

Limits in this implementation:

- maximum frame: 4 MiB
- maximum received descriptors: 4
- lease TTL: 1 to 30000 ms (default 30000)
- request ID lifetime: 30 s; terminal result retention: 10 minutes
- media offer deadline: 5 s from acceptance, or the stream lease deadline if
  earlier
- route delegation window: 5 s from original request receipt; a delegate
  registration and redeemed delegated lease are capped at 30 s from
  registration and the earlier role/prepared deadline
- one live request record per request ID and connection

## Trusted in-process event API

`AudioAuthority` also exposes the event/revocation entry points used by the
system supervisor and future Seatloom integration:
`lock_login`, `unlock_login`, `logout`, `seat_retired`, `remove_card`,
`replug_card`, `restart_service`, `grant_consent`, `grant_system_permit`,
`set_physical_privacy`, `set_backend_online`, `set_monitor_audience` and
`grant_stream_level_consumer`, plus `expire_due`, `reconcile_connections`,
`apply_lifecycle_event` and `set_authorization_source`. The production daemon
runs these through its continuous driver and file-backed authorization /
lifecycle sources described above. These are not Unix-socket methods; only a
trusted in-process caller may invoke them.
