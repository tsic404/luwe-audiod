# Managed audio restart fixtures

These scripts collect the runtime evidence needed for the formal managed
audio install, upgrade and restart rounds. They are read-only unless a script
explicitly opens a real ALSA device. Run them on the target host as the
authorized maintainer (or, for the ALSA probe, with the deployment's granted
ALSA access).

| Script | Purpose |
| --- | --- |
| `observe-units.sh` | Fixed unit `InvocationID`, active/sub state, `MainPID`, `ControlGroup`, result and in-flight jobs. |
| `observe-cgroups.sh` | Recursive cgroup v2 `cgroup.events` (`populated`) and `cgroup.procs` readback under `/sys/fs/cgroup/luwe.slice/luwe-audio.slice` (the real hierarchy for `Slice=luwe-audio.slice`). |
| `observe-alsa.sh` | Real ALSA substream status and open `/dev/snd/pcm*` descriptor holders. |
| `observe-listeners.sh` | Managed endpoint paths in `/proc/net/unix`, their listening/server socket descriptors (including copies held outside the slice) and socket descriptors held by `luwe-audio.slice` processes. |
| `read-supervisor-record.sh` | Protected deployment record, launch record and evidence file inventory. |
| `supervisor-request-audit.sh` | Authenticated `StopGroup`/`ReadAdmission` request audit with group stop receipts and admission verdicts. |
| `alsa-io-probe.sh` | Real ALSA playback (`speaker-test`) or capture (`arecord`) while sampling the kernel substream status until close. |
| `two-seat-login-inventory.sh` | Physical seats, graphical logins, DRM connectors and ALSA card inventory for the two-seat/two-login round. |

## Round sequence

1. Before install/upgrade: run `observe-units.sh`, `observe-cgroups.sh`,
   `observe-alsa.sh`, `observe-listeners.sh` and `two-seat-login-inventory.sh`.
   Record the boot ID, legacy entry state and any old ALSA or endpoint residue.
2. Start the supervisor through the system manager. Read back
   `read-supervisor-record.sh` and confirm the cold-start evidence
   (`previous_group: null`) names the same boot and candidate group.
3. Run `alsa-io-probe.sh playback <card> <device> <seconds>` and
   `alsa-io-probe.sh capture <card> <device> <seconds>` with the managed graph
   active. Keep the sampled substream status and the supervisor's device
   evidence.
4. Exercise the three stop rounds while audio is active: audiod-requested
   stop, one graph member exit, and supervisor stop/restart. After each round,
   run `observe-units.sh`, `observe-cgroups.sh`, `observe-alsa.sh`,
   `observe-listeners.sh` and `supervisor-request-audit.sh`.
5. Run the rejection rounds: restart only `luwe-audiod.service`, or leave an
   old graph member or old device holder alive. Confirm there is no
   replacement start and no verified admission.
6. Only after the protected record shows complete `members`, `devices` and
   `connections` evidence for the old generation may three new member
   invocations form a new graph. For upgrades, retain the pre-upgrade and
   post-upgrade observations to show the old entry, old graph and device I/O
   all stopped.

The scripts print raw observations only; they do not mutate units, records or
evidence.
