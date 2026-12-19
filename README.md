# luwe-audiod

System audio service for LUWE. It owns the machine audio hardware and the
system PipeWire/WirePlumber graph, and grants per-Session endpoints, routing
and revocable media leases. Unprivileged clients and per-login fact projection
stay in `luwe-services`.

Design: `tsic/lume-design` `luwe/design/system-audio.md` and `luwe/adr/ADR-001.md`.
