# Changelog

## Unreleased

- Support opt-in PROXY v2 for marked routes.
- Report established sessions and separate global and per-source denials.
- Add an explicit certificate compatibility mode for the fallback listener.

- Optional `SNI_ROUTER_UPSTREAM_SOURCE_POOL=127.<n>`: bind loopback upstreams to a
  random source in `127.<n>.0.0/16` so one route is not capped at ~54k
  concurrent connections by the shared 4-tuple. Off by default.

## 0.1.0

- Initial standalone release.
- Exact TLS SNI routing with bounded incremental ClientHello parsing.
- Isolated admission pools, per-source routed limits, and bounded fallbacks.
- Atomic SIGHUP route reloads, Prometheus metrics, and optional socket marks.
- Adaptive full-duplex relay buffers and half-close lifecycle protection.
