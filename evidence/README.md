# What the checks establish

| Check | Observation | Scope |
|---|---|---|
| Unit suite | 43 passing tests | Rotation, country ordering, persistence, CLI parsing and authentication stream behavior |
| [Isolated network suite](network-acceptance.json) | 19 passing cases | Actual Linux WireGuard and nftables, including DNS, IPv6, direct-route blocking, established connections and expiry of the traffic permission |
| [Live rotation](live-acceptance.json) | NL returned the prior IP twice. DE passed. The separate workload saw a changed IPv4. | One subscribed run on Docker Desktop, 16 November 2026. Elapsed time of 9.11 seconds is specific to this run. |
| [Live lifecycle](lifecycle-acceptance.json) | Disconnect blocked workload traffic. Restart preserved that intent and the baseline. Reconnect used a different verified exit. | One subscribed run with explicit workload recreation |
| [Self-Infer graph](graph-acceptance.json) | Two accepted readings led to the expected egress verdict in three local model calls. | Review of supplied redacted observations. The underlying live network checks are recorded separately. |

The live receipts are public projections of the original check results, with raw addresses and address hashes omitted. Location and residential class come from the provider. The workload measurements check egress and address change. The example staging-site QA scenario illustrates the workflow. The live acceptance measured network egress rather than localized content from a staging site.

The clean public build checked the package against the pinned release digest. A fresh Compose project started in `needs_auth` with `ready: false`. The network fixture tested lease expiry. Dedicated concurrent-client stress testing, forced controller termination and timeout-orphan behavior have narrower coverage. The reviewed source and installed binary were not independently rebuilt and compared.
