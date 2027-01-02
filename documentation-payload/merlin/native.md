---
title: Native setup and validation
weight: 10
---

Select the `merlin_c2` profile for native traffic. The `merlin` service remains
the payload builder; `http` remains the ordinary Mythic HTTP option.

## Match the Mythic version

Native C2 and payload-type builds must use matching SDKs: `v1.6.4` for the
tested Mythic 3.4.36 backend (image tag `v3.4.0.62`), or `v1.7.0-rc5` for the
tested `v4.0.0rc10` backend. The C2 build selector is `MYTHIC_MAJOR=3` or `4`;
the payload source must also be from the corresponding integration line.
The v4 source branch is named `Mythic-v4.0.0`; that name is not a final-v4
compatibility claim.

For unpublished native sources, use an owned isolated development deployment
and complete source exports including root manifests and documentation. Do not
let the 3.x manifest's released ordinary HTTP `remote_images` entry override
the local native source. The v4 manifest omits that entry. Ensure local build
contexts are selected. The native C2 Dockerfile defaults to SDK major 3;
choose major 4 explicitly for a v4 build or in its staged Dockerfile default.
No native registry image or new repository address is published by this work.

## Configure and associate

1. Configure the native C2 listener before building a payload. Its protocol,
   port, exact request path, native PSK, authenticator and ordered transform
   chain must match the payload fields. `callback_host` is scheme and host
   only; `callback_port` and `post_uri` are separate. The listener port must
   match the callback port for the current build check.
2. Choose `http`, `https`, `h2`, `h2c` or `http3`. Use an `http` URL for `http`
   and `h2c`, otherwise `https`. TLS listeners need readable certificate/key
   files. HTTP/3 requires UDP exposure; the other four use TCP. Choose the `go`
   HTTP client for HTTP/2 and HTTP/3.
3. Set `native_psk`, `authenticator` (`opaque` or `none`) and `transforms`
   identically on both sides. Chains end in `gob-base`; ordinary native
   configuration uses `opaque` and `jwe,gob-base`. This PSK is distinct from
   ordinary HTTP's `AESPSK`. Keep it private.
4. Build with a future UTC kill date, enabling `verbose` and `debug` for
   diagnostics. The listener's `payload_uuid` may be empty during this first
   build check. Copy the completed payload record UUID into it before starting
   the internal server; an invalid or absent UUID prevents startup.
5. Run either the standalone Agent or the Mythic-built artifact you intend
   to evaluate. The association artifact need not execute for standalone
   operation. Use the Agent's matching native options, `-v -debug`, and a future
   Unix-epoch kill date. Supply secret arguments privately, not through shared
   shell history or reports.
6. Verify the correct callback and a successful completed `pwd` task, including
   response/task/callback correlation and the exact expected directory.

The optional native C2 package contains the full configuration table under
**C2 Profiles → Merlin native HTTP profile**, with troubleshooting and detailed
validation pages. Ordinary HTTP payloads continue to use the separate `http`
profile and its existing configuration.

## Diagnose a missing callback or rejected result

Mythic payload dates expire at **00:00:00 UTC at the start of the selected date**.
Today's local date may already be expired. Retain bounded, secret-safe HTTP
status/actual response protocol and process exit diagnostics before cleanup;
raw debug logs may expose sensitive data. The ordinary `http` service listening
on port 80 does not prove that the native listener is reachable.

Mythic uppercases callback hostnames. Preserve exact PID/user/OS/architecture
checks while comparing the normalized hostname. A completed `pwd` task has
status `success`; its response is `Current working directory: <expected
directory>`. Interpret that fixed label and still require the exact directory
and correct IDs. Logs alone do not prove success.

The tested Mythic versions may retain stale profile running flags after service
removal. Confirm service and port state. Recovery used the normal stop request
through a matching temporary C2 service owned by the test; it did not reset
Mythic. Only stop profiles you own and are authorized to stop. The upstream
lifecycle issue and restart continuity remain unresolved.

## Verified scope

There are **20 declared live cases**: ten on each tested backend, all on
**Linux ARM64**, using released standalone Agent **v2.6.0** and Server libraries
**v2.3.0** without dependency replacements. Each backend covers every HTTP-family
transport with both authentication modes and all ten transform chains across
the cases. Each case verifies registration, accurate metadata and a correlated
`pwd` result, plus an ordinary HTTP payload control.

The separate **100/100 offline combinations** cover five transports × two
authentication modes × ten chains. This is not 100 live cases per backend.
Native association artifacts were built but not executed. Final Mythic v4,
other patch versions, Windows runtime, Mythic-built native artifact execution,
restart continuity and live file/SOCKS paths remain unverified. File/SOCKS
mappings have protocol-fixture coverage. Ephemeral TLS tests do not establish
production certificate or proxy support. P2P TCP/UDP/SMB delegates are outside
scope and are rejected.

Return to [Merlin](../) or browse the [command reference](../commands/).
