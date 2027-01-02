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

## Default: configure, start, build and run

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
4. Omit `payload_uuid` and start the native internal server through Mythic's
   normal controls. Build a Merlin payload with `merlin_c2`, a future UTC kill
   date, and `verbose`/`debug` enabled for diagnostics.
5. Download and run that generated artifact. It automatically sends its embedded
   UUID in `X-Mythic-Payload-UUID`; no manual listener UUID copy is needed.
6. Verify the correct callback and a successful completed `pwd` task, including
   response/task/callback correlation and the exact expected directory.

Each build on a shared listener retains its own payload association. The reserved
header is routing metadata, not an authentication credential; native message
bodies and authentication stay unchanged. Do not override it in custom headers;
builds reject collisions. Any proxy must preserve it. An agent cannot change
its association after registration.

For a released standalone Agent, create a matching completed payload record and
set the listener's optional `payload_uuid` fallback explicitly. Its association
artifact need not run. Use matching native options, `-v -debug`, and a future
Unix-epoch kill date; supply secrets privately. No released Agent change is
needed. The fallback does not override a Mythic-built agent's own identity.

Each listener instance has one chain. Use distinct bind addresses for simultaneous
listeners with different chains, or different standalone payload associations.
Paths within one instance do not choose a chain.

The optional native C2 package contains the full configuration table under
**C2 Profiles → Merlin C2 profile**, with troubleshooting and detailed
validation pages. Ordinary HTTP payloads continue to use the separate `http`
profile and its existing configuration.

## Diagnose a missing callback or rejected result

Mythic payload dates expire at **00:00:00 UTC at the start of the selected date**.
Today's local date may already be expired. Retain bounded, secret-safe HTTP
status/actual response protocol and process exit diagnostics before cleanup;
raw debug logs may expose sensitive data. The ordinary `http` service listening
on port 80 does not prove that the native listener is reachable.

HTTP 428 means no payload association was available: set an explicit fallback
for a released standalone Agent, or check that a built artifact's identity header
reaches the native listener. The listener keeps serving correctly associated
agents. It never guesses a newest payload. Malformed/duplicate/nil request UUIDs
return HTTP 400; changing an established identity returns HTTP 409. Unknown
payload records fail backend registration. An omitted/empty configuration UUID
is valid, but a supplied malformed or nil value remains a configuration error.

A new callback can become visible before Mythic finishes recording its loaded
commands. If immediate task submission reports "Failed to fetch command by that
name", confirm that `pwd` appears in that callback's loaded commands before
submitting it. Automated checks should wait with a deadline for that exact
callback/command pair; a timeout, failed task or incorrect result must still fail.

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

There are **20 declared live cases** of the actual Mythic-built native artifact:
ten on Mythic **3.4.36** (image `v3.4.0.62`, SDK `v1.6.4`) and ten on
**v4.0.0rc10** (SDK `v1.7.0-rc5`), validated on **2027-01-02 UTC**. All ran on
**Linux ARM64** with released Agent **v2.6.0** and Server libraries **v2.3.0**,
without dependency replacements. The v4 candidate server reports **4.0.16**.
Listeners started without a payload UUID.
Each downloaded artifact matched Mythic's file record, registered under its own
payload and completed a correlated `pwd`, alongside an ordinary HTTP control.
Each backend covers all five transports with both authentication modes and all
ten transform chains across the cases.

Additional checks on each backend demonstrated two builds on one listener with
separate payloads/callbacks/PIDs/tasks and distinct exact working directories;
simultaneous listeners with different chains; standalone compatibility using an
explicit fallback; and HTTP 428 for an unassociated standalone Agent while a
built agent still worked. Independent Mythic evidence supports these results;
logs are diagnostic only.

The separate **100/100 offline combinations** cover five transports × two
authentication modes × ten chains. This is not 100 live cases per backend.
The earlier 2026-12-31 twenty-case result executed standalone Agents and only
built association artifacts; those historical reports remain unchanged.

Final Mythic v4, other patch versions, Windows native runtime, restart continuity
and live native file/SOCKS paths remain unverified. File/SOCKS mappings retain
protocol-fixture coverage. Ephemeral TLS tests do not establish production
certificate or proxy support. P2P TCP/UDP/SMB delegates remain outside scope and
are rejected. The native profile's bundled validation page gives the case table.

Return to [Merlin](../) or browse the [command reference](../commands/).
