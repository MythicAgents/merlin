+++
title = "merlin"
chapter = false
weight = 5
+++

![Merlin Banner Logo](merlin-horizontal.png?width=1000px)

## Summary

Merlin is a cross-platform post-exploitation Command & Control agent written in golang.
## Choose the agent path

| Path | What runs | Listener |
| --- | --- | --- |
| Ordinary Mythic HTTP | A Mythic-built Merlin payload using Mythic messages | Separate `http` C2 profile, with its `AESPSK` settings |
| Native standalone | A released Merlin Agent using its native protocol | `merlin_c2`, with matching native PSK/authentication/transforms |
| Mythic-built native (default native workflow) | The downloaded `merlin_c2` artifact, with automatic per-build payload identity | The native C2 profile; no listener UUID copy |

The native integration is an **unpublished development candidate**. The native
C2 service performs authentication and translation to Mythic; it does not need
the ordinary HTTP service, a Translation Container, or a Merlin Server/CLI.
The Merlin payload type still supplies command definitions and a payload record
whose UUID is embedded automatically in native builds. Released standalone
agents use an optional explicit listener fallback to associate their record.

See [native setup and validation](native/) and the
[command reference](commands/). If the native C2 package is installed, its
complete listener guide is available under
**C2 Profiles → Merlin C2 profile**. Ordinary HTTP-only installations
do not contain that optional profile page.

Merlin's main source code repository can be found at <https://github.com/Ne0nd0g/merlin> while the Mythic adaptation
is located at <https://github.com/MythicAgents/merlin>.

Additional Merlin documentation can be found at <https://merlin-c2.readthedocs.io/en/latest/>

## Authors
- @Ne0nd0g
