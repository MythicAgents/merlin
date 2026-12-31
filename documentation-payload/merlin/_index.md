+++
title = "merlin"
chapter = false
weight = 5
+++

![Merlin Banner Logo](/agents/merlin/merlin-horizontal.png?width=1000px)

## Summary

Merlin is a cross-platform post-exploitation Command & Control agent written in golang.
Payloads may use the `http` C2 profile or `merlin_native`. The latter uses
Merlin's native HTTP, HTTPS, HTTP/2, h2c, or HTTP/3 client with native
authentication and transforms. Configure the corresponding listener in the
Merlin C2 container with the payload UUID, PSK, protocol, and transform chain
before starting the payload.

The matching native C2 profile has live standalone-Agent validation on Linux
ARM64 against Mythic 3.4.36 and v4.0.0rc10 using their respective SDK builds.
Ten cases per backend cover each HTTP-family transport with both authentication
modes and all ten transform chains across those cases. Ordinary `http` payload
controls also pass. The full 100-combination matrix remains offline coverage.
Native association payloads were built; live native execution used the released
standalone Agent. Windows runtime, restart recovery and live file/SOCKS paths
remain unverified; peer-to-peer delegates are outside this integration.

Merlin's main source code repository can be found at <https://github.com/Ne0nd0g/merlin> while the Mythic adaptation
is located at <https://github.com/MythicAgents/merlin>.

Additional Merlin documentation can be found at <https://merlin-c2.readthedocs.io/en/latest/>

## Authors
- @Ne0nd0g
