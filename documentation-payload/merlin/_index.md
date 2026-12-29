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
Merlin's main source code repository can be found at <https://github.com/Ne0nd0g/merlin> while the Mythic adaptation
is located at <https://github.com/MythicAgents/merlin>.

Additional Merlin documentation can be found at <https://merlin-c2.readthedocs.io/en/latest/>

## Authors
- @Ne0nd0g
