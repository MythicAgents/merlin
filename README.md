# Merlin

<p align="center">
  <img src="https://i.imgur.com/4iKuvuj.jpg" height="30%" width="30%">
</p>

Cross-platform post-exploitation HTTP Command &amp; Control agent written in golang

This repository is a port of the Merlin agent from <https://github.com/Ne0nd0g/merlin> to run on the Mythic framework.
This implementation supports Mythic's [Default HTTP](https://docs.mythic-c2.net/c2-profiles/http) Command and Control profile
and the `merlin_c2` C2 profile for Merlin's native HTTP transports. The native
profile is provided by the separate Merlin C2 repository and must be installed
before creating a `merlin_c2` payload. Configure and start a native listener
with its PSK, authentication method, transforms and matching HTTP protocol, then
build and execute the Mythic artifact. Each build supplies its own payload
association automatically. The listener's optional `payload_uuid` is an explicit
fallback only for released standalone agents.
The native profile accepts HTTP, HTTPS, HTTP/2, h2c, and HTTP/3. The payload
builder validates the protocol against the callback URL and keeps the existing
`http` profile available.

The native workflow has actual Mythic-generated artifact validation on Linux
ARM64 against Mythic 3.4.36 and v4.0.0rc10 using their respective SDK builds.
Ten declared cases per backend cover all five transports, both authentication
modes and all ten transform chains across the cases, with ordinary HTTP controls.
Additional checks cover two payloads on one listener, simultaneous different-chain
listeners, and standalone association success/rejection. The full 100-combination
matrix remains offline coverage. Earlier standalone reports remain historical.
Windows native runtime, restart continuity and live native file/SOCKS paths remain
unverified; P2P delegates are outside scope. See the bundled guide for exact limits.

Merlin documentation can be found at <https://merlin-c2.readthedocs.io/en/latest/index.html>

Mythic documentation can be found at <https://docs.mythic-c2.net/>

## Mythic Versions

Install the Merlin branch that matches the Mythic server. Each Mythic version refuses the container built for the other.

Mythic v4 uses the `Mythic-v4.0.0` branch:

```text
sudo ./mythic-cli install github https://github.com/MythicAgents/merlin Mythic-v4.0.0
```

Mythic 3.x uses the `main` branch:

```text
sudo ./mythic-cli install github https://github.com/MythicAgents/merlin
```

This branch is for Mythic v4, which is a release candidate.

The Merlin v4 release candidate has one waived live-check criterion. On the tested Windows Server 2022 VM,
`execute-assembly` delivered its task but returned no output, and Microsoft Defender reported a removal action
against the Merlin process and `WerFault.exe`. The same Agent path ended early when tested without Mythic using
input from both the v4 and 3.x containers. Registration, payload builds, check-in, shell, file transfer, SOCKS,
and the service wrapper offer passed. This does not establish that `execute-assembly` works on other Windows hosts.

## Documentation

See the [bundled integration guide](documentation-payload/merlin/native.md) for
version-specific native setup, UTC deadlines, diagnostics and coverage limits.
The existing [command reference](documentation-payload/merlin/commands) is included
in Mythic documentation. Native installation remains unpublished development work;
the ordinary HTTP getting-started instructions below do not install the native C2.

## Getting Started

To get started:

1. Clone the `Mythic-v4.0.0` branch of the [Mythic](https://github.com/its-a-feature/Mythic/) repository
2. Pull down the [http](https://github.com/MythicC2Profiles/http) C2 profile from the MythicC2Profiles organization
3. Pull down the [Merlin](https://github.com/MythicAgents/merlin) agent from the MythicAgents organization
4. Start Mythic
5. Navigate to <https://127.0.0.1:7443> and login with a username of `mythic_admin` and password retrieved from the `.env` file

This code snippet will execute most of the getting started steps:
```text
cd ~/
git clone -b Mythic-v4.0.0 https://github.com/its-a-feature/Mythic
cd Mythic/
sudo make
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/http Mythic-v4.0.0
sudo ./mythic-cli install github https://github.com/MythicAgents/merlin Mythic-v4.0.0
sudo ./mythic-cli start
# Retrieve your login credentials privately; do not print .env into shared logs.
```

There is no prebuilt image for Mythic v4 yet, so Mythic builds the container during the install. If Merlin was installed on
this server before, tell Mythic to stop using the old image first:

```text
sudo ./mythic-cli config set merlin_use_build_context true
```

Use the following commands to run the Merlin container from the command line without using Docker:

> **NOTE: Replace the RabbitMQ password with the one from the `.env` file in the root Mythic folder**

```bash
cd merlin/Payload_Type/merlin/container
export MYTHIC_SERVER_HOST="127.0.0.1"
export RABBITMQ_HOST="127.0.0.1"
# Supply RABBITMQ_PASSWORD through your private environment; do not put it in shell history.
export DEBUG_LEVEL=debug
go run main.go
```

## Known Limitations
The table captures known limitations of the Merlin agent on the Mythic framework.

| Feature       | Status          | Notes         |
|---------------|-----------------|---------------|
| MiniDump      | Not Implemented |               |
| File Chunking | Not Implemented |               |
