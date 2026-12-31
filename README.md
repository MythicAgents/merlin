# Merlin

<p align="center">
  <img src="https://i.imgur.com/4iKuvuj.jpg" height="30%" width="30%">
</p>

Cross-platform post-exploitation HTTP Command &amp; Control agent written in golang

This repository is a port of the Merlin agent from <https://github.com/Ne0nd0g/merlin> to run on the Mythic framework.
This implementation supports Mythic's [Default HTTP](https://docs.mythic-c2.net/c2-profiles/http) Command and Control profile
and the `merlin_native` C2 profile for Merlin's native HTTP transports. The native
profile is provided by the separate Merlin C2 repository and must be installed
before creating a `merlin_native` payload. Configure a native listener with its
payload UUID, PSK, authentication method, transforms, and matching HTTP protocol.
The native profile accepts HTTP, HTTPS, HTTP/2, h2c, and HTTP/3. The payload
builder validates the protocol against the callback URL and keeps the existing
`http` profile available.

The matching native C2 profile has live standalone-Agent validation on Linux
ARM64 against Mythic 3.4.36 and v4.0.0rc10 using their respective SDK builds.
Ten cases per backend cover each HTTP-family transport with both authentication
modes and all ten transform chains across those cases. Ordinary `http` payload
controls also pass. The full 100-combination matrix remains offline coverage.
Native association payloads were built; live native execution used the released
standalone Agent. Windows runtime, restart recovery and live file/SOCKS paths
remain unverified; peer-to-peer delegates are outside this integration.

Merlin documentation can be found at <https://merlin-c2.readthedocs.io/en/latest/index.html>

Mythic documentation can be found at <https://docs.mythic-c2.net/>

## Documentation

See the [bundled integration guide](documentation-payload/merlin/native.md) for
version-specific native setup, UTC deadlines, diagnostics and coverage limits.
The existing [command reference](documentation-payload/merlin/commands) is included
in Mythic documentation. Native installation remains unpublished development work;
the ordinary HTTP getting-started instructions below do not install the native C2.

## Getting Started

To get started:

1. Clone the [Mythic](https://github.com/its-a-feature/Mythic/) repository
2. Pull down the [http](https://github.com/MythicC2Profiles/http) C2 profile from the MythicC2Profiles organization
3. Pull down the [Merlin](https://github.com/MythicAgents/merlin) agent from the MythicAgents organization
4. Start Mythic
5. Navigate to <https://127.0.0.1:7443> and login with a username of `mythic_admin` and password retrieved from the `.env` file

This code snippet will execute most of the getting started steps:
```text
cd ~/
git clone https://github.com/its-a-feature/Mythic
cd Mythic/
sudo make
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/http
sudo ./mythic-cli install github https://github.com/MythicAgents/merlin
sudo ./mythic-cli start
# Retrieve your login credentials privately; do not print .env into shared logs.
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
