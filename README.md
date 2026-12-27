# Merlin

<p align="center">
  <img src="https://i.imgur.com/4iKuvuj.jpg" height="30%" width="30%">
</p>

Cross-platform post-exploitation HTTP Command &amp; Control agent written in golang

This repository is a port of the Merlin agent from <https://github.com/Ne0nd0g/merlin> to run on the Mythic framework.
This implementation uses Mythic's [Default HTTP](https://docs.mythic-c2.net/c2-profiles/http) Command and Control profile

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
sudo cat .env | grep MYTHIC_ADMIN_PASSWORD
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
export RABBITMQ_PASSWORD="K5SHkn1fk2pcT0YkQxTTMgO5gFwjiQ"
export DEBUG_LEVEL=debug
go run main.go
```

## Known Limitations
The table captures known limitations of the Merlin agent on the Mythic framework.

| Feature       | Status          | Notes         |
|---------------|-----------------|---------------|
| MiniDump      | Not Implemented |               |
| File Chunking | Not Implemented |               |
