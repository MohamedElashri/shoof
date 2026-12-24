# shoof

[![CI status](https://github.com/MohamedElashri/shoof/actions/workflows/release.yml/badge.svg?branch=main&event=push)](https://github.com/MohamedElashri/shoof/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/MohamedElashri/shoof?label=release)](https://github.com/MohamedElashri/shoof/releases/latest)

Shoof is a native Qt 6 desktop frontend for [OpenSnitch](https://github.com/evilsocket/opensnitch), the Linux application firewall. Shoof runs as your desktop user. The stock daemon handles rule storage and enforcement.

*Shoof* means "look!" in Egyptian Arabic. [Lisaan Masry dictionary](https://sea.lisaanmasry.org/online/verb.php?cn=4&id=8465)

![Shoof Monitor showing connection counts and details for a denied connection](docs/images/shoof-activity.png)

*Shown with sample traffic.* [Connection prompt screenshot](docs/images/shoof-prompt.png)

## Install

Download from [GitHub Releases](https://github.com/MohamedElashri/shoof/releases).

- **Ubuntu 24.04 amd64.** Install the DEB directly. It connects a supported running OpenSnitch daemon when it can identify your local graphical session.
- **Fedora 44 x86_64.** Use the RPM and the matching `install-shoof-fedora` helper.

See the [installation and rollback guide](docs/local-install.md#automatic-setup) for supported versions and troubleshooting.

## What you can do

- Allow or deny connections by app, protocol, port, hostname or IP and choose how long the rule lasts. [Connection prompts](docs/local-install.md#connection-prompts)
- Enable or disable supported rules. Pause and resume application filtering on OpenSnitch 1.7.2 and 1.8.0. [Changing enforcement](docs/local-install.md#changing-enforcement)
- Group events by app or destination, inspect the reported rule, and export filtered observations. Saved history is opt-in.
- View system-wide bandwidth and an offline country map with [DB-IP Lite and Natural Earth data](third_party/geography/NOTICE.md). [Activity and desktop controls](docs/local-install.md#activity-and-desktop-controls)
- Export disabled rule drafts and prepare OpenSnitch-compatible blocklists. [Rule drafts and blocklists](docs/local-install.md#rule-drafts-and-blocklists)

[Build from source](docs/development.md) | [GPL-3.0-or-later](LICENSE)
