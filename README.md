# shoof

[![CI status](https://github.com/MohamedElashri/shoof/actions/workflows/release.yml/badge.svg?branch=main&event=push)](https://github.com/MohamedElashri/shoof/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/MohamedElashri/shoof?label=release)](https://github.com/MohamedElashri/shoof/releases/latest)

Shoof is a native Qt 6 desktop frontend for [OpenSnitch](https://github.com/evilsocket/opensnitch), the Linux application firewall. Shoof runs as your desktop user. The stock daemon handles rule storage and enforcement.

*Shoof* means "look!" in [Egyptian Arabic](https://www.lisaanmasry.org/online/verb.php?id=8465&ui=en).

![Shoof activity dashboard showing a traffic chart and details for a denied connection](docs/images/shoof-activity.png)

*Shown with sample traffic.* [Connection prompt screenshot](docs/images/shoof-prompt.png)

## What you can do

- Allow or deny connections. **Until OpenSnitch restarts** is the default, with **Once**, **5 minutes**, **1 hour**, and **Permanent** also available.
- Match reusable rules by address and port, reported hostname and port, or any destination for the same application, user, and protocol. Broader and permanent rules require confirmation.
- Browse recent activity by application and destination, or open an application's activity from a prompt. Filter observations, inspect reported rules, add notes, and export the filtered view.
- Inspect the rule inventory, list sources, daemon statistics, alerts, and reported system firewall settings.
- Export disabled rule drafts and preview OpenSnitch-compatible blocklists. [Review and apply drafts](docs/local-install.md#rule-drafts-and-blocklists).

Activity is kept in memory by default. Saving it across launches is opt-in.

On desktops with a system tray, use the Shoof panel icon to reopen the dashboard, review a pending request, or quit.

## Install

Get packages from [GitHub Releases](https://github.com/MohamedElashri/shoof/releases).

- **Ubuntu 24.04 amd64** uses the DEB and matching `install-shoof` helper.
- **Fedora 44 x86_64** uses the RPM and matching `install-shoof-fedora` helper.

The helper connects a [supported stock OpenSnitch installation](docs/local-install.md#automatic-setup) to shoof with one administrator approval.

See [installation and rollback](docs/local-install.md) or [build from source](docs/development.md). Shoof is licensed under [GPL-3.0-or-later](LICENSE).
