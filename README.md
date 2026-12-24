<h1 align="center">
  <img src="data/shoof.svg" width="72" alt=""><br>
  Shoof
</h1>

<p align="center"><strong>A native Linux desktop frontend for OpenSnitch.</strong></p>
<p align="center">Review network activity, respond to connection prompts, and manage supported firewall rules.</p>

<p align="center">
  <a href="https://github.com/MohamedElashri/shoof/releases/latest"><img src="https://img.shields.io/github/v/release/MohamedElashri/shoof?label=Download%20stable&amp;style=for-the-badge&amp;color=293d83" alt="Download the latest stable release"></a>
</p>
<p align="center">
  <a href="https://github.com/MohamedElashri/shoof/actions/workflows/release.yml"><img src="https://github.com/MohamedElashri/shoof/actions/workflows/release.yml/badge.svg?branch=main&amp;event=push" alt="CI on main"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-293d83" alt="GPL-3.0-or-later"></a>
</p>
<p align="center">
  <a href="#install">Install</a> |
  <a href="#quick-start">Quick start</a> |
  <a href="#screenshots">Screenshots</a> |
  <a href="docs/local-install.md">User guide</a> |
  <a href="docs/development.md">Build from source</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/shoof-activity-dark.png">
    <img src="docs/images/shoof-activity.png" width="1000" alt="Shoof Monitor grouping connections by app, with an activity timeline and the details of a denied Firefox connection">
  </picture><br>
  <sub>Monitor with sample traffic. Full size in <a href="docs/images/shoof-activity.png">light</a> and <a href="docs/images/shoof-activity-dark.png">dark</a>.</sub>
</p>

Shoof is built with Qt 6 and runs as your desktop user. The stock [OpenSnitch](https://github.com/evilsocket/opensnitch) daemon stores and enforces the rules. The name *shoof* means "look!" in Egyptian Arabic. [Lisaan Masry dictionary](https://sea.lisaanmasry.org/online/verb.php?cn=4&id=8465)

## Install

Choose your package and `SHA256SUMS` from the [latest stable release](https://github.com/MohamedElashri/shoof/releases/latest). Start a supported OpenSnitch daemon before setting up the connection to Shoof.

| Platform | Package | Setup |
| --- | --- | --- |
| Ubuntu 24.04 amd64 | DEB | Install the DEB directly. It can connect to OpenSnitch when it finds an eligible local graphical session. [Ubuntu instructions](docs/local-install.md#ubuntu-2404-amd64) |
| Fedora 44 x86_64 | RPM | Run the matching `install-shoof-fedora` helper beside the RPM from your desktop session. [Fedora instructions](docs/local-install.md#fedora-44-x86_64) |

See the [installation and rollback guide](docs/local-install.md) for supported daemon versions, checksum verification, and troubleshooting.

## Quick start

1. Open **Monitor** (`Ctrl+1`) to group connections by app or destination. Use `Ctrl+F` to find an app, host, or rule, then select a connection to inspect its latest event. [Activity guide](docs/local-install.md#activity-and-desktop-controls)
2. When Shoof asks about a connection, choose a rule scope and duration, then click **Allow** or **Deny**. [Connection prompts](docs/local-install.md#connection-prompts)
3. Open **Rules** (`Ctrl+2`) to inspect matching conditions or enable and disable supported rules. OpenSnitch 1.7.2 and 1.8.0 also support pausing and resuming application filtering. [Changing enforcement](docs/local-install.md#changing-enforcement)

Open **Views > Bandwidth** for live system-wide rates or **Views > Map** for an [offline country map](third_party/geography/NOTICE.md). The event log can export filtered observations, and saved history is opt-in. You can [export disabled rule drafts and prepare blocklists](docs/local-install.md#rule-drafts-and-blocklists).

## Screenshots

**Decide how narrowly a rule should match.** The connection prompt shows a hostname that OpenSnitch previously reported at a different IP address. [Connection prompts guide](docs/local-install.md#connection-prompts)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/shoof-prompt-dark.png">
    <img src="docs/images/shoof-prompt.png" width="496" alt="Shoof connection prompt for Firefox showing a previously observed IP and choices for matching the current IP or hostname">
  </picture><br>
  <sub>Full size in <a href="docs/images/shoof-prompt.png">light</a> and <a href="docs/images/shoof-prompt-dark.png">dark</a>.</sub>
</p>

**See what a rule matches.** The Rules inspector shows the reported conditions for the same denied connection shown in Monitor. [Rule controls guide](docs/local-install.md#changing-enforcement)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/shoof-rules-dark.png">
    <img src="docs/images/shoof-rules.png" width="1000" alt="Shoof Rules showing the selected block-metrics rule and its executable, user, destination IP, protocol, and port conditions">
  </picture><br>
  <sub>Full size in <a href="docs/images/shoof-rules.png">light</a> and <a href="docs/images/shoof-rules-dark.png">dark</a>.</sub>
</p>

**See where recent connections went.** The offline map groups sample destinations by country. Select a country to open its connections in Monitor. [Activity guide](docs/local-install.md#activity-and-desktop-controls)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/shoof-map-dark.png">
    <img src="docs/images/shoof-map.png" width="1000" alt="Shoof destination map with highlighted countries and a ranked list of connection event counts">
  </picture><br>
  <sub>Full size in <a href="docs/images/shoof-map.png">light</a> and <a href="docs/images/shoof-map-dark.png">dark</a>.</sub>
</p>

## License

Shoof is free and open source under [GPL-3.0-or-later](LICENSE).
