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

Download your package, its helper if needed, and `SHA256SUMS` from the [latest stable release](https://github.com/MohamedElashri/shoof/releases/latest). In the download directory, run `sha256sum --check --strict --ignore-missing SHA256SUMS` and check that each file you plan to use reports `OK`.

Start a supported stock OpenSnitch daemon at `unix:///tmp/osui.sock` before automatic setup.

| Platform | Package | Supported OpenSnitch versions |
| --- | --- | --- |
| Ubuntu 24.04 amd64 | DEB | Upstream `1.7.2-1` or `1.8.0-1`, or Ubuntu `1.5.8.1-1ubuntu0.24.04.3` |
| Fedora 44 x86_64 | RPM | Upstream `1.7.2-1` or `1.8.0-1` |

- **Ubuntu.** Install the DEB with your package manager or pass its path to `sudo apt install`. The installer can connect Shoof from an eligible local graphical session. If Shoof stays disconnected while OpenSnitch is active, quit Shoof and run `sudo dpkg-reconfigure shoof`. If setup still cannot select your session, run `chmod +x install-shoof && ./install-shoof` beside the matching DEB from your desktop terminal.
- **Fedora.** Run `chmod +x install-shoof-fedora && ./install-shoof-fedora` beside the matching RPM from your desktop terminal.

To upgrade, use the same install steps with the newer release files, then quit and reopen Shoof. To uninstall on Ubuntu, run `sudo apt remove shoof` to restore the previous frontend address from automatic setup. On Fedora, run `./install-shoof-fedora --restore` before `sudo dnf remove shoof`.

<details>
<summary>Manual connection for source builds</summary>

With stock OpenSnitch 1.8.0 and simple local authentication, record the daemon's current `Server.Address`. Start Shoof and set the address to `unix:///run/user/<uid>/shoof/osui.sock`, substituting your desktop UID and actual runtime path. Restore the original address to switch back. [OpenSnitch configuration](https://github.com/evilsocket/opensnitch/wiki/Configurations)

</details>

## Quick start

1. Open **Monitor** (`Ctrl+1`) to group connections by app or destination. Use `Ctrl+F` to find an app, host, or rule, then select a connection to inspect its latest event.
2. When Shoof asks about a connection, choose a rule scope and duration, then click **Allow** or **Deny**.
3. Open **Rules** (`Ctrl+2`) to inspect matching conditions or enable and disable supported rules.

On OpenSnitch 1.7.2 and 1.8.0, use **Preferences > Application filtering** to pause or resume interception. Pausing lets new connections bypass application rules, and closing Shoof leaves the pause in place. Check OpenSnitch's state before resuming after a reconnect.

Open **Views > Bandwidth** for system-wide rates or **Views > Map** for an [offline country map](third_party/geography/NOTICE.md). The event log can export filtered observations, and saved history is opt-in. Use **Rules > Draft rule** to export a disabled rule or **Views > List sources > Prepare list** to normalize a blocklist.

## Screenshots

**Decide how narrowly a rule should match.** The connection prompt shows a hostname that OpenSnitch previously reported at a different IP address.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/shoof-prompt-dark.png">
    <img src="docs/images/shoof-prompt.png" width="496" alt="Shoof connection prompt for Firefox showing a previously observed IP and choices for matching the current IP or hostname">
  </picture><br>
  <sub>Full size in <a href="docs/images/shoof-prompt.png">light</a> and <a href="docs/images/shoof-prompt-dark.png">dark</a>.</sub>
</p>

**See what a rule matches.** The Rules inspector shows the reported conditions for the same denied connection shown in Monitor.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/shoof-rules-dark.png">
    <img src="docs/images/shoof-rules.png" width="1000" alt="Shoof Rules showing the selected block-metrics rule and its executable, user, destination IP, protocol, and port conditions">
  </picture><br>
  <sub>Full size in <a href="docs/images/shoof-rules.png">light</a> and <a href="docs/images/shoof-rules-dark.png">dark</a>.</sub>
</p>

**See where recent connections went.** The offline map groups sample destinations by country. Select a country to open its connections in Monitor.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/shoof-map-dark.png">
    <img src="docs/images/shoof-map.png" width="1000" alt="Shoof destination map with highlighted countries and a ranked list of connection event counts">
  </picture><br>
  <sub>Full size in <a href="docs/images/shoof-map.png">light</a> and <a href="docs/images/shoof-map-dark.png">dark</a>.</sub>
</p>

## License

Shoof is free and open source under [GPL-3.0-or-later](LICENSE).
