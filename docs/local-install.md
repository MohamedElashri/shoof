# Install shoof

Download the package for your system and `SHA256SUMS` from [GitHub Releases](https://github.com/MohamedElashri/shoof/releases). Verify a downloaded file with `sha256sum FILE` and compare it with its entry in `SHA256SUMS`.

## Automatic setup

Start OpenSnitch at its default local endpoint. Shoof supports upstream OpenSnitch 1.7.2-1 and 1.8.0-1, and its DEB also supports Ubuntu 24.04's `1.5.8.1-1ubuntu0.24.04.3`. [Upstream 1.7.2](https://github.com/evilsocket/opensnitch/releases/tag/v1.7.2) · [Upstream 1.8.0](https://github.com/evilsocket/opensnitch/releases/tag/v1.8.0) · [Ubuntu package](https://launchpad.net/ubuntu/+source/opensnitch/1.5.8.1-1ubuntu0.24.04.3)

### Ubuntu 24.04 amd64

Install the DEB with your package manager or run `sudo apt install ./shoof_VERSION_amd64.deb` using the downloaded filename. With one active local graphical session, the package starts Shoof, verifies its connection to the running stock daemon, and enables it at login.

If setup was skipped, sign in to a local desktop, start a supported OpenSnitch daemon, and quit Shoof if it is already open. Run `sudo dpkg-reconfigure shoof` to retry. The matching `install-shoof` helper is also available for explicitly selecting the desktop account from its terminal.

Install a newer DEB to upgrade, then quit and reopen Shoof. Removing the DEB restores the OpenSnitch frontend address recorded by automatic setup.

On Ubuntu's 1.5.8.1 build, a denied TCP connection can prompt again on a retry after Deny Once. That build provides connection activity and rules. Alerts and the structured system firewall view require a newer daemon.

### Fedora 44 x86_64

Download the RPM and matching `install-shoof-fedora` into the same folder. From your desktop terminal, run `chmod +x install-shoof-fedora && ./install-shoof-fedora`. Use the matching helper to upgrade, and run it with `--restore` before uninstalling.

A systemd start hook verifies the stock daemon again whenever it starts.

## Connection prompts

OpenSnitch can ask Shoof for a decision when an intercepted connection has no matching rule. Check **Activity** for the action and rule OpenSnitch reports. [OpenSnitch getting started](https://github.com/evilsocket/opensnitch/wiki/Getting-started)

The app name appears beside its icon. The bold destination below it is the reported hostname, or the IP address when no hostname is available. The prompt also shows the IP address, protocol, port, and executable path. Open **Details** to see the full path and user ID.

- The duration menu defaults to **Until OpenSnitch restarts**. You can also choose **Once**, **5 minutes**, **1 hour**, or **Permanent**. Requests without an attributed user use **Once**.
- Reusable rules default to the displayed IP address and port for the same executable, user, and protocol. You can select the reported hostname and port when available, or **Any destination**. Wider and permanent rules require confirmation.
- **Activity** opens recent activity for the requesting executable. Use **Show pending request** to return while the request is still open.
- Click **Deny** or **Allow**, or press **Space** with the button focused. Return and keypad Enter cannot activate either decision button.

Shoof requests foreground placement for new prompts. On Wayland, the compositor controls placement and focus. If a prompt stays in the background, Shoof sends a desktop notification that can reopen it. The notification omits connection details. [GNOME focus policy](https://blogs.gnome.org/shell-dev/2024/09/20/understanding-gnome-shells-focus-stealing-prevention/)

On desktops with a system tray, Shoof starts in the panel at login. Closing the dashboard keeps prompts available. Open the panel menu to show the dashboard, review a pending request, or quit Shoof. On desktops without a tray, Shoof opens the dashboard at login and closing it quits the app.

## Manual setup

For stock OpenSnitch 1.8.0, record the current `Server.Address`. With shoof running, set it to `unix:///run/user/<uid>/shoof/osui.sock` in the daemon's configuration, using your desktop UID. Use the actual runtime path if it differs. This setup uses simple local authentication. Keep the existing GUI available while verifying the switch. Restore the original address to return to it. [OpenSnitch configuration](https://github.com/evilsocket/opensnitch/wiki/Configurations)

## Rule drafts and blocklists

Use **Rules > Draft rule** to export a disabled rule. Save drafts in a dedicated directory. In the stock OpenSnitch 1.7.2 or 1.8.0 GUI, choose **Import rules** for your local node and select that directory. Review the action and all conditions before enabling the imported rule. [Stock rule editor](https://github.com/evilsocket/opensnitch/wiki/Rules-editor)

Use **List sources > Prepare list** to validate and copy normalized domains, IP addresses, or CIDR networks. Review the output before handing it to the administrator who manages the stock daemon's list directories. Use case-insensitive matching for the lowercase domain entries. [OpenSnitch blocklists](https://github.com/evilsocket/opensnitch/wiki/block-lists)
