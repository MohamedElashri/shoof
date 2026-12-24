# Install and use Shoof

Download the package for your system and `SHA256SUMS` from [GitHub Releases](https://github.com/MohamedElashri/shoof/releases). Download the matching helper as well if your installation uses one. From that folder, run `sha256sum --check --strict --ignore-missing SHA256SUMS` and confirm each file you intend to use shows `OK`.

## Automatic setup

Start a supported stock OpenSnitch daemon at its default local endpoint, `unix:///tmp/osui.sock`, before installing Shoof. Setup uses the existing daemon and installs a systemd hook to verify its identity at each start.

| Shoof package | Supported OpenSnitch packages |
| --- | --- |
| Ubuntu 24.04 amd64 DEB | Upstream `1.7.2-1` or `1.8.0-1`, or Ubuntu `1.5.8.1-1ubuntu0.24.04.3` |
| Fedora 44 x86_64 RPM | Upstream `1.7.2-1` or `1.8.0-1` |

[Upstream 1.7.2](https://github.com/evilsocket/opensnitch/releases/tag/v1.7.2) | [Upstream 1.8.0](https://github.com/evilsocket/opensnitch/releases/tag/v1.8.0) | [Ubuntu package](https://launchpad.net/ubuntu/+source/opensnitch/1.5.8.1-1ubuntu0.24.04.3)

### Ubuntu 24.04 amd64

Starting with Shoof 0.1.3, install the DEB in your package manager or run `sudo apt install ./shoof_0.1.6_amd64.deb` using the downloaded filename. With one eligible local X11 or Wayland session, the DEB starts Shoof, verifies the OpenSnitch connection, and enables Shoof at login.

If the package installed without connecting, check that `systemctl is-active opensnitch.service` reports `active`. Sign in to a local graphical session, quit any waiting Shoof instance, and run `sudo dpkg-reconfigure shoof`. If automatic setup can't select the session, download the matching `install-shoof` helper and run `chmod +x install-shoof && ./install-shoof` beside the DEB from the intended desktop account's terminal.

Install a newer DEB to upgrade, then use **File > Quit** or the panel's **Quit Shoof** and reopen the app. Run `sudo apt remove shoof` to remove it and restore the previous frontend address from automatic setup.

On Ubuntu's 1.5.8.1 build, a denied TCP connection can prompt again on a retry after Deny Once. That build provides connection activity and rules. Alerts and the structured system firewall view require a newer daemon.

### Fedora 44 x86_64

Download the RPM and matching `install-shoof-fedora` into the same folder. From your desktop terminal, run `chmod +x install-shoof-fedora && ./install-shoof-fedora`. Use the matching helper to upgrade, then use **File > Quit** or **Quit Shoof** and reopen the app. To uninstall, run `./install-shoof-fedora --restore` before `sudo dnf remove shoof`.

## Connection prompts

OpenSnitch can ask Shoof for a decision when an intercepted connection has no matching rule. Check **Monitor** for the action and rule OpenSnitch reports. [OpenSnitch getting started](https://github.com/evilsocket/opensnitch/wiki/Getting-started)

The app name appears beside its icon. The bold destination below it is the reported hostname, or the IP address when no hostname is available. The prompt also shows the IP address, protocol and port. The rule choices show which user ID (UID) the rule applies to. Open **Technical details** to see the full executable path and user ID.

- The duration menu defaults to **Until OpenSnitch restarts**. You can also choose **Once**, **5 minutes**, **1 hour**, or **Permanent**. Requests without an attributed user use **Once**.
- The exact IP is selected by default. It matches the executable, user, protocol, IP address, and port. **Until OpenSnitch restarts** sets how long the rule lasts. If the same site uses a different IP, OpenSnitch can ask again.
- Choose the hostname to cover changing IPs when OpenSnitch reports the same name. The executable, user, protocol, and port must still match. If OpenSnitch reports no name, the hostname rule cannot match.
- **Broader rules** cover any address on the current protocol and port, any port on that protocol, or all protocols and destinations. Each keeps the executable and user ID. Shoof asks for confirmation before submitting a wider or permanent rule.
- **Activity** opens recent activity for the requesting executable. **Escape** hides the prompt. In either case, click the pending count in the dashboard to return. If a new request arrives while the prompt is hidden, Shoof shows the new request and keeps the earlier one pending until its deadline.
- When the same app, user, protocol, port and hostname were last seen at another IP, the prompt shows the previous address. Shoof compares recent observations and cannot tell why OpenSnitch asked again.
- Shoof can display up to four pending requests. Use the pending count in the prompt to switch between them. Each keeps its own deadline. Switching resets the draft choices without answering the previous request. Further simultaneous requests are returned to OpenSnitch without a decision.
- Click **Deny** or **Allow**, or press **Space** with the button focused. Return and keypad Enter cannot activate either decision button.

Shoof requests foreground placement for new prompts. On Wayland, the compositor controls placement and focus. If a prompt stays in the background, Shoof sends a desktop notification that can reopen it. The notification omits connection details. [GNOME focus policy](https://blogs.gnome.org/shell-dev/2024/09/20/understanding-gnome-shells-focus-stealing-prevention/)

## Activity and desktop controls

Choose **Preferences > Theme** to switch between **Follow system** (the default), **Light**, and **Dark**. Shoof remembers the choice for your account and applies it to the dashboard and connection prompts immediately.

- **Monitor** (Ctrl+1) groups events by application and user or by destination. Search with Ctrl+F, filter by decision or time, and drag across the chart to select an interval. Selecting a row focuses the chart on that group or connection. The list count still covers all matching events. Press Escape in the list to restore the full chart.
- Select a connection to see its latest observed decision and reported rule together. **Show reported rule** opens the rule when its name identifies a unique rule in the current inventory. Use **Inspector** (Ctrl+I) to hide or show details, or choose **Draft rule** to export a disabled rule. Right-click a row to copy or search for an address or executable.
- **Views > Bandwidth** shows up to a minute of system-wide download and upload while the page is open. Shoof sums Linux interface counters from `/proc/net/dev` except loopback. VPNs and other virtual interfaces can count the same bytes twice. App totals are reported events.
- **Views > Map** estimates destination countries in recent activity entirely offline using [DB-IP Lite](https://db-ip.com/) and [Natural Earth](https://www.naturalearthdata.com/). Click a highlighted country or select it in the list and choose **View connections**. Shoof opens Monitor with that country as the filter and clears the previous search, action, and time filters. The list includes small territories and local or unknown addresses. Estimates can be outdated or inaccurate. [Data sources and licenses](../third_party/geography/NOTICE.md)
- **Rules** (Ctrl+2) has categories for state, duration and decision. Select a rule to compare its summary with the reported conditions. **Show activity** filters Monitor by exact reported rule name, for example `rule:allow-api`. Clear the search to remove the filter.
- **Views > Event log** opens the individual observations, notes, detailed filters and JSON export. **Views** also contains Applications, Destinations, List sources, Alerts, Daemon and System firewall.
- Activity is kept in memory by default. Choose **File > Keep activity between launches** to save up to 250 recent observations and their local notes.

After automatic setup, Shoof starts in the panel on desktops with a system tray. Closing the dashboard keeps prompts available. The panel menu opens Monitor, Rules, recent decisions and pending requests. If a newer decision exists for the same connection, choosing the older one opens its exact event log entry. The panel also offers Preferences and Quit. On desktops without a tray, Shoof opens the dashboard at login and closing it quits the app. **Help > About Shoof** or the panel's **About Shoof** entry shows the build version and project links.

## Changing enforcement

In **Rules**, select a reported rule and choose **Enable rule** or **Disable rule**. Check the conditions before confirming. OpenSnitch replaces the rule using the snapshot it sent when Shoof connected. Reconnect before making a change if another tool has edited the rule. OpenSnitch saves permanent changes to disk. An acknowledgment means the daemon accepted the request.

Controls are available for unique, fully reported rules that last until restart or permanently and use up to five simple conditions on executable path, user ID, protocol, IP, hostname or port. Timed rules, complex matches, pending requests and incomplete inventories stay read-only. Replacing a timed rule could reset its lifetime.

On OpenSnitch 1.7.2 and 1.8.0, **Preferences > Application filtering > Pause application filtering** stops interception and process monitoring for all users. New connections can bypass application rules. Closing Shoof leaves the pause in place. Choose **Resume application filtering** to restart interception. The menu explains when a pending request or an outstanding command blocks a change. Shoof shows when OpenSnitch acknowledges a command. The daemon does not report the interception state on reconnect. Resume only if you know it is paused, as repeated activation can duplicate firewall rules. [OpenSnitch interception controls](https://github.com/evilsocket/opensnitch/blob/v1.8.0/daemon/ui/notifications.go#L221-L245)

Ubuntu's OpenSnitch 1.5.8.1 can only stop the entire OpenSnitch firewall, including its system rules. Shoof disables global pause and resume on that version. Individual rule controls remain available. [OpenSnitch 1.5.8.1 controls](https://github.com/evilsocket/opensnitch/blob/v1.5.8.1/daemon/ui/notifications.go#L197-L218)

## Manual setup

For stock OpenSnitch 1.8.0, record the current `Server.Address`. With shoof running, set it to `unix:///run/user/<uid>/shoof/osui.sock` in the daemon's configuration, using your desktop UID. Use the actual runtime path if it differs. This setup uses simple local authentication. Keep the existing GUI available while verifying the switch. Restore the original address to return to it. [OpenSnitch configuration](https://github.com/evilsocket/opensnitch/wiki/Configurations)

## Rule drafts and blocklists

Use **Rules > Draft rule** to export a disabled rule. Choose the same five scopes as in connection prompts. Every draft requires an executable path and user ID. Save drafts in a dedicated directory. In the stock OpenSnitch 1.7.2 or 1.8.0 GUI, choose **Import rules** for your local node and select that directory. Review the action and all conditions before enabling the imported rule. [Stock rule editor](https://github.com/evilsocket/opensnitch/wiki/Rules-editor)

Use **Views > List sources > Prepare list** to validate and copy normalized domains, IP addresses, or CIDR networks. Review the output before handing it to the administrator who manages the stock daemon's list directories. Use case-insensitive matching for the lowercase domain entries. [OpenSnitch blocklists](https://github.com/evilsocket/opensnitch/wiki/block-lists)
