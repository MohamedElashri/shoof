# Install shoof

Download the package for your system and `SHA256SUMS` from [GitHub Releases](https://github.com/MohamedElashri/shoof/releases). Verify a downloaded file with `sha256sum FILE` and compare it with its entry in `SHA256SUMS`. Shoof supports stock OpenSnitch 1.8.0.

## Automatic setup

Start the upstream OpenSnitch 1.8.0-1 daemon at its default local endpoint. The upstream release provides a DEB and an RPM. [OpenSnitch 1.8.0 download](https://github.com/evilsocket/opensnitch/releases/tag/v1.8.0)

Download the shoof package and matching installer into the same folder. Run the command from your desktop user's terminal.

| System | Package | Command |
| --- | --- | --- |
| Ubuntu 24.04 amd64 | DEB | `chmod +x install-shoof && ./install-shoof` |
| Fedora 44 x86_64 | RPM | `chmod +x install-shoof-fedora && ./install-shoof-fedora` |

With one administrator approval, setup installs shoof, connects the running daemon, and enables shoof at login. A systemd start hook verifies the stock daemon again whenever it starts.

To upgrade, run the installer matching the newer package, then quit and reopen shoof. Before uninstalling, run the installer with `--restore` to return to the previous frontend and remove the hook.

## Manual setup

With shoof running, record OpenSnitch's current `Server.Address`. Set it to `unix:///run/user/<uid>/shoof/osui.sock` in the daemon's configuration, using your desktop UID. Use the actual runtime path if it differs. This setup uses simple local authentication. Keep the existing GUI available while verifying the switch. Restore the original address to return to it. [OpenSnitch configuration](https://github.com/evilsocket/opensnitch/wiki/Configurations)

## Rule drafts and blocklists

Use **Rules > Draft rule** to export a disabled rule. Save drafts in a dedicated directory. Switch to the stock OpenSnitch GUI, choose **Import rules** for your local node, and select that directory. Review the action and all conditions before enabling the imported rule. [Stock rule editor](https://github.com/evilsocket/opensnitch/wiki/Rules-editor)

Use **List sources > Prepare list** to validate and copy normalized domains, IP addresses, or CIDR networks. Review the output before handing it to the administrator who manages the stock daemon's list directories. Use case-insensitive matching for the lowercase domain entries. [OpenSnitch blocklists](https://github.com/evilsocket/opensnitch/wiki/block-lists)
