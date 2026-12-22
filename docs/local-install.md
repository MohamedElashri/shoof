# Install shoof

Download the package for your system and `SHA256SUMS` from [GitHub Releases](https://github.com/MohamedElashri/shoof/releases). Verify a downloaded file with `sha256sum FILE` and compare it with its entry in `SHA256SUMS`. Shoof supports stock OpenSnitch 1.8.0.

## Ubuntu 24.04 amd64

Download the DEB and `install-shoof` into the same folder. Run these commands from your desktop user's terminal:

```sh
chmod +x install-shoof
./install-shoof
```

With one administrator approval, setup installs shoof, connects the running OpenSnitch service at its default local endpoint, and enables shoof at login. Run `./install-shoof --restore` before uninstalling to return to the stock frontend.

## Fedora 44 x86_64

Install the downloaded RPM with `sudo dnf install ./shoof-RELEASE.x86_64.rpm` and launch shoof. Use the actual downloaded file name. The RPM uses the manual setup below.

## Manual setup

With shoof running, record OpenSnitch's current `Server.Address`. Set it to `unix:///run/user/<uid>/shoof/osui.sock` in the daemon's configuration, using your desktop UID. Use the actual runtime path if it differs. This setup uses simple local authentication. Keep the existing GUI available while verifying the switch. Restore the original address to return to it. [OpenSnitch configuration](https://github.com/evilsocket/opensnitch/wiki/Configurations)
