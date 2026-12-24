import importlib.machinery
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

source = Path(__file__).resolve().parents[1] / "packaging/install-shoof"
loader = importlib.machinery.SourceFileLoader("shoof_installer", str(source))
spec = importlib.util.spec_from_loader(loader.name, loader)
installer = importlib.util.module_from_spec(spec)
loader.exec_module(installer)

verifier_loader = importlib.machinery.SourceFileLoader(
    "shoof_daemon_verifier", str(source.with_name("shoof-verify-daemon"))
)
verifier_spec = importlib.util.spec_from_loader(verifier_loader.name, verifier_loader)
verifier = importlib.util.module_from_spec(verifier_spec)
verifier_loader.exec_module(verifier)


class InstallerTest(unittest.TestCase):
    def setUp(self):
        self.stock = b'{ "Server": {"Address":"unix:///tmp/osui.sock"}, "DefaultAction": "deny" }\n'
        self.uid = 1000
        self.address = installer.destination(self.uid)
        self.changed = self.stock.replace(installer.STOCK_ADDRESS.encode(), self.address.encode())

    def test_address_change_preserves_other_config_bytes(self):
        with patch.object(installer, "write_file") as write:
            original = self.stock, object()
            installer.change_address(original, installer.STOCK_ADDRESS, self.address)
            write.assert_called_once_with(installer.CONFIG, self.changed, original)

            write.reset_mock()
            modified = self.changed, object()
            installer.change_address(modified, self.address, installer.STOCK_ADDRESS)
            write.assert_called_once_with(installer.CONFIG, self.stock, modified)

    def test_ambiguous_address_never_written(self):
        duplicate = self.stock.replace(b'"DefaultAction": "deny"', b'"Extra": "unix:///tmp/osui.sock"')
        for data in (duplicate, self.stock.replace(b'"Address":', b'"address":"x","Address":')):
            with self.subTest(data=data), patch.object(installer, "write_file") as write:
                with self.assertRaises(installer.InstallError):
                    installer.change_address((data, object()), installer.STOCK_ADDRESS, self.address)
                write.assert_not_called()

    def test_custom_address_refused_before_package_operations(self):
        with (patch.object(installer, "read_regular", return_value=(self.changed, object())),
              patch.object(installer, "optional_file", return_value=None),
              patch.object(installer.subprocess, "run") as run):
            with self.assertRaisesRegex(installer.InstallError, "stock OpenSnitch GUI address"):
                installer.install(SimpleNamespace(pw_uid=self.uid), Path("candidate.deb"), {})
            run.assert_not_called()

    def test_modified_unit_is_rejected_even_at_the_stock_path(self):
        fragment = "/lib/systemd/system/opensnitch.service"
        with (patch.object(installer, "query", side_effect=["installed 1.8.0-1", "123", fragment, ""]),
              patch.object(installer.Path, "stat", return_value=SimpleNamespace(st_uid=0)),
              patch.object(installer.Path, "read_bytes", return_value=b"/usr/bin/opensnitchd\0"),
              patch.object(installer.os, "readlink", return_value="/usr/bin/opensnitchd"),
              patch.object(installer, "read_regular", return_value=(b"[Service]\n", object()))):
            with self.assertRaisesRegex(installer.InstallError, "does not match the stock DEB"):
                installer.stock_daemon(self.uid)

    def test_deb_daemon_requires_the_matching_package_unit_and_arguments(self):
        fragment = "/usr/lib/systemd/system/opensnitch.service"
        legacy = "installed 1.5.8.1-1ubuntu0.24.04.3"
        upstream17 = "installed 1.7.2-1"
        modern = "installed 1.8.0-1"
        legacy_argv = b"/usr/bin/opensnitchd\0-rules-path\0/etc/opensnitchd/rules\0"
        modern_argv = b"/usr/bin/opensnitchd\0"
        legacy_digest = "aae4b83c16109c71cd406155a9237d61886229475e6b5f670783711f411d35de"
        upstream17_digest = "3b48476d419386c91c39cb0b80ba67c1a55a16f11adf7efa42fcfdf92d6e3c7d"
        modern_digest = "5cd79282801184b6ca478249d421dc23536f6c87fcd4f5ea0fc5546bf03e17b0"
        cases = [
            (legacy, legacy_argv, legacy_digest, None),
            (legacy, modern_argv, legacy_digest, "custom service arguments"),
            (legacy, legacy_argv, modern_digest, "does not match the stock DEB"),
            (upstream17, legacy_argv, upstream17_digest, None),
            (upstream17, legacy_argv, legacy_digest, "does not match the stock DEB"),
            (upstream17, modern_argv, upstream17_digest, "custom service arguments"),
            (modern, legacy_argv, modern_digest, "custom service arguments"),
            (modern, modern_argv, legacy_digest, "does not match the stock DEB"),
            ("installed 1.5.8.1-1ubuntu0.24.04.2", legacy_argv, legacy_digest, "Automatic setup requires"),
        ]
        for package, argv, digest, error in cases:
            with (self.subTest(package=package, argv=argv, error=error),
                  patch.object(installer, "query", side_effect=[package, "123", fragment, ""]),
                  patch.object(installer.Path, "stat", return_value=SimpleNamespace(st_uid=0)),
                  patch.object(installer.Path, "read_bytes", return_value=argv),
                  patch.object(installer.os, "readlink", return_value="/usr/bin/opensnitchd"),
                  patch.object(installer, "read_regular", return_value=(b"[Service]\n", object())),
                  patch.object(installer.hashlib, "sha256", return_value=SimpleNamespace(hexdigest=lambda: digest))):
                if error is None:
                    self.assertEqual(installer.stock_daemon(self.uid), "123")
                else:
                    with self.assertRaisesRegex(installer.InstallError, error):
                        installer.stock_daemon(self.uid)

    def test_readiness_uses_exact_status(self):
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, b"LC")
            installer.expect_status(read_fd, b"L", 0)
            installer.expect_status(read_fd, b"C", 0)
            with self.assertRaises(installer.InstallError):
                installer.expect_status(read_fd, b"C", 0)
        finally:
            os.close(write_fd)
            os.close(read_fd)

    def test_package_setup_selects_only_one_matching_local_desktop(self):
        def session(session_id, uid, *, active="yes", remote="no", kind="wayland", seat="seat0"):
            return (f"Id={session_id}\nUser={uid}\nClass=user\nActive={active}\n"
                    f"Remote={remote}\nSeat={seat}\nType={kind}")

        desktop = session("4", self.uid)
        remote = session("7", 1001, remote="yes", seat="")
        rows = "4 1000 tester seat0\n7 1001 remote"
        with (patch.dict(os.environ, {}, clear=True),
              patch.object(installer, "query", side_effect=[rows, f"{desktop}\n\n{remote}"])):
            self.assertEqual(installer.graphical_session(), ("4", self.uid, "wayland"))
        for records, environment in (
            (f"{desktop}\n\n{session('7', 1001, kind='x11', seat='seat1')}", {}),
            (f"{desktop}\n\n{session('7', self.uid, active='no', kind='x11')}", {}),
            (f"{session('4', self.uid, active='no')}\n\n{remote}", {}),
            (f"{desktop}\n\n{remote}", {"SUDO_UID": "1001"}),
            (desktop, {}),
        ):
            with (self.subTest(records=records, environment=environment),
                  patch.dict(os.environ, environment, clear=True),
                  patch.object(installer, "query", side_effect=[rows, records])):
                with self.assertRaises(installer.InstallError):
                    installer.graphical_session()

    def test_package_setup_hands_off_the_installed_frontend_without_apt(self):
        config = self.stock, object()
        desktop = ("4", self.uid, "wayland")
        runtime = Path(f"/run/user/{self.uid}")
        account = SimpleNamespace(pw_uid=self.uid)
        with (patch.object(installer, "read_regular", return_value=config),
              patch.object(installer, "optional_file", return_value=None),
              patch.object(installer, "graphical_session", return_value=desktop),
              patch.object(installer, "runtime_directory", return_value=runtime),
              patch.object(installer, "stock_daemon", return_value="123"),
              patch.object(installer, "check_stock_socket") as stock_socket,
              patch.object(installer.pwd, "getpwuid", return_value=account),
              patch.object(installer, "connect_frontend") as connect,
              patch.object(installer, "install_package") as install):
            installer.configure_installed()
            stock_socket.assert_called_once_with(self.uid)
            connect.assert_called_once_with(account, {"XDG_RUNTIME_DIR": str(runtime),
                                                      "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus"},
                                            config, "123", desktop)
            install.assert_not_called()

    def test_existing_managed_connection_is_left_in_place_on_package_upgrade(self):
        with (patch.object(installer, "read_regular", return_value=(self.changed, object())),
              patch.object(installer, "optional_file",
                           side_effect=[installer.receipt_data(self.uid), installer.autostart_entry(self.uid)]),
              patch.object(installer, "graphical_session") as session,
              patch.object(installer, "connect_frontend") as connect):
            installer.configure_installed()
            session.assert_not_called()
            connect.assert_not_called()

    def test_unknown_package_never_reaches_apt(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / installer.PACKAGE_NAME
            package.write_bytes(b"unexpected local package")
            with patch.object(installer.subprocess, "run") as run:
                with self.assertRaisesRegex(installer.InstallError, "verified local"):
                    installer.install_package(package)
                run.assert_not_called()

    def test_managed_upgrade_replaces_package_without_changing_connection(self):
        config = self.changed, object()
        receipt = installer.receipt_data(self.uid)
        entry = installer.autostart_entry(self.uid)
        package = Path("next.deb")
        env = {"DISPLAY": ":1"}
        account = SimpleNamespace(pw_uid=self.uid)
        with (patch.object(installer, "read_regular", return_value=config),
              patch.object(installer, "optional_file", side_effect=[receipt, entry, receipt, entry]),
              patch.object(installer, "installed_shoof", return_value="installed 0.1.0~rc2"),
              patch.object(installer, "stock_daemon", return_value="123") as daemon,
              patch.object(installer, "check_runtime") as runtime,
              patch.object(installer, "install_package") as install,
              patch.object(installer, "publish_daemon_identity") as identity,
              patch.object(installer, "install_start_verification") as start_verification,
              patch.object(installer, "change_address") as route,
              patch.object(installer, "write_file") as write,
              patch.object(installer, "restore") as restore,
              patch.object(installer.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as compare,
              patch.object(installer.subprocess, "Popen") as launch,
              patch("builtins.print") as out):
            installer.install(account, package, env)
            compare.assert_called_once_with(["/usr/bin/dpkg", "--compare-versions", "0.1.0~rc2",
                                            "lt", installer.PACKAGE_VERSION], check=False)
            runtime.assert_called_once_with(self.uid, env)
            install.assert_called_once_with(package)
            identity.assert_called_once_with(self.uid, "123")
            start_verification.assert_called_once_with(self.uid)
            self.assertEqual(daemon.call_count, 2)
            for operation in (route, write, restore, launch):
                operation.assert_not_called()
            out.assert_any_call("If shoof is open, quit and reopen it.")

    def test_same_version_and_newer_installations_do_not_reach_apt(self):
        config = self.changed, object()
        package = Path("candidate.deb")
        for version in (installer.PACKAGE_VERSION, "5.0.0"):
            with (self.subTest(version=version),
                  patch.object(installer, "installed_shoof", return_value=f"installed {version}"),
                  patch.object(installer.subprocess, "run", return_value=SimpleNamespace(returncode=1)) as compare,
                  patch.object(installer, "install_package") as install,
                  patch.object(installer, "stock_daemon", return_value="123") as daemon,
                  patch.object(installer, "check_runtime"),
                  patch.object(installer, "publish_daemon_identity") as identity,
                  patch.object(installer, "install_start_verification") as start_verification,
                  patch("builtins.print") as out):
                if version == installer.PACKAGE_VERSION:
                    installer.upgrade(self.uid, package, {}, config)
                    compare.assert_not_called()
                    daemon.assert_called_once()
                    identity.assert_called_once_with(self.uid, "123")
                    start_verification.assert_called_once_with(self.uid)
                    out.assert_called_once_with("OpenSnitch is already set up for shoof.")
                else:
                    with self.assertRaisesRegex(installer.InstallError, "only upgrades"):
                        installer.upgrade(self.uid, package, {}, config)
                    compare.assert_called_once()
                    daemon.assert_not_called()
                    identity.assert_not_called()
                    start_verification.assert_not_called()
                install.assert_not_called()

    def test_failed_upgrade_keeps_managed_setup_in_place(self):
        config = self.changed, object()
        with (patch.object(installer, "installed_shoof", return_value="installed 0.1.0~rc2"),
              patch.object(installer.subprocess, "run", return_value=SimpleNamespace(returncode=0)),
              patch.object(installer, "check_runtime"),
              patch.object(installer, "stock_daemon", return_value="123"),
              patch.object(installer, "install_package", side_effect=subprocess.CalledProcessError(100, "apt-get")),
              patch.object(installer, "restore") as restore,
              patch.object(installer, "change_address") as change):
            with self.assertRaisesRegex(installer.InstallError, "managed connection was left in place"):
                installer.upgrade(self.uid, Path("candidate.deb"), {}, config)
            restore.assert_not_called()
            change.assert_not_called()

    def test_upgrade_does_not_confirm_changed_daemon_or_setup(self):
        config = self.changed, object()
        cases = [
            (["123", "456"], config, [], "service changed"),
            (["123", "123"], (self.stock, object()), [], "connection changed"),
            (["123", "123"], config, [b"another receipt"], "connection changed"),
            (["123", "123"], config, [installer.receipt_data(self.uid), b"another launcher"], "connection changed"),
        ]
        for pids, current, files, error in cases:
            with (self.subTest(pids=pids, files=files, current=current),
                  patch.object(installer, "installed_shoof", return_value="installed 0.1.0~rc2"),
                  patch.object(installer.subprocess, "run", return_value=SimpleNamespace(returncode=0)),
                  patch.object(installer, "check_runtime"),
                  patch.object(installer, "stock_daemon", side_effect=pids),
                  patch.object(installer, "install_package"),
                  patch.object(installer, "read_regular", return_value=current),
                  patch.object(installer, "optional_file", side_effect=files),
                  patch.object(installer, "restore") as restore,
                  patch("builtins.print") as out):
                with self.assertRaisesRegex(installer.InstallError, error):
                    installer.upgrade(self.uid, Path("candidate.deb"), {}, config)
                out.assert_not_called()
                restore.assert_not_called()

    def test_restore_changes_routing_even_when_autostart_was_edited(self):
        config = self.changed, object()
        receipt = installer.receipt_data(self.uid)
        with (patch.object(installer, "optional_file", side_effect=[receipt, b"admin-edited launcher"]),
              patch.object(installer, "read_regular", return_value=config),
              patch.object(installer, "clear_daemon_identity") as clear_identity,
              patch.object(installer, "remove_start_verification") as remove_start_verification,
              patch.object(installer, "check_stock_socket"),
              patch.object(installer, "change_address") as change):
            with self.assertRaisesRegex(installer.InstallError, "stock address is restored"):
                installer.restore(self.uid)
            change.assert_called_once_with(config, self.address, installer.STOCK_ADDRESS)
            clear_identity.assert_called_once_with(self.uid)
            remove_start_verification.assert_called_once_with(self.uid)

    def test_verifier_reads_the_start_ticks_after_the_process_name(self):
        with tempfile.TemporaryDirectory() as directory:
            proc = Path(directory)
            (proc / "stat").write_bytes(b"123 (daemon (test)) S " + b"0 " * 18 + b"5678 0\n")
            self.assertEqual(verifier.start_ticks(proc), 5678)
            (proc / "stat").write_bytes(b"123 (daemon (test)) S 0\n")
            with self.assertRaisesRegex(ValueError, "Could not verify when OpenSnitch started"):
                verifier.start_ticks(proc)

    def test_identity_cleanup_requires_a_known_wire_version_and_same_uid(self):
        for version, owner, allowed in (("1.5.8", 1000, True), ("1.7.2", 1000, True),
                                        ("1.8.0", 1000, True), ("1.5.8", 1001, False),
                                        ("1.7.2", 1001, False), ("1.8.0", 1001, False),
                                        ("1.5.8.1", 1000, False)):
            content = f"{version} {owner} 123 5678 00000000-0000-0000-0000-000000000001\n".encode("ascii")
            with (self.subTest(version=version, owner=owner),
                  patch.object(installer, "read_regular", return_value=(content, object())),
                  patch.object(installer.Path, "unlink") as unlink,
                  patch.object(installer, "sync_directory") as sync):
                installer.clear_daemon_identity(self.uid)
                self.assertEqual(unlink.call_count, int(allowed))
                self.assertEqual(sync.call_count, int(allowed))

    def test_verifier_replaces_known_wire_versions_only_for_the_same_uid(self):
        for current, replacement, owner, allowed in (("1.8.0", "1.5.8", 1000, True),
                                                       ("1.5.8", "1.7.2", 1000, True),
                                                       ("1.7.2", "1.8.0", 1000, True),
                                                       ("1.7.2", "1.8.0", 1001, False),
                                                       ("1.5.8.1", "1.5.8", 1000, False)):
            with self.subTest(current=current, replacement=replacement, owner=owner), tempfile.TemporaryDirectory() as directory:
                identity = Path(directory) / "identity"
                content = f"{current} {owner} 123 4567 00000000-0000-0000-0000-000000000001\n".encode("ascii")
                identity.write_bytes(content)
                parent_info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
                identity_info = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0,
                                                st_nlink=1, st_size=len(content))
                with (patch.object(verifier, "IDENTITY", identity),
                      patch.object(verifier.Path, "lstat", return_value=parent_info),
                      patch.object(verifier.os, "fstat", return_value=identity_info)):
                    if allowed:
                        verifier.publish(self.uid, 234, replacement, 5678)
                    else:
                        with self.assertRaisesRegex(ValueError, "existing OpenSnitch identity"):
                            verifier.publish(self.uid, 234, replacement, 5678)
                if allowed:
                    self.assertTrue(identity.read_bytes().startswith(f"{replacement} {self.uid} 234 5678 ".encode("ascii")))
                    self.assertEqual(stat.S_IMODE(identity.stat().st_mode), 0o644)
                else:
                    self.assertEqual(identity.read_bytes(), content)

    def test_restart_verification_uses_the_stock_main_pid_and_keeps_exec_start(self):
        self.assertEqual(installer.start_verifier(self.uid),
                         b"[Service]\nExecStartPost=-/usr/libexec/shoof-verify-daemon ${MAINPID} 1000\n")
        with patch.object(installer.subprocess, "run") as run:
            installer.publish_daemon_identity(self.uid, "123")
            run.assert_called_once_with(["/usr/libexec/shoof-verify-daemon", "123", "1000"], check=True, timeout=10)


if __name__ == "__main__":
    unittest.main()
