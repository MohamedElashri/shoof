#!/usr/bin/env python3
"""Exercise the Fedora backend without invoking system package managers."""

import errno
import importlib.util
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch


path = Path(__file__).resolve().parents[1] / "packaging/install_shoof_fedora.py"
spec = importlib.util.spec_from_file_location("install_shoof_fedora", path)
fedora = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fedora)


class FedoraBackendTest(unittest.TestCase):
    def test_release_names_and_ordering(self):
        self.assertEqual(fedora.package_name("0.1.0~rc5"), "shoof-0.1.0~rc5-1.fc44.x86_64.rpm")
        self.assertLess(fedora.version_key("0.1.0~rc4"), fedora.version_key("0.1.0~rc5"))
        self.assertLess(fedora.version_key("0.1.0~rc5"), fedora.version_key("0.1.0"))
        with self.assertRaises(fedora.FedoraInstallError):
            fedora.package_name("../../0.1.0")

    def test_arbitrary_os_release_values_cannot_select_fedora(self):
        release = 'ID=fedora\nVERSION_ID="44"\n'
        with patch.object(fedora.Path, "read_text", return_value=release), \
                patch.object(fedora.os, "uname") as uname:
            uname.return_value.machine = "x86_64"
            fedora.check_release()
            uname.return_value.machine = "aarch64"
            with self.assertRaises(fedora.FedoraInstallError):
                fedora.check_release()
        with patch.object(fedora.Path, "read_text", return_value=release + 'ID=ubuntu\n'):
            with self.assertRaises(fedora.FedoraInstallError):
                fedora.check_release()

    def test_dnf_cannot_replace_the_daemon_and_target_is_verified(self):
        version = "0.1.0~rc5"
        staged = Path("/var/tmp/scratch") / fedora.package_name(version)
        with patch.object(fedora.subprocess, "run") as run, \
                patch.object(fedora, "installed_version", return_value=version):
            fedora.install_staged_package(staged, version)
            self.assertEqual(run.call_args_list[0].args[0], [
                "/usr/bin/dnf", "install", "-y", "--exclude=opensnitch",
                "--setopt=install_weak_deps=False", str(staged),
            ])
            self.assertEqual(run.call_args_list[1].args[0], [
                "/usr/bin/rpm", "--verify", "--noscripts", "--package", str(staged),
            ])
        with patch.object(fedora.subprocess, "run"), \
                patch.object(fedora, "installed_version", return_value="0.1.0~rc4"):
            with self.assertRaises(fedora.FedoraInstallError):
                fedora.install_staged_package(staged, version)

    def test_wrong_stock_rpm_metadata_or_changed_payload(self):
        for metadata in ("1.8.0-1 aarch64", "1.7.2-2 x86_64"):
            with self.subTest(metadata=metadata), patch.object(fedora, "rpm_metadata", return_value=metadata):
                with self.assertRaises(fedora.FedoraInstallError):
                    fedora.verify_stock_package()
        with tempfile.TemporaryFile() as temp:
            temp.write(b"changed")
            temp.seek(0)
            actual = os.fstat(temp.fileno())
            root_owned = SimpleNamespace(st_mode=actual.st_mode, st_uid=0, st_gid=0, st_size=actual.st_size)
            with patch.object(fedora.os, "open", side_effect=lambda *args: os.dup(temp.fileno())), \
                    patch.object(fedora.os, "fstat", return_value=root_owned), \
                    patch.object(fedora.hashlib, "file_digest", wraps=fedora.hashlib.file_digest) as digest:
                with self.assertRaises(fedora.FedoraInstallError):
                    fedora.verify_stock_file(fedora.STOCK_RPM_BINARY, 7, 0o600, "0" * 64)
                digest.assert_called_once()

    def test_version_selects_the_exact_rpm_files_and_stock_arguments(self):
        packages = (
            ("1.8.0-1 x86_64", b"/usr/bin/opensnitchd\0", 18467008, 250,
             "8669e280de9135a921a7ffe48ec4b47ec15d2d1a947046cd4de9b23f8efaf6e3",
             "cc72b7a80aa0c852a490e223b8ec26d4491f0ac886006ad2d6d78b50797c3874"),
            ("1.7.2-1 x86_64", b"/usr/bin/opensnitchd\0-rules-path\0/etc/opensnitchd/rules\0", 17644840, 361,
             "551ad438ed3471b5030eb53c8c3dc9c023b2092497386207edc70c63b4c73082",
             "8f66eb897a452398cc349ceb7ce927ad81e85aa4586c2b7fdcc3ab421e83a58e"),
        )
        for metadata, argv, binary_size, unit_size, binary_digest, unit_digest in packages:
            with (self.subTest(metadata=metadata),
                  patch.object(fedora, "rpm_metadata", return_value=metadata),
                  patch.object(fedora, "verify_stock_file") as verify):
                self.assertEqual(fedora.verify_stock_package(), argv)
                self.assertEqual(verify.call_args_list, [
                    call(Path("/usr/bin/opensnitchd"), binary_size, 0o755, binary_digest),
                    call(Path("/usr/lib/systemd/system/opensnitch.service"), unit_size, 0o644, unit_digest),
                ])

    def test_only_the_exact_vendor_dropin_is_allowed(self):
        path = str(fedora.VENDOR_DROPIN)
        parent = SimpleNamespace(st_mode=0o40755, st_uid=0)
        with patch.object(fedora.Path, "lstat", return_value=parent), \
                patch.object(fedora, "verify_stock_file") as verify:
            self.assertFalse(fedora.is_verified_vendor_dropin("/etc/systemd/system/service.d/10-timeout-abort.conf"))
            self.assertTrue(fedora.is_verified_vendor_dropin(path))
            verify.assert_called_once_with(fedora.VENDOR_DROPIN, 596, 0o644, fedora.VENDOR_DROPIN_SHA256)
        with patch.object(fedora.Path, "lstat", return_value=SimpleNamespace(st_mode=0o120777, st_uid=0)):
            with self.assertRaises(fedora.FedoraInstallError):
                fedora.is_verified_vendor_dropin(path)

    def test_config_label_required_when_selinux_is_active(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text("{}")
            label = b"system_u:object_r:etc_t:s0\0"
            with tempfile.TemporaryFile(dir=directory) as staged:
                with patch.object(os, "getxattr", side_effect=[label, label]), \
                        patch.object(os, "setxattr") as setxattr:
                    fedora.preserve_config_label(path, path.stat(), staged.fileno())
                    setxattr.assert_called_once_with(staged.fileno(), fedora.SELINUX_LABEL, label)
                with patch.object(os, "getxattr", side_effect=OSError(errno.ENODATA, "label missing")), \
                        patch.object(fedora.Path, "exists", return_value=True):
                    with self.assertRaises(fedora.FedoraInstallError):
                        fedora.preserve_config_label(path, path.stat(), staged.fileno())
                expected = path.stat()
                path.rename(Path(directory) / "previous.json")
                path.write_text("{}")
                with patch.object(os, "setxattr") as setxattr:
                    with self.assertRaises(fedora.FedoraInstallError):
                        fedora.preserve_config_label(path, expected, staged.fileno())
                    setxattr.assert_not_called()


if __name__ == "__main__":
    unittest.main()
