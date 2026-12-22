import importlib.machinery
import importlib.util
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

source = Path(__file__).resolve().parents[1] / "packaging/install-shoof"
loader = importlib.machinery.SourceFileLoader("shoof_installer", str(source))
spec = importlib.util.spec_from_loader(loader.name, loader)
installer = importlib.util.module_from_spec(spec)
loader.exec_module(installer)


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

    def test_unknown_package_never_reaches_apt(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / installer.PACKAGE_NAME
            package.write_bytes(b"unexpected local package")
            with patch.object(installer.subprocess, "run") as run:
                with self.assertRaisesRegex(installer.InstallError, "verified local"):
                    installer.install_package(package)
                run.assert_not_called()

    def test_restore_changes_routing_even_when_autostart_was_edited(self):
        config = self.changed, object()
        receipt = installer.receipt_data(self.uid)
        with (patch.object(installer, "optional_file", side_effect=[receipt, b"admin-edited launcher"]),
              patch.object(installer, "read_regular", return_value=config),
              patch.object(installer, "check_stock_socket"),
              patch.object(installer, "change_address") as change):
            with self.assertRaisesRegex(installer.InstallError, "stock address is restored"):
                installer.restore(self.uid)
            change.assert_called_once_with(config, self.address, installer.STOCK_ADDRESS)


if __name__ == "__main__":
    unittest.main()
