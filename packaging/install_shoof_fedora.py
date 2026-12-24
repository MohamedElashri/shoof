"""Fedora-specific checks for the generated standalone shoof installer.

The shared installer verifies the release RPM hash before calling the DNF
hook. It checks the stock daemon process and unit identity on both sides of
that transaction. Call the replacement hook before fsync and publication.
"""

import errno
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess


class FedoraInstallError(Exception):
    pass


RPM = "/usr/bin/rpm"
DNF = "/usr/bin/dnf"
STOCK_RPM_BINARY = Path("/usr/bin/opensnitchd")
STOCK_RPM_UNIT = Path("/usr/lib/systemd/system/opensnitch.service")
STOCK_RPM_PACKAGES = {
    "1.8.0-1 x86_64": (
        b"/usr/bin/opensnitchd\0",
        (18467008, 0o755, "8669e280de9135a921a7ffe48ec4b47ec15d2d1a947046cd4de9b23f8efaf6e3"),
        (250, 0o644, "cc72b7a80aa0c852a490e223b8ec26d4491f0ac886006ad2d6d78b50797c3874"),
    ),
    "1.7.2-1 x86_64": (
        b"/usr/bin/opensnitchd\0-rules-path\0/etc/opensnitchd/rules\0",
        (17644840, 0o755, "551ad438ed3471b5030eb53c8c3dc9c023b2092497386207edc70c63b4c73082"),
        (361, 0o644, "8f66eb897a452398cc349ceb7ce927ad81e85aa4586c2b7fdcc3ab421e83a58e"),
    ),
}
VENDOR_DROPIN = Path("/usr/lib/systemd/system/service.d/10-timeout-abort.conf")
VENDOR_DROPIN_SHA256 = "ae6b234f92bc22f1201a7572b59b454c9809f33c80d13f361b9674e1801acc37"
SELINUX_LABEL = "security.selinux"
SELINUX_ENFORCE = Path("/sys/fs/selinux/enforce")
VERSION = r"(0|[1-9][0-9]{0,8})[.](0|[1-9][0-9]{0,8})[.](0|[1-9][0-9]{0,8})(?:~rc([1-9][0-9]{0,8}))?"


def version_key(version):
    parsed = re.fullmatch(VERSION, version)
    if parsed is None:
        raise FedoraInstallError("Invalid shoof package version.")
    major, minor, patch, candidate = parsed.groups()
    return int(major), int(minor), int(patch), candidate is None, int(candidate or "0")


def package_name(version):
    version_key(version)
    return f"shoof-{version}-1.fc44.x86_64.rpm"


def check_release():
    release = Path("/usr/lib/os-release").read_text(encoding="utf-8").splitlines()
    identifiers = [line for line in release if line.startswith("ID=")]
    versions = [line for line in release if line.startswith("VERSION_ID=")]
    if (identifiers not in (["ID=fedora"], ['ID="fedora"'])
            or versions not in (["VERSION_ID=44"], ['VERSION_ID="44"'])
            or os.uname().machine != "x86_64"):
        raise FedoraInstallError("Automatic RPM setup requires Fedora 44 x86_64.")


def rpm_metadata(name):
    result = subprocess.run(
        [RPM, "-q", "--queryformat", "%{VERSION}-%{RELEASE} %{ARCH}\\n", name],
        capture_output=True, text=True, timeout=10,
    )
    if result.returncode:
        raise FedoraInstallError(f"Could not verify the installed {name} RPM.")
    return result.stdout.strip()


def installed_version():
    metadata = rpm_metadata("shoof")
    suffix = "-1.fc44 x86_64"
    if not metadata.endswith(suffix):
        raise FedoraInstallError("The installed shoof RPM is not a Fedora 44 x86_64 release.")
    version = metadata[:-len(suffix)]
    version_key(version)
    return version


def verify_stock_package():
    stock = STOCK_RPM_PACKAGES.get(rpm_metadata("opensnitch"))
    if stock is None:
        raise FedoraInstallError("Automatic setup requires an upstream OpenSnitch 1.8.0 or 1.7.2 x86_64 RPM.")
    argv, binary, unit = stock
    verify_stock_file(STOCK_RPM_BINARY, *binary)
    verify_stock_file(STOCK_RPM_UNIT, *unit)
    return argv


def verify_stock_file(path, size, mode, digest):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != mode
                or info.st_size != size or hashlib.file_digest(file, "sha256").hexdigest() != digest):
            raise FedoraInstallError(f"System file does not match the verified stock package: {path}")


def is_verified_vendor_dropin(path):
    if path != str(VENDOR_DROPIN):
        return False
    info = VENDOR_DROPIN.parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise FedoraInstallError("Untrusted Fedora vendor drop-in directory.")
    verify_stock_file(VENDOR_DROPIN, 596, 0o644, VENDOR_DROPIN_SHA256)
    return True


def install_staged_package(staged, version):
    if staged.name != package_name(version):
        raise FedoraInstallError("The staged RPM filename does not match the release.")
    subprocess.run(
        [DNF, "install", "-y", "--exclude=opensnitch", "--setopt=install_weak_deps=False", str(staged)],
        check=True,
    )
    if installed_version() != version:
        raise FedoraInstallError("DNF did not install the requested shoof release.")
    subprocess.run([RPM, "--verify", "--noscripts", "--package", str(staged)], check=True)


def preserve_config_label(path, expected, temporary_fd):
    source_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        actual = os.fstat(source_fd)
        if (actual.st_dev != expected.st_dev or actual.st_ino != expected.st_ino
                or actual.st_ctime_ns != expected.st_ctime_ns):
            raise FedoraInstallError("The OpenSnitch configuration changed before label verification.")
        try:
            label = os.getxattr(source_fd, SELINUX_LABEL)
        except OSError as error:
            absent = error.errno in (errno.ENODATA, errno.EOPNOTSUPP)
            if absent and not SELINUX_ENFORCE.exists():
                return
            raise FedoraInstallError("Could not read the OpenSnitch configuration's SELinux label.") from error
        try:
            os.setxattr(temporary_fd, SELINUX_LABEL, label)
            if os.getxattr(temporary_fd, SELINUX_LABEL) != label:
                raise FedoraInstallError("The staged configuration's SELinux label differs.")
        except OSError as error:
            raise FedoraInstallError("Could not preserve the OpenSnitch configuration's SELinux label.") from error
    finally:
        os.close(source_fd)
