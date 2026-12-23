#!/usr/bin/env python3
"""Generate a standalone installer for a locally built Fedora RPM."""

import argparse
import hashlib
from pathlib import Path
import re
import subprocess

from install_shoof_fedora import package_name


def replace_once(text, pattern, replacement):
    result, count = re.subn(pattern, lambda _: replacement, text, flags=re.MULTILINE)
    if count != 1:
        raise ValueError(f"Expected exactly one installer marker for {pattern}.")
    return result


def generate(package, expected_version):
    metadata = subprocess.check_output(
        ["/usr/bin/rpm", "-qp", "--queryformat", "%{NAME} %{VERSION} %{RELEASE} %{ARCH}", str(package)],
        text=True,
    )
    name, version, release, arch = metadata.split()
    if (name, release, arch) != ("shoof", "1.fc44", "x86_64") or package.name != package_name(version):
        raise ValueError("Unexpected Fedora RPM metadata or filename.")
    if expected_version and version != expected_version:
        raise ValueError("The RPM version does not match the candidate.")
    with package.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()

    directory = Path(__file__).resolve().parent
    script = (directory / "install-shoof").read_text(encoding="utf-8")
    backend = (directory / "install_shoof_fedora.py").read_text(encoding="utf-8")
    backend = replace_once(backend, r"^class FedoraInstallError\(Exception\):$",
                           "class FedoraInstallError(InstallError):")
    for key, value in {"PACKAGE_VERSION": version, "PACKAGE_SHA256": digest, "PACKAGE_FORMAT": "rpm"}.items():
        script = replace_once(script, rf'^{key} = "[^"\n]*"$', f'{key} = "{value}"')
    rendered = replace_once(script, r"^# Fedora backend insertion point$", backend.rstrip())
    output = package.with_name("install-shoof-fedora")
    compile(rendered, str(output), "exec")
    with output.open("x", encoding="utf-8") as file:
        file.write(rendered)
    output.chmod(0o755)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rpm", type=Path)
    parser.add_argument("--expected-version", default="")
    args = parser.parse_args()
    generate(args.rpm.resolve(), args.expected_version)


if __name__ == "__main__":
    main()
