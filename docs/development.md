# Build and release

## Build and test

Use a C++20 compiler, CMake 3.22 or later, Ninja, Qt 6.4 or later with Widgets and D-Bus, SQLite, and the Protobuf and gRPC C++ tools. The source archive includes both pinned OpenSnitch schemas and the [offline map data](../third_party/geography/NOTICE.md). Qt embeds the data at build time. [GitHub Releases](https://github.com/MohamedElashri/shoof/releases) | [Protocol sources and checksums](../third_party/opensnitch/README.md)

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
python3 -B tests/install_shoof_test.py
python3 -B tests/install_shoof_fedora_test.py
```

For native packages, use the Ubuntu 24.04 or Fedora 44 build environment and the matching CMake options shown in the CI workflow. [Package build workflow](../.github/workflows/release.yml)

## README screenshots

Capture the actual Shoof windows with sample traffic. Use the same sample events, selected row, font, and window dimensions in both themes. The Monitor, Rules, and Map captures use 1160 by 740 logical pixels at 2x scale. Capture the prompt at its natural size with the same scale. Save the light PNG at its existing path under `docs/images` and the dark PNG beside it with the `-dark` suffix. Check both at their display size in the [README](../README.md).

## Release

1. Update `SHOOF_PACKAGE_VERSION` in [CMakeLists.txt](../CMakeLists.txt) and `PACKAGE_VERSION` in the [installer template](../packaging/install-shoof). The package version is also shown in **About Shoof**.
2. Push the release commit and verify the Ubuntu and Fedora CI jobs. Push a version tag such as `v0.1.3` for a stable release or `v0.1.3-rc.2` for a release candidate. The tag workflow builds the DEB, RPM, matching helpers, source archive, and `SHA256SUMS` in a GitHub release draft.
3. Download all draft assets and run `sha256sum --check --strict SHA256SUMS`. Test the exact DEB on X11 and Wayland, including a direct upgrade from the previous release, headless installation, and removal. Test the RPM helper's install and restore with SELinux enforcing.
4. To publish a stable release, dispatch the [release workflow](../.github/workflows/release.yml) from the default branch. Pass the stable tag as `tag`, the successful tag build run ID as `build_run`, the SHA-256 of the verified `SHA256SUMS` file as `checksums_sha256`, and the release notes as `notes`.

Check that GitHub marks the release as latest and that its public `SHA256SUMS` matches the verified draft.
