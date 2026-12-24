# Build and release

Build with a C++20 compiler, CMake, Ninja, Qt 6 Widgets and D-Bus, SQLite, Protobuf, and gRPC C++ tools. A [GitHub Releases](https://github.com/MohamedElashri/shoof/releases) source archive includes the pinned OpenSnitch schemas.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
python3 -B tests/install_shoof_test.py
python3 -B tests/install_shoof_fedora_test.py
```

The [release workflow](../.github/workflows/release.yml) packages Ubuntu 24.04 amd64 and Fedora 44 x86_64. Push a tag such as `v0.1.3` or `v0.1.3-rc.2` to build, test, and stage the packages, matching installers, source, and checksums in a draft GitHub Release.

Verify the draft assets and smoke-test both installers. To publish a stable release, run the same workflow from the default branch with the tag, successful tag build run ID, SHA256 of the tested `SHA256SUMS`, and release notes.
