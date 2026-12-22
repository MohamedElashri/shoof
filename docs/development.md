# Build and release

Build with a C++20 compiler, CMake, Ninja, Qt 6 Widgets, SQLite, Protobuf, and gRPC C++ tools. A [GitHub Releases](https://github.com/MohamedElashri/shoof/releases) source archive includes the pinned OpenSnitch schema.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
python3 -B tests/install_shoof_test.py
```

The [release workflow](../.github/workflows/release.yml) packages Ubuntu 24.04 amd64 and Fedora 44 x86_64. Push a tag such as `v0.1.0` or `v0.1.0-rc.5` to build, test, and stage the packages, Ubuntu installer, source, and checksums in a draft GitHub Release.
