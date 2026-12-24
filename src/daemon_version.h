#pragma once

enum class DaemonVersion { Ubuntu15, Upstream17, Upstream18 };

inline constexpr char supportedDaemon[] = "1.8.0";

constexpr const char* wireVersion(DaemonVersion version)
{
    switch (version) {
    case DaemonVersion::Ubuntu15: return "1.5.8";
    case DaemonVersion::Upstream17: return "1.7.2";
    case DaemonVersion::Upstream18: return supportedDaemon;
    }
    return "";
}

constexpr const char* displayVersion(DaemonVersion version)
{
    return version == DaemonVersion::Ubuntu15 ? "1.5.8.1" : wireVersion(version);
}
