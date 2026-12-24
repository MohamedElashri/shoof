#pragma once

#include <chrono>
#include <compare>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

inline constexpr int activityLimit = 250;

inline bool deniedAction(std::string_view action)
{
    return action == "deny" || action == "reject";
}

struct ActivityRow {
    std::uint64_t id;
    std::int64_t unixNano;
    std::string executable;
    std::string address;
    std::string host;
    std::string protocol;
    std::string action;
    std::uint32_t port;
    std::uint32_t uid;
    std::string executableKey;
    std::string note = {};
    std::string ruleName = {};
    std::string sourceAddress = {};
    std::uint32_t sourcePort = 0;
    std::uint32_t processId = 0;
};

struct AlertRow {
    std::uint64_t id;
    std::string severity;
    std::string message;
};

struct RuleListSource {
    std::string directory;
    std::string predicate;
    auto operator<=>(const RuleListSource&) const = default;
};

struct RuleRow {
    std::string name;
    std::string action;
    std::string duration;
    std::string match;
    std::string state;
    std::uint64_t id = 0;
    bool usesList = false;
    std::string details = {};
    std::vector<RuleListSource> listSources = {};
    bool listSourcesLimited = false;
    std::string lookupName = {};
    std::optional<bool> controllableEnabled = {};
    std::string summary = {};
};

enum class Interception { Unavailable, Unknown, Paused, Resumed };

struct ControlState {
    std::uint64_t session = 0;
    Interception interception = Interception::Unavailable;
    bool busy = false;
    std::string notice;
    auto operator<=>(const ControlState&) const = default;
};

struct DaemonSettings {
    std::string defaultAction;
    std::string firewallBackend;
    std::string processMonitor;
    std::optional<bool> interceptUnknown;
};

struct DaemonCounters {
    std::uint64_t connections = 0;
    std::uint64_t accepted = 0;
    std::uint64_t dropped = 0;
    std::uint64_t ignored = 0;
    std::uint64_t dnsResponses = 0;
    std::uint64_t ruleHits = 0;
    std::uint64_t ruleMisses = 0;
    std::chrono::steady_clock::time_point receivedAt;
    std::uint64_t ruleCount = 0;
    std::uint64_t uptimeSeconds = 0;
};

struct SystemFirewallRuleRow {
    std::string description;
    std::string target;
    bool enabled = false;
};

struct SystemFirewallChainRow {
    std::string family;
    std::string table;
    std::string chain;
    std::string hook;
    std::string policy;
    bool legacy = false;
    std::vector<SystemFirewallRuleRow> rules;
    bool rulesTruncated = false;
};

struct SystemFirewallSnapshot {
    bool enabled = false;
    std::vector<SystemFirewallChainRow> chains;
    bool truncated = false;
};
