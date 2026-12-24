#pragma once

#include "daemon_version.h"
#include "dashboard_data.h"
#include "rule_scope.h"
#include "ui.grpc.pb.h"

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

enum class Decision { Allow, Deny };
enum class Duration { Once, FiveMinutes, OneHour, UntilRestart, Permanent };

struct Prompt {
    uint64_t id;
    std::string path;
    std::string protocol;
    std::string address;
    uint32_t port;
    uint32_t uid;
    std::chrono::system_clock::time_point deadline;
    std::string host = {};
};

class UiService final : public protocol::UI::Service {
public:
    struct RuleRequest {
        protocol::Rule rule;
        RuleRow row;
    };
    using RuleRequests = std::vector<RuleRequest>;

    explicit UiService(RuleRequests& ruleRequests, bool verifiedVersion = false,
                       bool waitForStartupVersion = false,
                       DaemonVersion version = DaemonVersion::Upstream18);

    struct State {
        bool subscribed = false;
        bool firewallRunning = false;
        bool ready = false;
        bool incompatible = false;
        std::optional<Prompt> prompt;
        std::shared_ptr<const std::vector<ActivityRow>> activity;
        std::shared_ptr<const std::vector<AlertRow>> alerts;
        std::shared_ptr<const std::vector<RuleRow>> rules;
        bool rulesTruncated = false;
        std::shared_ptr<const DaemonSettings> settings;
        std::shared_ptr<const SystemFirewallSnapshot> systemFirewall;
        std::optional<DaemonCounters> counters;
        bool waitingForVersion = false;
        ControlState controls;
        std::vector<Prompt> prompts;
    };

    State state();
    void acceptVerifiedVersion();
    bool decide(uint64_t id, Decision decision, Duration duration,
                RuleScope scope = RuleScope::ExactConnection);
    void clearActivity();
    bool requestControl(uint64_t session, std::optional<uint64_t> ruleId, bool enable);
    void stop();

private:
    friend class LegacyUiService;
    static constexpr int ruleLimit = 1000;

    grpc::Status Subscribe(grpc::ServerContext*, const protocol::ClientConfig*,
                           protocol::ClientConfig*) override;
    grpc::Status Ping(grpc::ServerContext*, const protocol::PingRequest*,
                      protocol::PingReply*) override;
    grpc::Status Notifications(
        grpc::ServerContext*,
        grpc::ServerReaderWriter<protocol::Notification, protocol::NotificationReply>*) override;
    grpc::Status AskRule(grpc::ServerContext*, const protocol::Connection*, protocol::Rule*) override;
    grpc::Status PostAlert(grpc::ServerContext*, const protocol::Alert*, protocol::MsgResponse*) override;

    grpc::Status watchNotifications(grpc::ServerContext* context,
                                    const std::function<bool(protocol::NotificationReply&)>& read,
                                    const std::function<bool(const protocol::Notification&)>& write);
    void finishControl(bool success);
    bool ready() const;
    void confirmReportedRequests();

    struct Selection {
        Decision decision;
        Duration duration;
        RuleScope scope;
    };
    struct PendingPrompt {
        Prompt prompt;
        std::optional<Selection> decision;
    };

    std::mutex mutex_;
    std::condition_variable changed_;
    struct PendingControl {
        protocol::Notification command;
        std::optional<uint64_t> ruleId;
        std::chrono::steady_clock::time_point started;
        bool sent = false;
    };
    ControlState controls_;
    std::optional<PendingControl> pendingControl_;
    std::unordered_map<uint64_t, protocol::Rule> controllableRules_;
    RuleRequests& ruleRequests_;
    const bool waitForStartupVersion_;
    const DaemonVersion version_;
    std::vector<std::uint64_t> reportedRequestIds_;
    bool subscribed_ = false;
    bool firewallRunning_ = false;
    bool streamStarted_ = false;
    bool streamReady_ = false;
    bool stopping_ = false;
    std::optional<bool> compatible_;
    std::list<PendingPrompt> prompts_;
    std::optional<uint64_t> lastPing_;
    std::optional<uint64_t> lastCounterPing_;
    uint64_t activityGeneration_ = 0;
    std::shared_ptr<const std::vector<ActivityRow>> activity_;
    std::shared_ptr<const std::vector<AlertRow>> alerts_;
    std::shared_ptr<const std::vector<RuleRow>> rules_;
    bool rulesTruncated_ = false;
    std::shared_ptr<const DaemonSettings> settings_;
    std::shared_ptr<const SystemFirewallSnapshot> systemFirewall_;
    std::optional<DaemonCounters> counters_;
};
