#include "ui_service.h"
#include "rule_summary.h"

#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>
#include <QString>
#include <QUuid>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <initializer_list>
#include <iterator>
#include <limits>
#include <string_view>
#include <thread>
#include <arpa/inet.h>

namespace {

using grpc::Status;
using grpc::StatusCode;
using namespace std::chrono_literals;

constexpr size_t executablePathLimit = 4096;
constexpr size_t alertLimit = 64;
constexpr size_t ruleNameLimit = 512;
constexpr size_t ruleRequestLimit = 64;
// Leave gRPC workers for the notification stream, heartbeats and overload replies.
constexpr size_t promptLimit = 4;
constexpr std::string_view confirmedRuleState = "Enabled | Confirmed in inventory";
constexpr int operatorScanLimit = 64;
constexpr size_t listDirectoryLimit = 512;
constexpr size_t ruleDetailLimit = 4 * 1024;
constexpr std::string_view omittedConditions = "\n  Additional conditions omitted";
constexpr size_t configurationLimit = 64 * 1024;
constexpr int systemFirewallGroupLimit = 128;
constexpr size_t systemFirewallChainLimit = 64;
constexpr int systemFirewallRuleLimit = 256;
std::atomic<uint64_t> nextPromptId {1};
std::atomic<uint64_t> nextActivityId {1};
std::atomic<uint64_t> nextRuleId {1};
std::atomic<uint64_t> nextAlertId {1};
std::atomic<uint64_t> nextSessionId {1};
std::atomic<uint64_t> nextCommandId {1};

const char* ruleDuration(Duration duration)
{
    switch (duration) {
    case Duration::Once: return "once";
    case Duration::FiveMinutes: return "5m";
    case Duration::OneHour: return "1h";
    case Duration::UntilRestart: return "until restart";
    case Duration::Permanent: return "always";
    }
    return nullptr;
}

QJsonValue setting(const QJsonObject& configuration, QLatin1StringView key)
{
    const auto value = configuration.value(key);
    if (!value.isUndefined()) {
        for (auto item = configuration.constBegin(); item != configuration.constEnd(); ++item) {
            const auto name = item.key();
            if (name != key && name.compare(key, Qt::CaseInsensitive) == 0) {
                return {};
            }
        }
    }
    return value;
}

std::string allowedSetting(const QJsonValue& value, std::initializer_list<const char*> allowed)
{
    const auto text = value.toString();
    for (const auto* literal : allowed) {
        if (text == QLatin1StringView(literal)) {
            return literal;
        }
    }
    return {};
}

DaemonSettings readSettings(std::string_view rawConfiguration)
{
    if (rawConfiguration.empty() || rawConfiguration.size() > configurationLimit) {
        return {};
    }
    const auto configuration = QJsonDocument::fromJson(
        QByteArray::fromRawData(rawConfiguration.data(), rawConfiguration.size())).object();
    const auto interceptUnknown = setting(configuration, QLatin1StringView("InterceptUnknown"));
    return {
        allowedSetting(setting(configuration, QLatin1StringView("DefaultAction")), {"allow", "deny", "reject"}),
        allowedSetting(setting(configuration, QLatin1StringView("Firewall")), {"nftables", "iptables"}),
        allowedSetting(setting(configuration, QLatin1StringView("ProcMonitorMethod")), {"ebpf", "proc", "audit"}),
        interceptUnknown.isBool() ? std::optional<bool>(interceptUnknown.toBool()) : std::nullopt,
    };
}

bool isPrintableAscii(std::string_view text)
{
    for (const unsigned char character : text) {
        if (character < 0x20 || character > 0x7e) {
            return false;
        }
    }
    return true;
}

std::string displayText(std::string_view input, size_t limit = 512)
{
    const auto bytes = input.substr(0, limit);
    if (isPrintableAscii(bytes)) {
        std::string display(bytes);
        if (input.size() > limit) {
            display += "...";
        }
        return display;
    }

    const auto text = QString::fromUtf8(bytes.data(), bytes.size());
    QString display;
    display.reserve(text.size());
    for (QChar ch : text) {
        switch (ch.category()) {
        case QChar::Other_Control:
        case QChar::Other_Format:
        case QChar::Separator_Line:
        case QChar::Separator_Paragraph:
            display += QStringLiteral("\\u%1").arg(static_cast<unsigned>(ch.unicode()), 4, 16, QLatin1Char('0'));
            break;
        default:
            display += ch;
        }
    }
    if (input.size() > limit) {
        display += QStringLiteral("...");
    }
    return display.toStdString();
}

std::string attributableRuleName(const std::string& name)
{
    if (name.empty() || name.size() > ruleNameLimit) {
        return {};
    }
    return displayText(name, ruleNameLimit) == name ? name : std::string();
}

bool validRuleScope(const Prompt& prompt, Duration duration, RuleScope scope)
{
    switch (scope) {
    case RuleScope::ExactConnection: return true;
    case RuleScope::ReportedHost: return duration != Duration::Once && !prompt.host.empty();
    case RuleScope::Application:
    case RuleScope::ProtocolPort:
    case RuleScope::AnyDestination: return duration != Duration::Once;
    }
    return false;
}

bool isListPredicate(const protocol::Operator& predicate)
{
    constexpr std::array<std::string_view, 5> operands {
        "lists.domains", "lists.domains_regexp", "lists.ips", "lists.nets", "lists.hash.md5",
    };
    return predicate.type() == "lists" && std::ranges::find(operands, predicate.operand()) != operands.end();
}

bool isLocalListDirectory(const std::string& data)
{
    return data.size() <= executablePathLimit && data.starts_with('/') && !data.starts_with("//") &&
           data.find("://") == std::string::npos && data.find('\0') == std::string::npos;
}

struct PredicateText {
    std::string text;
    bool hasCaseSetting = false;
};

PredicateText describePredicate(const protocol::Operator& predicate, bool list)
{
    const auto& operand = predicate.operand();
    const auto& type = predicate.type();
    const auto& data = predicate.data();
    const bool comparison = type == "simple" || type == "regexp";
    if (type == "list") {
        return {"Condition group"};
    }
    if (operand == "process.command") {
        return {"process.command (value hidden)", comparison};
    }
    if (operand.starts_with("process.env.")) {
        return {"process.env (value hidden)", comparison};
    }
    if (list) {
        return {operand + " lists " + (isLocalListDirectory(data) ? displayText(data) : "(source hidden)"),
                operand == "lists.domains" || operand == "lists.domains_regexp"};
    }
    constexpr std::array<std::string_view, 13> textOperands {
        "process.id", "process.path", "process.parent.path", "user.id", "user.name", "source.ip",
        "source.port", "dest.ip", "dest.host", "dest.port", "protocol", "iface.in", "iface.out",
    };
    if (comparison && std::ranges::find(textOperands, operand) != textOperands.end()) {
        return {operand + " " + type + " " + displayText(data), true};
    }
    const bool network = type == "network" && (operand == "dest.network" || operand == "source.network");
    const bool hash = type == "simple" && (operand == "process.hash.md5" || operand == "process.hash.sha1");
    if (network || hash) {
        return {operand + " " + type + " " + displayText(data)};
    }
    if (operand == "true" && type == "simple") {
        return {"true simple"};
    }
    return {"Unsupported condition (value hidden)"};
}

struct RuleConditions {
    std::string summary;
    std::string details;
    int remaining = operatorScanLimit;
    int summarized = 0;
    bool usesList = false;
    bool omitted = false;
    std::vector<RuleListSource> listSources;
    bool listSourcesLimited = false;
};

void appendConditionLine(RuleConditions& report, int depth, std::string_view text)
{
    const size_t indent = static_cast<size_t>(depth + 1) * 2;
    if (report.omitted || report.details.size() + 1 + indent + text.size() + omittedConditions.size() > ruleDetailLimit) {
        report.omitted = true;
        return;
    }
    report.details += '\n';
    report.details.append(indent, ' ');
    report.details += text;
}

void reportCondition(const protocol::Operator& predicate, int depth, bool summarize, RuleConditions& report)
{
    --report.remaining;
    const bool list = isListPredicate(predicate);
    report.usesList |= list;
    if (list) {
        const auto& directory = predicate.data();
        if (directory.size() <= listDirectoryLimit && isLocalListDirectory(directory) &&
            displayText(directory, listDirectoryLimit) == directory) {
            report.listSources.push_back({directory, predicate.operand()});
        } else {
            report.listSourcesLimited = true;
        }
    }
    const bool group = predicate.type() == "list";
    if (summarize || !report.omitted) {
        auto presentation = describePredicate(predicate, list);
        if (summarize) {
            if (report.summarized++ != 0) {
                report.summary += " AND ";
            }
            report.summary += presentation.text;
        }
        if (presentation.hasCaseSetting) {
            presentation.text += predicate.sensitive() ? " (case-sensitive)" : " (case-insensitive)";
        }
        appendConditionLine(report, depth, presentation.text);
    }
    if (!group) {
        return;
    }
    if (predicate.list().empty()) {
        appendConditionLine(report, depth + 1, "No child conditions reported");
    }
    for (int index = 0; index < predicate.list_size(); ++index) {
        if (report.remaining == 0) {
            report.omitted = true;
            report.listSourcesLimited = true;
            return;
        }
        reportCondition(predicate.list(index), depth + 1, depth == 0 && index < 5, report);
    }
}

RuleRow describeRule(const protocol::Rule& rule, std::string state, bool requested = false)
{
    RuleConditions report;
    const std::string_view status = requested ? "Requested" : "Configured";
    report.details = status;
    report.details += rule.precedence() ? " priority is enabled\n" : " priority is disabled\n";
    report.details += status;
    report.details += rule.nolog() ? " logging is disabled\n" : " logging is enabled\n";
    report.details += requested ? "Requested conditions" : "Reported conditions";
    if (rule.has_operator_()) {
        const auto& match = rule.operator_();
        reportCondition(match, 0, match.type() != "list", report);
        if (match.type() == "list" && match.list_size() > report.summarized) {
            report.summary += " AND ...";
        }
    } else {
        appendConditionLine(report, 0, "No conditions reported");
    }
    if (report.omitted) {
        report.details += omittedConditions;
    }
    return {displayText(rule.name(), ruleNameLimit), displayText(rule.action(), 32), displayText(rule.duration(), 32),
            std::move(report.summary), std::move(state), nextRuleId++, report.usesList, std::move(report.details),
            std::move(report.listSources), report.listSourcesLimited,
            requested ? std::string() : attributableRuleName(rule.name()), {}, ruleSummary(rule)};
}

SystemFirewallRuleRow describeSystemFirewallRule(const protocol::FwRule& rule)
{
    return {displayText(rule.description()), displayText(rule.target(), 64), rule.enabled()};
}

SystemFirewallSnapshot describeSystemFirewall(const protocol::SysFirewall& firewall)
{
    const int groups = std::min(firewall.systemrules_size(), systemFirewallGroupLimit);
    SystemFirewallSnapshot snapshot {firewall.enabled(), {}, groups < firewall.systemrules_size()};
    int remainingRules = systemFirewallRuleLimit;
    const auto roomForChain = [&] {
        if (snapshot.chains.size() == systemFirewallChainLimit) {
            snapshot.truncated = true;
            return false;
        }
        return true;
    };
    const auto takeRules = [&](SystemFirewallChainRow& row, int count) {
        const int taken = std::min(count, remainingRules);
        remainingRules -= taken;
        row.rulesTruncated = taken < count;
        snapshot.truncated |= row.rulesTruncated;
        return taken;
    };

    for (int groupIndex = 0; groupIndex < groups; ++groupIndex) {
        const auto& group = firewall.systemrules(groupIndex);
        const auto& legacy = group.rule();
        if (group.has_rule() && (!legacy.table().empty() || !legacy.chain().empty() ||
                                 !legacy.description().empty() || !legacy.target().empty())) {
            if (!roomForChain()) {
                return snapshot;
            }
            SystemFirewallChainRow row {{}, displayText(legacy.table(), 128),
                                        displayText(legacy.chain(), 128), {}, {}, true, {}};
            if (takeRules(row, 1) != 0) {
                row.rules.push_back(describeSystemFirewallRule(legacy));
            }
            snapshot.chains.push_back(std::move(row));
        }
        for (const auto& chain : group.chains()) {
            if (!roomForChain()) {
                return snapshot;
            }
            SystemFirewallChainRow row {displayText(chain.family(), 64), displayText(chain.table(), 128),
                                        displayText(chain.name(), 128), displayText(chain.hook(), 64),
                                        displayText(chain.policy(), 64), false, {}};
            const int count = takeRules(row, chain.rules_size());
            row.rules.reserve(count);
            for (int index = 0; index < count; ++index) {
                row.rules.push_back(describeSystemFirewallRule(chain.rules(index)));
            }
            snapshot.chains.push_back(std::move(row));
        }
    }
    return snapshot;
}

void addPredicate(protocol::Operator* list, const char* operand, const std::string& value, bool sensitive = true)
{
    auto* match = list->add_list();
    match->set_type("simple");
    match->set_operand(operand);
    match->set_data(value);
    match->set_sensitive(sensitive);
}

std::string describeAlert(const protocol::Alert& alert)
{
    if (alert.has_text()) {
        return displayText(alert.text(), 1024);
    }
    if (alert.has_conn()) {
        return "Connection to " + displayText(alert.conn().dst_ip(), 64) + ":" +
               std::to_string(alert.conn().dst_port());
    }
    if (alert.has_proc()) {
        return "Process " + displayText(alert.proc().path());
    }
    if (alert.has_rule()) {
        return "Application rule " + displayText(alert.rule().name());
    }
    return alert.has_fwrule() ? "System firewall rule" : "Daemon alert";
}

bool isIpAddress(const std::string& address)
{
    if (address.size() >= INET6_ADDRSTRLEN || address.find('\0') != std::string::npos) {
        return false;
    }
    in_addr ipv4 {};
    in6_addr ipv6 {};
    return inet_pton(AF_INET, address.c_str(), &ipv4) == 1 || inet_pton(AF_INET6, address.c_str(), &ipv6) == 1;
}

bool validRequest(const protocol::Connection& connection)
{
    const auto& path = connection.process_path();
    return path.starts_with('/') && path.size() <= executablePathLimit && isPrintableAscii(path) &&
           (connection.protocol() == "tcp" || connection.protocol() == "udp") &&
           connection.dst_port() != 0 && connection.dst_port() <= 65535 &&
           connection.process_id() != 0 && isIpAddress(connection.dst_ip());
}

bool matchesRequestedRule(const protocol::Rule& reported, const protocol::Rule& requested, DaemonVersion version)
{
    auto expected = requested;
    // OpenSnitch assigns its own creation timestamp when it loads the reply.
    expected.set_created(reported.created());
    if (version == DaemonVersion::Ubuntu15 && expected.operator_().type() == "list") {
        // Compare the decoded predicates independently of JSON layout.
        expected.mutable_operator_()->set_data(reported.operator_().data());
    }
    return expected.SerializeAsString() == reported.SerializeAsString();
}

// OpenSnitch replaces the entire rule. Only round-trip complete, inspectable
// conditions and lifetimes that cannot restart an expiration timer.
bool canToggle(const protocol::Rule& rule, DaemonVersion version)
{
    const auto& name = rule.name();
    if (name.empty() || name.size() > 250 || name.find('/') != std::string::npos ||
        !isPrintableAscii(name) || name == "." || name == ".." ||
        (rule.duration() != "always" && rule.duration() != "until restart") ||
        (rule.action() != "allow" && rule.action() != "deny" && rule.action() != "reject")) {
        return false;
    }
    const auto simple = [](const protocol::Operator& op) {
        constexpr std::array<std::string_view, 6> operands {
            "process.path", "user.id", "protocol", "dest.ip", "dest.host", "dest.port",
        };
        return op.type() == "simple" && op.list().empty() && !op.data().empty() &&
               op.data().size() <= 512 && isPrintableAscii(op.data()) &&
               std::ranges::find(operands, op.operand()) != operands.end();
    };
    const auto& op = rule.operator_();
    return simple(op) || (op.type() == "list" && op.operand() == "list" &&
                          (version == DaemonVersion::Ubuntu15 || op.data().empty()) &&
                          !op.list().empty() && op.list_size() <= 5 && std::ranges::all_of(op.list(), simple));
}

} // namespace

UiService::UiService(RuleRequests& ruleRequests, bool verifiedVersion, bool waitForStartupVersion,
                     DaemonVersion version)
    : ruleRequests_(ruleRequests), waitForStartupVersion_(waitForStartupVersion),
      version_(version),
      compatible_(verifiedVersion ? std::optional<bool>(true) : std::nullopt)
{
}

grpc::Status UiService::Subscribe(grpc::ServerContext* context, const protocol::ClientConfig* request,
                                  protocol::ClientConfig* reply)
{
    auto settings = std::make_shared<const DaemonSettings>(readSettings(request->config()));
    auto systemFirewall = request->has_systemfirewall()
        ? std::make_shared<const SystemFirewallSnapshot>(describeSystemFirewall(request->systemfirewall()))
        : nullptr;
    auto rules = std::make_shared<std::vector<RuleRow>>();
    const auto count = std::min(request->rules_size(), ruleLimit);
    rules->reserve(count);
    for (int i = 0; i < count; ++i) {
        const auto& rule = request->rules(i);
        rules->push_back(describeRule(rule, rule.enabled() ? "Enabled at connection" : "Disabled at connection"));
    }
    std::lock_guard lock(mutex_);
    if (compatible_ == false) {
        return {StatusCode::FAILED_PRECONDITION, "Unexpected OpenSnitch version"};
    }
    if (stopping_ || subscribed_ || context->IsCancelled()) {
        return {StatusCode::FAILED_PRECONDITION, "Subscription already opened or closed"};
    }

    std::vector<RuleRow> unresolved;
    const auto first = request->rules().begin();
    const auto last = std::next(first, count);
    for (const auto& pending : ruleRequests_) {
        const auto hasName = [&](const protocol::Rule& reported) { return reported.name() == pending.rule.name(); };
        const auto reported = std::find_if(first, last, hasName);
        if (reported != last && std::find_if(std::next(reported), last, hasName) == last &&
            matchesRequestedRule(*reported, pending.rule, version_)) {
            (*rules)[std::distance(first, reported)].state = confirmedRuleState;
            reportedRequestIds_.push_back(pending.row.id);
        } else {
            auto row = pending.row;
            row.state = request->rules_size() > count ? "Outcome unknown (inventory limited)" : "Outcome unknown";
            unresolved.push_back(std::move(row));
        }
    }

    std::ranges::sort(*rules, {}, &RuleRow::name);
    rulesTruncated_ = request->rules_size() > count || rules->size() + unresolved.size() > ruleLimit;
    if (!rulesTruncated_) {
        for (const auto& rule : request->rules()) {
            if (!canToggle(rule, version_)) {
                continue;
            }
            auto [row, end] = std::ranges::equal_range(*rules, rule.name(), {}, &RuleRow::name);
            if (end - row == 1) {
                row->controllableEnabled = rule.enabled();
                controllableRules_.emplace(row->id, rule);
            }
        }
    }
    if (rules->size() + unresolved.size() > ruleLimit) {
        std::stable_partition(rules->begin(), rules->end(), [](const RuleRow& row) {
            return row.state == confirmedRuleState;
        });
        rules->resize(ruleLimit - unresolved.size());
        std::ranges::sort(*rules, {}, &RuleRow::name);
    }
    rules->insert(rules->begin(), std::make_move_iterator(unresolved.begin()), std::make_move_iterator(unresolved.end()));
    subscribed_ = true;
    firewallRunning_ = request->isfirewallrunning();
    controls_.session = nextSessionId++;
    // Modern daemons report firewall status, not whether interception is paused.
    if (firewallRunning_ && version_ != DaemonVersion::Ubuntu15) {
        controls_.interception = Interception::Unknown;
    }
    settings_ = std::move(settings);
    systemFirewall_ = std::move(systemFirewall);
    rules_ = std::move(rules);
    // The daemon may not send Ping while idle. OpenSnitch applies a policy override only
    // when reply.config parses as JSON.
    reply->set_id(request->id());
    return Status::OK;
}

grpc::Status UiService::Ping(grpc::ServerContext*, const protocol::PingRequest* request,
                             protocol::PingReply* reply)
{
    const auto& stats = request->stats();
    bool compatible;
    uint64_t activityGeneration;
    {
        std::lock_guard lock(mutex_);
        compatible = compatible_.value_or(true) && stats.daemon_version() == wireVersion(version_);
        compatible_ = compatible;
        if (!compatible) {
            settings_.reset();
            systemFirewall_.reset();
            counters_.reset();
        } else if (!stopping_ && lastCounterPing_ != request->id()) {
            lastCounterPing_ = request->id();
            counters_ = DaemonCounters {
                stats.connections(), stats.accepted(), stats.dropped(), stats.ignored(),
                stats.dns_responses(), stats.rule_hits(), stats.rule_misses(), std::chrono::steady_clock::now(),
                stats.rules(), stats.uptime(),
            };
        }
        confirmReportedRequests();
        activityGeneration = activityGeneration_;
    }
    changed_.notify_all();
    if (!compatible) {
        return {StatusCode::FAILED_PRECONDITION, "Unexpected OpenSnitch version"};
    }

    auto activity = std::make_shared<std::vector<ActivityRow>>();
    const auto count = std::min(stats.events_size(), activityLimit);
    activity->reserve(activityLimit);
    for (int i = stats.events_size() - 1; i >= stats.events_size() - count; --i) {
        const auto& event = stats.events(i);
        if (event.has_connection()) {
            const auto& connection = event.connection();
            const auto& path = connection.process_path();
            // Group by the exact path even when presentation escapes or shortens it.
            const bool attributed = path.starts_with('/') && path.size() <= executablePathLimit &&
                                    path.find('\0') == std::string::npos;
            const auto pid = connection.process_id();
            activity->push_back({nextActivityId++, event.unixnano(),
                                 displayText(path, executablePathLimit),
                                 displayText(connection.dst_ip(), 64), displayText(connection.dst_host(), 255),
                                 displayText(connection.protocol(), 16), displayText(event.rule().action(), 32),
                                 connection.dst_port(), connection.user_id(), attributed ? path : std::string(), {},
                                 attributableRuleName(event.rule().name()),
                                 isIpAddress(connection.src_ip()) ? connection.src_ip() : std::string(),
                                 connection.src_port() <= 65535 ? connection.src_port() : 0,
                                 pid != std::numeric_limits<uint32_t>::max() ? pid : 0});
        }
    }
    reply->set_id(request->id());
    if (activity->empty()) {
        return Status::OK;
    }

    std::lock_guard lock(mutex_);
    if (stopping_ || compatible_ != true || lastPing_ == request->id()) {
        return Status::OK;
    }
    lastPing_ = request->id();
    // Discard a batch that was still being decoded when the user cleared activity.
    if (activityGeneration != activityGeneration_) {
        return Status::OK;
    }
    if (activity_) {
        const auto keep = std::min(activity_->size(), activityLimit - activity->size());
        activity->insert(activity->end(), activity_->begin(), std::next(activity_->begin(), keep));
    }
    std::ranges::stable_sort(*activity, std::greater<> {}, &ActivityRow::unixNano);
    activity_ = std::move(activity);
    return Status::OK;
}

grpc::Status UiService::Notifications(
    grpc::ServerContext* context,
    grpc::ServerReaderWriter<protocol::Notification, protocol::NotificationReply>* stream)
{
    return watchNotifications(context, [&](auto& reply) { return stream->Read(&reply); },
                              [&](const auto& command) { return stream->Write(command); });
}

bool UiService::requestControl(uint64_t session, std::optional<uint64_t> ruleId, bool enable)
{
    std::lock_guard lock(mutex_);
    if (!ready() || session != controls_.session || pendingControl_ || !prompts_.empty()) {
        return false;
    }
    protocol::Notification command;
    if (ruleId) {
        const auto rule = controllableRules_.find(*ruleId);
        if (rulesTruncated_ || rule == controllableRules_.end() || rule->second.enabled() == enable) {
            return false;
        }
        command.set_type(enable ? protocol::ENABLE_RULE : protocol::DISABLE_RULE);
        auto* replacement = command.add_rules();
        *replacement = rule->second;
        replacement->set_enabled(enable);
    } else {
        const auto state = controls_.interception;
        if (state == Interception::Unavailable || state == (enable ? Interception::Resumed : Interception::Paused)) {
            return false;
        }
        command.set_type(enable ? protocol::ENABLE_INTERCEPTION : protocol::DISABLE_INTERCEPTION);
    }
    command.set_id(nextCommandId++);
    pendingControl_ = PendingControl {std::move(command), ruleId, std::chrono::steady_clock::now()};
    controls_.busy = true;
    controls_.notice = "Waiting for OpenSnitch to acknowledge the change...";
    changed_.notify_all();
    return true;
}

void UiService::finishControl(bool success)
{
    const auto& pending = *pendingControl_;
    if (pending.ruleId) {
        auto updated = std::make_shared<std::vector<RuleRow>>(*rules_);
        auto row = std::ranges::find(*updated, *pending.ruleId, &RuleRow::id);
        if (row != updated->end()) {
            if (success) {
                const bool enabled = pending.command.type() == protocol::ENABLE_RULE;
                controllableRules_.at(row->id).set_enabled(enabled);
                row->controllableEnabled = enabled;
                row->state = enabled ? "Enabled | Acknowledged" : "Disabled | Acknowledged";
            } else {
                // A failed disk write can follow a successful in-memory change.
                row->state = "Change failed | State unknown";
                row->controllableEnabled.reset();
                controllableRules_.erase(row->id);
            }
            rules_ = std::move(updated);
        }
    } else if (success) {
        controls_.interception = pending.command.type() == protocol::ENABLE_INTERCEPTION
            ? Interception::Resumed : Interception::Paused;
    } else {
        controls_.interception = Interception::Unknown;
    }
    controls_.notice = success ? "OpenSnitch acknowledged the change."
                               : "OpenSnitch reported an error. Verify the current state before making more changes.";
    controls_.busy = false;
    pendingControl_.reset();
}

grpc::Status UiService::watchNotifications(grpc::ServerContext* context,
                                           const std::function<bool(protocol::NotificationReply&)>& read,
                                           const std::function<bool(const protocol::Notification&)>& write)
{
    {
        std::lock_guard lock(mutex_);
        if (!subscribed_ || streamStarted_ || stopping_) {
            return {StatusCode::FAILED_PRECONDITION, "Notification stream unavailable"};
        }
        streamStarted_ = true;
    }

    protocol::NotificationReply reply;
    if (!read(reply) || reply.id() != 0 || reply.code() != protocol::OK || !reply.data().empty()) {
        std::lock_guard lock(mutex_);
        settings_.reset();
        systemFirewall_.reset();
        counters_.reset();
        return {StatusCode::INVALID_ARGUMENT, "Expected the daemon's stream greeting"};
    }

    {
        std::lock_guard lock(mutex_);
        streamReady_ = true;
        confirmReportedRequests();
    }
    changed_.notify_all();

    // gRPC allows one reader and one writer. Never block the GUI or hold the
    // service mutex during a stream write. Commands cannot cross sessions.
    std::jthread writer([&] {
        std::unique_lock lock(mutex_);
        while (true) {
            changed_.wait(lock, [&] {
                return stopping_ || !streamReady_ || compatible_ == false ||
                       (pendingControl_ && !pendingControl_->sent);
            });
            if (!ready()) {
                return;
            }
            pendingControl_->sent = true;
            const auto command = pendingControl_->command;
            lock.unlock();
            if (!write(command)) {
                context->TryCancel();
                return;
            }
            lock.lock();
        }
    });

    Status status;
    while (read(reply)) {
        std::lock_guard lock(mutex_);
        if (!pendingControl_ || !pendingControl_->sent || reply.id() != pendingControl_->command.id() ||
            (reply.code() != protocol::OK && reply.code() != protocol::ERROR) ||
            (reply.code() == protocol::OK && !reply.data().empty())) {
            status = {StatusCode::INVALID_ARGUMENT, "Unexpected notification reply"};
            break;
        }
        finishControl(reply.code() == protocol::OK);
    }
    {
        std::lock_guard lock(mutex_);
        streamReady_ = false;
        settings_.reset();
        systemFirewall_.reset();
        counters_.reset();
    }
    changed_.notify_all();
    return status;
}

grpc::Status UiService::AskRule(grpc::ServerContext* context, const protocol::Connection* request,
                                protocol::Rule* reply)
{
    if (!validRequest(*request)) {
        return {StatusCode::INVALID_ARGUMENT, "Unsupported connection details"};
    }
    const auto host = validReportedHost(request->dst_host()) ? request->dst_host() : std::string();
    std::unique_lock lock(mutex_);
    if (prompts_.size() >= promptLimit) {
        return {StatusCode::RESOURCE_EXHAUSTED, "Too many pending connection decisions"};
    }
    // Each RPC owns its list entry, including while waiting for startup verification.
    // Other requests can finish out of order without invalidating this iterator.
    const auto pending = prompts_.insert(prompts_.end(), {
        {nextPromptId++, request->process_path(), request->protocol(), request->dst_ip(), request->dst_port(),
         request->user_id(), context->deadline(), host}, std::nullopt});
    if (waitForStartupVersion_ && !ready() && compatible_ != false && !stopping_) {
        const auto limit = std::min(context->deadline(), std::chrono::system_clock::now() + 3s);
        while (!ready() && compatible_ != false && !stopping_ && !context->IsCancelled() &&
               std::chrono::system_clock::now() < limit) {
            changed_.wait_for(lock, 25ms);
        }
    }
    if (!ready() || !firewallRunning_) {
        prompts_.erase(pending);
        return {StatusCode::FAILED_PRECONDITION, "Daemon session is not ready"};
    }

    const auto live = [&] {
        return ready() && !context->IsCancelled() &&
               std::chrono::system_clock::now() < context->deadline();
    };
    while (!pending->decision && live()) {
        changed_.wait_for(lock, 25ms);
    }
    const auto selected = pending->decision;
    prompts_.erase(pending);
    if (!live() || !selected) {
        return {StatusCode::CANCELLED, "Connection request is no longer active"};
    }
    const auto& decision = *selected;
    lock.unlock();

    reply->set_created(QDateTime::currentSecsSinceEpoch());
    reply->set_name("shoof-" + QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString());
    reply->set_enabled(true);
    reply->set_action(decision.decision == Decision::Allow ? "allow" : "deny");
    reply->set_duration(ruleDuration(decision.duration));
    auto* match = reply->mutable_operator_();
    if (decision.duration != Duration::Once) {
        match->set_type("list");
        match->set_operand("list");
        addPredicate(match, "process.path", request->process_path());
        addPredicate(match, "user.id", std::to_string(request->user_id()));
        if (decision.scope != RuleScope::Application) {
            addPredicate(match, "protocol", request->protocol());
        }
        switch (decision.scope) {
        case RuleScope::ExactConnection:
            addPredicate(match, "dest.ip", request->dst_ip());
            addPredicate(match, "dest.port", std::to_string(request->dst_port()));
            break;
        case RuleScope::ReportedHost:
            addPredicate(match, "dest.host", host, false);
            addPredicate(match, "dest.port", std::to_string(request->dst_port()));
            break;
        case RuleScope::ProtocolPort:
            addPredicate(match, "dest.port", std::to_string(request->dst_port()));
            break;
        case RuleScope::Application:
        case RuleScope::AnyDestination:
            break;
        }

        if (decision.duration != Duration::Permanent) {
            return Status::OK;
        }
        auto row = describeRule(*reply, "Requested; awaiting daemon report", true);
        std::lock_guard update(mutex_);
        auto rules = std::make_shared<std::vector<RuleRow>>(*rules_);
        if (ruleRequests_.size() == ruleRequestLimit) {
            const auto expired = ruleRequests_.back().row.id;
            std::erase_if(*rules, [expired](const RuleRow& previous) { return previous.id == expired; });
            ruleRequests_.pop_back();
        }
        ruleRequests_.insert(ruleRequests_.begin(), {*reply, row});
        if (rules->size() == ruleLimit) {
            const auto ordinary = std::find_if(rules->rbegin(), rules->rend(), [](const RuleRow& previous) {
                return previous.state != confirmedRuleState;
            });
            rules->erase(std::next(ordinary).base());
            rulesTruncated_ = true;
        }
        rules->insert(rules->begin(), std::move(row));
        rules_ = std::move(rules);
    } else {
        match->set_type("simple");
        match->set_operand("process.path");
        match->set_data(request->process_path());
        match->set_sensitive(true);
    }
    return Status::OK;
}

grpc::Status UiService::PostAlert(grpc::ServerContext*, const protocol::Alert* request,
                                 protocol::MsgResponse* reply)
{
    if (request->action() == protocol::Alert::SHOW_ALERT) {
        std::string severity;
        switch (request->type()) {
        case protocol::Alert::ERROR: severity = "Error"; break;
        case protocol::Alert::WARNING: severity = "Warning"; break;
        case protocol::Alert::INFO: severity = "Info"; break;
        default: severity = "Alert"; break;
        }
        auto row = AlertRow {nextAlertId++, std::move(severity), describeAlert(*request)};
        std::lock_guard lock(mutex_);
        if (!stopping_ && compatible_ != false) {
            auto alerts = alerts_ ? std::make_shared<std::vector<AlertRow>>(*alerts_)
                                  : std::make_shared<std::vector<AlertRow>>();
            if (alerts->size() == alertLimit) {
                alerts->pop_back();
            }
            alerts->insert(alerts->begin(), std::move(row));
            alerts_ = std::move(alerts);
        }
    }
    reply->set_id(request->id());
    return Status::OK;
}

bool UiService::ready() const
{
    return compatible_.value_or(false) && subscribed_ && streamReady_ && !stopping_;
}

void UiService::confirmReportedRequests()
{
    if (!ready() || reportedRequestIds_.empty()) {
        return;
    }
    std::erase_if(ruleRequests_, [this](const RuleRequest& pending) {
        return std::ranges::find(reportedRequestIds_, pending.row.id) != reportedRequestIds_.end();
    });
    reportedRequestIds_.clear();
}

UiService::State UiService::state()
{
    std::lock_guard lock(mutex_);
    const bool live = ready();
    auto controls = live ? controls_ : ControlState {};
    if (live && pendingControl_ && std::chrono::steady_clock::now() - pendingControl_->started > 10s) {
        controls.notice = "No reply from OpenSnitch. The outcome is unknown. Waiting for acknowledgment.";
    }
    std::vector<Prompt> prompts;
    if (live && firewallRunning_) {
        const auto now = std::chrono::system_clock::now();
        for (const auto& pending : prompts_) {
            if (!pending.decision && pending.prompt.deadline > now) {
                prompts.push_back(pending.prompt);
            }
        }
    }
    return {subscribed_, firewallRunning_, live, compatible_ == false,
            prompts.empty() ? std::nullopt : std::optional(prompts.front()), live ? activity_ : nullptr,
            live ? alerts_ : nullptr, live ? rules_ : nullptr, rulesTruncated_,
            live ? settings_ : nullptr, live ? systemFirewall_ : nullptr, live ? counters_ : std::nullopt,
            subscribed_ && streamReady_ && !compatible_.has_value() && !stopping_, std::move(controls),
            std::move(prompts)};
}

void UiService::acceptVerifiedVersion()
{
    std::lock_guard lock(mutex_);
    if (!compatible_.has_value() && !stopping_) {
        compatible_ = true;
        confirmReportedRequests();
        changed_.notify_all();
    }
}

bool UiService::decide(uint64_t id, Decision decision, Duration duration, RuleScope scope)
{
    std::lock_guard lock(mutex_);
    const auto pending = std::ranges::find_if(prompts_, [id](const auto& p) { return p.prompt.id == id; });
    if (ready() && firewallRunning_ && pending != prompts_.end() && !pending->decision && ruleDuration(duration) &&
        pending->prompt.deadline > std::chrono::system_clock::now() &&
        (duration == Duration::Once || pending->prompt.uid != std::numeric_limits<uint32_t>::max()) &&
        validRuleScope(pending->prompt, duration, scope)) {
        pending->decision = Selection {decision, duration, scope};
        changed_.notify_all();
        return true;
    }
    return false;
}

void UiService::clearActivity()
{
    std::lock_guard lock(mutex_);
    ++activityGeneration_;
    activity_.reset();
}

void UiService::stop()
{
    std::lock_guard lock(mutex_);
    stopping_ = true;
    settings_.reset();
    systemFirewall_.reset();
    counters_.reset();
    changed_.notify_all();
}
