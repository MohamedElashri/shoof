#include "legacy_ui_service.h"
#include "ui_service.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QScopeGuard>
#include <QString>
#include <grpcpp/server_builder.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <future>
#include <limits>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>

namespace {

using namespace std::chrono_literals;

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

bool containsText(std::string_view text, std::string_view token)
{
    return text.find(token) != std::string_view::npos;
}

void requireSettings(const UiService::State& state, const DaemonSettings& expected)
{
    require(state.ready && state.settings &&
                state.settings->defaultAction == expected.defaultAction &&
                state.settings->firewallBackend == expected.firewallBackend &&
                state.settings->processMonitor == expected.processMonitor &&
                state.settings->interceptUnknown == expected.interceptUnknown,
            "The live settings snapshot differs from the allowlisted file values");
}

grpc::Status ask(protocol::UI::Stub& stub, protocol::Rule& rule,
                 std::chrono::milliseconds timeout = 3s, uint32_t uid = 1000, std::string host = {},
                 grpc::ClientContext* client = nullptr)
{
    protocol::Connection request;
    request.set_process_path("/usr/bin/example");
    request.set_process_id(12);
    request.set_user_id(uid);
    request.set_protocol("tcp");
    request.set_dst_ip("192.0.2.2");
    request.set_dst_host(std::move(host));
    request.set_dst_port(8080);
    grpc::ClientContext local;
    auto& context = client ? *client : local;
    context.set_deadline(std::chrono::system_clock::now() + timeout);
    return stub.AskRule(&context, request, &rule);
}

std::vector<Prompt> waitForPrompts(UiService& service, size_t count)
{
    const auto until = std::chrono::steady_clock::now() + 2s;
    do {
        const auto state = service.state();
        if (state.prompts.size() == count) {
            require(count ? state.prompt && state.prompt->id == state.prompts.front().id : !state.prompt,
                    "The default prompt must follow the first live request");
            return state.prompts;
        }
        std::this_thread::sleep_for(1ms);
    } while (std::chrono::steady_clock::now() < until);
    throw std::runtime_error("Unexpected number of pending requests");
}

Prompt waitForPrompt(UiService& service)
{
    return waitForPrompts(service, 1).front();
}

void exerciseTemporaryRules(UiService& service, protocol::UI::Stub& stub, const protocol::Operator& exactMatch)
{
    const auto inventory = service.state().rules;
    const std::array choices {
        std::pair{Duration::FiveMinutes, "5m"},
        std::pair{Duration::OneHour, "1h"},
        std::pair{Duration::UntilRestart, "until restart"},
    };
    for (const auto& [duration, wireDuration] : choices) {
        protocol::Rule reply;
        auto result = std::async(std::launch::async, [&] { return ask(stub, reply); });
        const auto prompt = waitForPrompt(service);
        const auto action = duration == Duration::OneHour ? Decision::Deny : Decision::Allow;
        service.decide(prompt.id, action, duration);
        require(result.get().ok() && reply.duration() == wireDuration &&
                    reply.action() == (action == Decision::Allow ? "allow" : "deny") &&
                    reply.enabled() && !reply.precedence(),
                "A temporary decision did not use the requested action and lifetime");
        require(reply.operator_().SerializeAsString() == exactMatch.SerializeAsString(),
                "A temporary rule changed the exact connection match");
    }

    protocol::Rule unknownUser;
    auto result = std::async(std::launch::async, [&] {
        return ask(stub, unknownUser, 3s, std::numeric_limits<uint32_t>::max());
    });
    const auto prompt = waitForPrompt(service);
    for (const auto& choice : choices) {
        service.decide(prompt.id, Decision::Allow, choice.first);
        require(service.state().prompt.has_value(), "An unknown UID was allowed a reusable rule");
    }
    service.decide(prompt.id, Decision::Allow, Duration::FiveMinutes, RuleScope::AnyDestination);
    require(service.state().prompt.has_value(), "An unknown UID was allowed a broader rule");
    service.decide(prompt.id, Decision::Deny, Duration::Once);
    require(result.get().ok() && unknownUser.duration() == "once" && unknownUser.action() == "deny",
            "An unknown UID could not use a one-time decision");
    require(service.state().rules == inventory, "A temporary decision changed the permanent request inventory");
}

void exerciseRuleScopes(UiService& service, protocol::UI::Stub& stub, const protocol::Operator& exactMatch)
{
    const auto inventory = service.state().rules;
    const std::array choices {
        std::pair{RuleScope::ReportedHost, "api.Example.test"},
        std::pair{RuleScope::ReportedHost, "internal"},
        std::pair{RuleScope::AnyDestination, "api.Example.test"},
        std::pair{RuleScope::ProtocolPort, "api.Example.test"},
        std::pair{RuleScope::Application, "api.Example.test"},
    };
    for (const auto& [scope, host] : choices) {
        protocol::Rule reply;
        auto result = std::async(std::launch::async, [&] { return ask(stub, reply, 3s, 1000, host); });
        const auto prompt = waitForPrompt(service);
        require(prompt.host == host, "A valid observed hostname was not offered as a rule scope");
        service.decide(prompt.id, Decision::Allow, Duration::Once, scope);
        require(service.state().prompt.has_value(), "A one-time decision accepted a wider scope");
        service.decide(prompt.id, Decision::Deny, Duration::FiveMinutes, scope);
        require(result.get().ok() && reply.duration() == "5m" && reply.action() == "deny",
                "A broader timed decision did not use the requested action and lifetime");

        auto expected = exactMatch;
        if (scope == RuleScope::ReportedHost) {
            auto* destination = expected.mutable_list(3);
            destination->set_operand("dest.host");
            destination->set_data(host);
            destination->set_sensitive(false);
        } else if (scope == RuleScope::ProtocolPort) {
            expected.mutable_list()->DeleteSubrange(3, 1);
        } else if (scope == RuleScope::Application) {
            expected.mutable_list()->DeleteSubrange(2, 3);
        } else {
            expected.mutable_list()->DeleteSubrange(3, 2);
        }
        require(reply.operator_().SerializeAsString() == expected.SerializeAsString(),
                "A broader rule used a different scope than the one the user selected");
    }

    for (const auto* invalid : {"", "192.0.2.2", "2001:db8::1", "*.example.test", "api\n.example.test",
                                "api..example.test", "api.example.test."}) {
        protocol::Rule reply;
        auto result = std::async(std::launch::async, [&] { return ask(stub, reply, 3s, 1000, invalid); });
        const auto prompt = waitForPrompt(service);
        require(prompt.host.empty(), "An invalid hostname was offered as a rule scope");
        require(!service.decide(prompt.id, Decision::Allow, Duration::FiveMinutes, RuleScope::ReportedHost),
                "A rejected hostname selection should not dismiss the prompt");
        require(service.state().prompt.has_value(), "An invalid hostname was accepted as a rule scope");
        require(service.decide(prompt.id, Decision::Deny, Duration::FiveMinutes),
                "A valid exact selection did not release its prompt");
        require(result.get().ok() && reply.operator_().SerializeAsString() == exactMatch.SerializeAsString(),
                "Unavailable host scope changed a subsequent exact rule");
    }
    require(service.state().rules == inventory, "A temporary scope decision changed permanent requests");
}

void exerciseConcurrentPrompts(UiService& service, protocol::UI::Stub& stub, uint64_t first,
                               const protocol::PingRequest& ping)
{
    protocol::Rule duplicate, cancelled, other, overloaded;
    auto same = std::async(std::launch::async, [&] { return ask(stub, duplicate); });
    const auto second = waitForPrompts(service, 2).back().id;
    grpc::ClientContext client;
    auto cancel = std::async(std::launch::async, [&] { return ask(stub, cancelled, 3s, 1001, {}, &client); });
    const auto third = waitForPrompts(service, 3).back().id;
    auto last = std::async(std::launch::async, [&] { return ask(stub, other, 3s, 1002, "other.test"); });
    const auto full = waitForPrompts(service, 4);
    require(first != second && full[0].id == first && full[1].id == second && full[2].id == third &&
                full[2].uid == 1001 && full[3].uid == 1002 && full[3].host == "other.test",
            "Concurrent requests were merged or reordered");
    require(ask(stub, overloaded).error_code() == grpc::StatusCode::RESOURCE_EXHAUSTED &&
                overloaded.action().empty(), "The fifth pending request must fail without a decision");
    grpc::ClientContext duringPrompt;
    duringPrompt.set_deadline(std::chrono::system_clock::now() + 1s);
    protocol::PingReply whilePending;
    require(stub.Ping(&duringPrompt, ping, &whilePending).ok() && whilePending.id() == ping.id(),
            "Heartbeat did not complete with four pending requests");

    client.TryCancel();
    require(cancel.get().error_code() == grpc::StatusCode::CANCELLED && cancelled.action().empty(),
            "A cancelled request received a decision");
    const auto remaining = waitForPrompts(service, 3);
    require(remaining[0].id == first && remaining[1].id == second && remaining[2].id == full[3].id,
            "Cancellation disturbed the other requests");
    service.decide(third, Decision::Allow, Duration::Permanent);
    service.decide(full[3].id, Decision::Deny, Duration::UntilRestart, RuleScope::ReportedHost);
    require(last.get().ok() && other.action() == "deny" && other.duration() == "until restart" &&
                other.operator_().list_size() == 5 && other.operator_().list(1).data() == "1002" &&
                other.operator_().list(3).data() == "other.test",
            "An out-of-order decision used a different request's conditions");
    service.decide(second, Decision::Allow, Duration::Once);
    service.decide(second, Decision::Deny, Duration::Permanent);
    require(same.get().ok() && duplicate.action() == "allow" && duplicate.duration() == "once" &&
                waitForPrompt(service).id == first && !service.requestControl(service.state().controls.session, {}, false),
            "A duplicate decision changed the original request or released its control guard");
}

void exercise(UiService& service, protocol::UI::Stub& stub, std::array<uint64_t, 3>& ruleIds,
              uint64_t& abandonedId)
{
    protocol::ClientConfig config;
    config.set_id(17);
    config.set_version("kernel version");
    config.set_isfirewallrunning(true);
    config.set_config(R"({"DefaultAction":"allow","Firewall":"nftables","ProcMonitorMethod":"ebpf",)"
                      R"("InterceptUnknown":false,"Server":{"Address":"/synthetic/path"}})");
    auto* commandRule = config.add_rules();
    commandRule->set_name("duplicate");
    commandRule->mutable_operator_()->set_type("simple");
    commandRule->mutable_operator_()->set_operand("process.command");
    commandRule->mutable_operator_()->set_data("synthetic argument");
    auto* listRule = config.add_rules();
    listRule->set_name("duplicate");
    listRule->mutable_operator_()->set_type("lists");
    listRule->mutable_operator_()->set_operand("lists.ips");
    protocol::ClientConfig subscribed;
    grpc::ClientContext subscription;
    require(stub.Subscribe(&subscription, config, &subscribed).ok(), "Subscribe failed");
    require(subscribed.id() == 17 && subscribed.config().empty(), "Subscribe changed daemon configuration");
    require(!service.state().settings, "Subscribe exposed settings before readiness");

    grpc::ClientContext streamContext;
    auto stream = stub.Notifications(&streamContext);
    protocol::NotificationReply hello;
    require(stream->Write(hello), "Stream greeting failed");
    require(!service.state().settings, "Settings were exposed without a matching daemon version");
    protocol::Rule early;
    require(ask(stub, early).error_code() == grpc::StatusCode::FAILED_PRECONDITION,
            "Decision allowed before identifying daemon version");

    protocol::PingRequest ping;
    ping.set_id(21);
    auto* stats = ping.mutable_stats();
    stats->set_daemon_version("1.8.0");
    auto* event = stats->add_events();
    event->mutable_connection()->set_process_path("/usr/bin/example");
    event->mutable_connection()->add_process_args("synthetic argument");
    event->mutable_connection()->set_dst_host("demo\nlabel");
    event->mutable_connection()->set_src_ip("2001:db8::1");
    event->mutable_connection()->set_src_port(46000);
    event->mutable_connection()->set_process_id(50);
    event->mutable_rule()->set_action("allow");
    event->mutable_rule()->set_name("duplicate");
    for (int attempt = 0; attempt < 2; ++attempt) {
        grpc::ClientContext heartbeat;
        protocol::PingReply pong;
        require(stub.Ping(&heartbeat, ping, &pong).ok() && pong.id() == 21, "Ping ID was not echoed");
    }

    protocol::Rule permanent;
    auto result = std::async(std::launch::async, [&] { return ask(stub, permanent); });
    const auto prompt = waitForPrompt(service);
    require(!service.requestControl(service.state().controls.session, {}, false),
            "A global pause overlapped a pending connection decision");
    const auto reportedRules = service.state().rules;
    require(reportedRules && reportedRules->size() == 2 && reportedRules->front().name == "duplicate" &&
                reportedRules->back().name == "duplicate" && reportedRules->front().id != 0 &&
                reportedRules->back().id != 0 && reportedRules->front().id != reportedRules->back().id &&
                reportedRules->front().lookupName == "duplicate" && reportedRules->back().lookupName == "duplicate",
            "Duplicate reported rule names did not receive distinct identities");
    require(std::ranges::count_if(*reportedRules, [](const auto& row) { return row.usesList; }) == 1 &&
                std::ranges::any_of(*reportedRules, [](const auto& row) {
                    return !row.usesList && row.match == "process.command (value hidden)";
                }), "Rule classification changed a command predicate's redaction");
    exerciseConcurrentPrompts(service, stub, prompt.id, ping);
    service.decide(prompt.id + 1, Decision::Allow, Duration::Permanent);
    require(service.state().prompt.has_value(), "A stale prompt ID resolved the active request");
    service.decide(prompt.id, Decision::Deny, Duration::Permanent);
    require(result.get().ok(), "Valid permanent decision failed");

    require(permanent.duration() == "always" && permanent.action() == "deny" && permanent.enabled() &&
                !permanent.precedence(), "Permanent action or duration was changed");
    const auto& match = permanent.operator_();
    const std::array<std::pair<std::string_view, std::string_view>, 5> predicates {{
        {"process.path", "/usr/bin/example"}, {"user.id", "1000"}, {"protocol", "tcp"},
        {"dest.ip", "192.0.2.2"}, {"dest.port", "8080"}
    }};
    require(match.type() == "list" && match.list_size() == 5, "Rule is missing exact predicates");
    for (int i = 0; i < match.list_size(); ++i) {
        const auto& predicate = match.list(i);
        require(predicate.type() == "simple" && predicate.sensitive() &&
                    predicate.operand() == predicates[i].first && predicate.data() == predicates[i].second,
                "The daemon rule predicate differs from the accepted scope");
    }

    const auto status = service.state();
    requireSettings(status, {"allow", "nftables", "ebpf", false});
    require(status.activity && status.activity->size() == 1, "Duplicate activity was retained");
    require(status.activity->front().executableKey == "/usr/bin/example", "The executable identity was lost");
    require(status.activity->front().ruleName == "duplicate", "The event's reported rule identity was lost");
    require(status.activity->front().sourceAddress == "2001:db8::1" &&
                status.activity->front().sourcePort == 46000 && status.activity->front().processId == 50,
            "The event's reported source endpoint or process ID was lost");
    require(status.activity->front().host == "demo\\u000alabel", "Unsafe activity text reached the view");
    require(status.rules && status.rules->size() == 3 &&
                status.rules->front().state == "Requested; awaiting daemon report",
            "A sent request was presented as a verified rule");
    const auto& pending = status.rules->front();
    require(pending.summary == "example to 192.0.2.2 over TCP port 8080 (UID 1000)",
            "The readable rule match lost an exact condition");
    require(containsText(pending.details, "Requested conditions") && !containsText(pending.details, "Reported conditions") &&
                containsText(pending.details, "process.path simple /usr/bin/example (case-sensitive)"),
            "The locally requested rule was displayed as a reported condition");
    require(!pending.usesList && pending.lookupName.empty() && pending.id != 0 && pending.id != reportedRules->front().id &&
                pending.id != reportedRules->back().id && (*status.rules)[1].id == reportedRules->front().id &&
                (*status.rules)[2].id == reportedRules->back().id,
            "Appending a pending rule reused or changed a reported rule identity");
    ruleIds = {pending.id, reportedRules->front().id, reportedRules->back().id};
    exerciseTemporaryRules(service, stub, match);
    exerciseRuleScopes(service, stub, match);

    protocol::Rule survivor, expired;
    auto waiting = std::async(std::launch::async, [&] { return ask(stub, survivor); });
    const auto survivorId = waitForPrompt(service).id;
    auto expiring = std::async(std::launch::async, [&] { return ask(stub, expired, 200ms); });
    const auto expiredId = waitForPrompts(service, 2).back().id;
    const auto expiry = expiring.get().error_code();
    require((expiry == grpc::StatusCode::DEADLINE_EXCEEDED || expiry == grpc::StatusCode::CANCELLED) &&
                expired.action().empty(), "An expired request produced a decision");
    service.decide(expiredId, Decision::Allow, Duration::Permanent);
    require(waitForPrompt(service).id == survivorId, "A timeout or late decision affected another pending request");
    service.decide(survivorId, Decision::Deny, Duration::Once);
    require(waiting.get().ok() && survivor.action() == "deny" && !service.state().prompt &&
                service.state().prompts.empty(), "An expired prompt was left pending");

    protocol::Alert alert;
    alert.set_id(73);
    alert.set_type(protocol::Alert::WARNING);
    alert.set_action(protocol::Alert::SHOW_ALERT);
    alert.set_text("demo\nwarning");
    grpc::ClientContext alertContext;
    protocol::MsgResponse receipt;
    require(stub.PostAlert(&alertContext, alert, &receipt).ok() && receipt.id() == 73,
            "Alert ID was not echoed");
    const auto firstAlert = service.state().alerts;
    require(firstAlert && firstAlert->size() == 1 && firstAlert->front().message == "demo\\u000awarning",
            "Alert content was not available as safe text");
    grpc::ClientContext repeatAlert;
    require(stub.PostAlert(&repeatAlert, alert, &receipt).ok() && receipt.id() == 73,
            "The repeated alert ID was not echoed");
    const auto shown = service.state().alerts;
    require(shown && shown->size() == 2 && shown->front().id != firstAlert->front().id &&
                shown->back().id == firstAlert->front().id,
            "Identical daemon alerts did not retain distinct local identities");

    service.clearActivity();
    const auto cleared = service.state();
    require(!cleared.activity && cleared.ready && cleared.rules == status.rules && cleared.alerts == shown &&
                cleared.settings == status.settings,
            "Clearing recent activity changed unrelated session state or retained activity");
    grpc::ClientContext replay;
    protocol::PingReply replayAck;
    require(stub.Ping(&replay, ping, &replayAck).ok() && replayAck.id() == 21 && !service.state().activity,
            "A repeated report restored cleared activity");

    ping.set_id(22);
    event->mutable_connection()->set_dst_host("new.example");
    grpc::ClientContext fresh;
    protocol::PingReply freshAck;
    require(stub.Ping(&fresh, ping, &freshAck).ok() && freshAck.id() == 22,
            "A new activity report was rejected after clearing");
    const auto nextActivity = service.state().activity;
    require(nextActivity && nextActivity->size() == 1 && nextActivity->front().host == "new.example",
            "The activity view did not restart from the new report");

    protocol::Rule abandoned;
    auto abandonedResult = std::async(std::launch::async, [&] { return ask(stub, abandoned); });
    abandonedId = waitForPrompt(service).id;
    protocol::Rule concurrent;
    auto concurrentResult = std::async(std::launch::async, [&] { return ask(stub, concurrent); });
    waitForPrompts(service, 2);
    streamContext.TryCancel();
    stream->Finish();
    require(abandonedResult.get().error_code() == grpc::StatusCode::CANCELLED && abandoned.action().empty(),
            "The closed session resolved a pending request");
    require(concurrentResult.get().error_code() == grpc::StatusCode::CANCELLED &&
                concurrent.action().empty() && service.state().prompts.empty(),
            "A second request outlived its notification stream");
    const auto disconnectBy = std::chrono::steady_clock::now() + 1s;
    while (service.state().settings && std::chrono::steady_clock::now() < disconnectBy) {
        std::this_thread::sleep_for(1ms);
    }
    require(!service.state().settings, "Settings outlived the cancelled notification stream");
    require(!service.state().counters, "Counters outlived the cancelled notification stream");
    require(!service.state().alerts, "Alerts outlived the cancelled notification stream");
    grpc::ClientContext lateAlert;
    require(stub.PostAlert(&lateAlert, alert, &receipt).ok() && receipt.id() == 73 && !service.state().alerts,
            "An alert after disconnect reappeared outside the verified session");
}

void exerciseRuleReadback(UiService& service, protocol::UI::Stub& stub, const protocol::ClientConfig& config,
                          std::string_view expectedState, uint64_t abandonedId = 0,
                          std::string_view retainedConfirmation = {})
{
    protocol::ClientConfig reply;
    grpc::ClientContext subscribe;
    require(stub.Subscribe(&subscribe, config, &reply).ok() && !service.state().rules,
            "Subscription failed or exposed unverified inventory");
    grpc::ClientContext streamContext;
    auto stream = stub.Notifications(&streamContext);
    const auto closeStream = qScopeGuard([&] {
        streamContext.TryCancel();
        stream->Finish();
    });
    require(stream->Write(protocol::NotificationReply()), "Replacement stream greeting failed");

    protocol::PingRequest ping;
    ping.mutable_stats()->set_daemon_version("1.8.0");
    protocol::PingReply pong;
    grpc::ClientContext heartbeat;
    require(stub.Ping(&heartbeat, ping, &pong).ok(), "Replacement version check failed");
    const auto until = std::chrono::steady_clock::now() + 2s;
    while (!service.state().ready && std::chrono::steady_clock::now() < until) {
        std::this_thread::sleep_for(1ms);
    }
    const auto state = service.state();
    require(state.ready && state.rules && !state.rules->empty() && state.rules->front().state == expectedState,
            "The request was not reconciled against the verified inventory");
    if (!retainedConfirmation.empty()) {
        const auto hasConfirmation = [&](const UiService::State& current) {
            return current.rulesTruncated && current.rules && current.rules->size() == 1000 &&
                    std::ranges::any_of(*current.rules, [&](const RuleRow& row) {
                        return row.name == retainedConfirmation && row.state == "Enabled | Confirmed in inventory";
                    });
        };
        require(hasConfirmation(state), "The full inventory dropped a confirmed permanent request");
        protocol::Rule decision;
        auto result = std::async(std::launch::async, [&] { return ask(stub, decision); });
        const auto pending = waitForPrompt(service);
        service.decide(pending.id, Decision::Allow, Duration::Permanent);
        require(result.get().ok() && decision.duration() == "always" && hasConfirmation(service.state()),
                "A new permanent request displaced a confirmed rule in the full inventory");
    }
    if (abandonedId == 0) {
        return;
    }

    protocol::Rule decision;
    auto result = std::async(std::launch::async, [&] { return ask(stub, decision); });
    const auto pending = waitForPrompt(service);
    require(pending.id != abandonedId, "A replacement session reused the old prompt ID");
    service.decide(abandonedId, Decision::Deny, Duration::Permanent);
    require(service.state().prompt.has_value(), "A stale decision resolved the replacement prompt");

    const std::string path = "/" + std::string(4095, 'x');
    for (int event = 0; event < activityLimit; ++event) {
        ping.mutable_stats()->add_events()->mutable_connection()->set_process_path(event == 0 ? path + "tail" : path);
    }
    for (int id = 1; id <= 3; ++id) {
        ping.set_id(id);
        grpc::ClientContext batch;
        batch.set_deadline(std::chrono::system_clock::now() + 1s);
        const auto started = std::chrono::steady_clock::now();
        const auto status = stub.Ping(&batch, ping, &pong);
        if (!status.ok()) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - started).count();
            throw std::runtime_error("Activity heartbeat " + std::to_string(id) + " failed after " +
                                     std::to_string(elapsed) + " ms with gRPC status " +
                                     std::to_string(status.error_code()) + ": " + status.error_message());
        }
        require(pong.id() == id, "A full activity report returned the wrong heartbeat ID during a prompt");
    }
    const auto activity = service.state().activity;
    require(activity && std::ranges::any_of(*activity, [&](const ActivityRow& row) {
                return row.executable == path && row.executableKey == path;
            }) && std::ranges::any_of(*activity, [&](const ActivityRow& row) {
                return row.executable == path + "..." && row.executableKey.empty();
            }), "Printable paths did not preserve the exact display and attribution limits");
    service.decide(pending.id, Decision::Allow, Duration::Once);
    require(result.get().ok() && decision.action() == "allow" && decision.duration() == "once",
            "The replacement prompt did not resolve with its own decision");
}

void exerciseRuleLists(UiService& service, protocol::UI::Stub& stub, const std::array<uint64_t, 3>& previousIds)
{
    protocol::ClientConfig config;
    const auto addRule = [&](const char* name, const char* type, const char* operand,
                             bool precedence = false, bool nolog = false) {
        auto* rule = config.add_rules();
        rule->set_name(name);
        rule->set_precedence(precedence);
        rule->set_nolog(nolog);
        auto* match = rule->mutable_operator_();
        match->set_type(type);
        match->set_operand(operand);
        return match;
    };
    auto* domainList = addRule("duplicate", "lists", "lists.domains");
    domainList->set_data("/var/lib/ExampleSources");
    domainList->set_sensitive(true);
    addRule("regex", "lists", "lists.domains_regexp")->set_data("/var/lib/DomainPatterns");
    addRule("ips", "lists", "lists.ips")->set_sensitive(true);
    addRule("nets", "lists", "lists.nets");
    addRule("hash", "lists", "lists.hash.md5");
    addRule("unknown-operand", "lists", "lists.domains.other")->set_data("SyntheticUnsupportedData");
    addRule("wrong-type", "simple", "lists.domains")->set_data("SyntheticWrongTypeData");
    addRule("remote-source", "lists", "lists.domains")->set_data("/https://example.test/private-source");
    addRule("long-source", "lists", "lists.ips")->set_data("/" + std::string(512, 'x'));
    addRule("escaped-source", "lists", "lists.ips")->set_data("/lists/\nsource");
    auto* hidden = addRule("hidden-child", "simple", "process.path")->add_list();
    hidden->set_type("lists");
    hidden->set_operand("lists.domains");
    auto* group = addRule("nested", "list", "list")->add_list();
    group->set_type("list");
    group->set_operand("list");
    auto* nested = group->add_list();
    nested->set_type("lists");
    nested->set_operand("lists.hash.md5");
    nested->set_data("/var/lib/LocalHashes");
    auto* nestedCommand = group->add_list();
    nestedCommand->set_type("simple");
    nestedCommand->set_operand("process.command");
    nestedCommand->set_data("SyntheticNestedCommandValue");
    auto* nestedEnvironment = group->add_list();
    nestedEnvironment->set_type("regexp");
    nestedEnvironment->set_operand("process.env.SyntheticEnvironmentName");
    nestedEnvironment->set_data("SyntheticNestedEnvironmentValue");
    addRule("environment", "simple", "process.env.SyntheticEnvironmentName")->set_data("SyntheticEnvironmentValue");

    auto* configured = addRule("configured", "simple", "process.path", true, true);
    configured->set_data("/usr/bin/Example\xE2\x80\xAE");
    configured->set_sensitive(true);
    addRule("case-insensitive", "regexp", "dest.host")->set_data("^NAME$");
    auto* reportedGroup = addRule("omitted-children", "list", "list")->add_list();
    reportedGroup->set_type("list");
    reportedGroup->set_operand("list");
    reportedGroup->set_data("SyntheticNestedGroupData");

    auto* longConditions = addRule("limited-text", "list", "list");
    for (int index = 0; index < 6; ++index) {
        auto* child = longConditions->add_list();
        child->set_type("simple");
        child->set_operand("process.path");
        child->set_data("/usr/bin/" + std::to_string(index) + "\xC3\xA9" + std::string(500, '\n'));
    }
    auto* afterLongText = longConditions->add_list();
    afterLongText->set_type("lists");
    afterLongText->set_operand("lists.ips");
    afterLongText->set_data("/var/lib/AfterLongText");

    auto* boundary = addRule("within-limit", "list", "list");
    auto* excess = addRule("past-limit", "list", "list");
    auto* excessGroup = excess->add_list();
    excessGroup->set_type("list");
    excessGroup->set_operand("list");
    for (int index = 0; index < 62; ++index) {
        boundary->add_list()->set_type("simple");
        excessGroup->add_list()->set_type("simple");
    }
    for (auto* parent : {boundary, excess}) {
        auto* child = parent->add_list();
        child->set_type("lists");
        child->set_operand("lists.nets");
        child->set_data("/var/lib/Networks");
    }

    protocol::ClientConfig reply;
    grpc::ClientContext subscription;
    require(stub.Subscribe(&subscription, config, &reply).ok() && reply.rules().empty(),
            "Classifying list rules changed the Subscribe reply");
    grpc::ClientContext streamContext;
    streamContext.set_deadline(std::chrono::system_clock::now() + 3s);
    auto stream = stub.Notifications(&streamContext);
    protocol::NotificationReply hello;
    require(stream->Write(hello), "Could not send the rules stream greeting");

    protocol::PingRequest ping;
    ping.mutable_stats()->set_daemon_version("1.8.0");
    grpc::ClientContext heartbeat;
    protocol::PingReply pong;
    require(stub.Ping(&heartbeat, ping, &pong).ok(), "The rules heartbeat failed");
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (!service.state().ready && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(1ms);
    }
    const auto state = service.state();
    require(state.ready && state.rules && state.rules->size() == static_cast<size_t>(config.rules_size()),
            "Expected all reported rule fixtures");

    const std::set<std::string_view> expectedListBacked {"duplicate", "regex", "ips", "nets", "hash",
        "nested", "within-limit", "remote-source", "long-source", "escaped-source", "limited-text"};
    std::set<uint64_t> identities(previousIds.begin(), previousIds.end());
    for (const auto& row : *state.rules) {
        require(row.usesList == expectedListBacked.contains(row.name),
                "A reported rule was incorrectly classified as list-backed or plain");
        require(row.id != 0 && identities.insert(row.id).second,
                "A reported rule reused an identity from this or an earlier session");
    }
    const auto find = [&](std::string_view name) -> const RuleRow& {
        const auto row = std::ranges::find(*state.rules, name, &RuleRow::name);
        require(row != state.rules->end(), "Expected a rule details fixture");
        return *row;
    };
    require(find("configured").details == "Configured priority is enabled\nConfigured logging is disabled\n"
                                         "Reported conditions\n  process.path simple /usr/bin/Example\\u202e (case-sensitive)" &&
                containsText(find("case-insensitive").details, "dest.host regexp ^NAME$ (case-insensitive)"),
            "Reported flags, case-sensitivity or plain text escaping were lost");
    require(find("duplicate").match == "lists.domains lists /var/lib/ExampleSources" &&
                find("remote-source").match == "lists.domains lists (source hidden)" &&
                !containsText(find("remote-source").details, "example.test"),
            "The rule exposed a URI or hid a searchable configured list directory");
    require(containsText(find("duplicate").details, "lists.domains lists /var/lib/ExampleSources (case-sensitive)") &&
                containsText(find("regex").details, "lists.domains_regexp lists /var/lib/DomainPatterns (case-insensitive)") &&
                !containsText(find("ips").details, "(case-"),
            "The rule details did not show the case setting for domain lists only");
    const auto& nestedDetails = find("nested").details;
    require(containsText(nestedDetails, "  Condition group\n    Condition group\n      lists.hash.md5 lists") &&
                containsText(nestedDetails, "\n      process.command (value hidden) (case-insensitive)"
                                            "\n      process.env (value hidden) (case-insensitive)") &&
                !containsText(nestedDetails, "Synthetic"), "Nested conditions lost their hierarchy or exposed a hidden value");
    const auto& emptyGroup = find("omitted-children").details;
    require(emptyGroup.ends_with("  Condition group\n    Condition group\n      No child conditions reported") &&
                !containsText(emptyGroup, "Synthetic"), "An unreported child group looked like an evaluated condition");
    require(find("environment").match == "process.env (value hidden)" &&
                !containsText(find("environment").details, "Synthetic") &&
                find("unknown-operand").match == "Unsupported condition (value hidden)" &&
                !containsText(find("unknown-operand").details, "lists.domains.other") &&
                !containsText(find("unknown-operand").details, "Synthetic") &&
                !containsText(find("wrong-type").details, "Synthetic"), "Rule text exposed an unsupported operand or hidden data");
    const auto& limited = find("limited-text").details;
    require(limited.size() <= 4096 && limited.ends_with("\n  Additional conditions omitted") &&
                containsText(limited, "/usr/bin/0\xC3\xA9\\u000a") && !containsText(limited, "/usr/bin/1") &&
                QString::fromStdString(limited).toStdString() == limited,
            "Rule detail text was truncated without preserving complete UTF-8 lines");
    require(find("past-limit").details.ends_with("\n  Additional conditions omitted") &&
                !containsText(find("past-limit").details, "lists.nets") && containsText(find("within-limit").details, "lists.nets"),
            "The rule details did not mark the shared operator scan limit");
    require(find("duplicate").listSources == std::vector<RuleListSource> {{"/var/lib/ExampleSources", "lists.domains"}} &&
                find("nested").listSources == std::vector<RuleListSource> {{"/var/lib/LocalHashes", "lists.hash.md5"}} &&
                find("within-limit").listSources == std::vector<RuleListSource> {{"/var/lib/Networks", "lists.nets"}} &&
                find("limited-text").listSources == std::vector<RuleListSource> {{"/var/lib/AfterLongText", "lists.ips"}},
            "The list inventory missed a reported source within the operator scan");
    for (const auto* name : {"remote-source", "long-source", "escaped-source", "past-limit"}) {
        require(find(name).listSources.empty() && find(name).listSourcesLimited,
                "The list inventory included an unsafe source or hid a display limit");
    }
    require(find("hidden-child").listSources.empty() && find("unknown-operand").listSources.empty(),
            "An unsupported operation produced a list source");
    require(stream->WritesDone() && stream->Finish().ok(), "Could not close the rules stream cleanly");
}

void exerciseSettings(UiService& service, protocol::UI::Stub& stub, const std::string& raw,
                      const DaemonSettings& expected, bool rejectVersion = false)
{
    protocol::ClientConfig config;
    config.set_id(17);
    config.set_config(raw);
    protocol::ClientConfig reply;
    grpc::ClientContext subscription;
    require(stub.Subscribe(&subscription, config, &reply).ok() && reply.id() == 17 && reply.config().empty(),
            "A settings snapshot changed the Subscribe reply");

    protocol::PingRequest ping;
    ping.mutable_stats()->set_daemon_version("1.8.0");
    grpc::ClientContext heartbeat;
    protocol::PingReply pong;
    require(stub.Ping(&heartbeat, ping, &pong).ok(), "The settings heartbeat failed");
    require(!service.state().settings, "Settings were exposed without a notification stream");

    grpc::ClientContext streamContext;
    streamContext.set_deadline(std::chrono::system_clock::now() + 3s);
    auto stream = stub.Notifications(&streamContext);
    protocol::NotificationReply hello;
    require(stream->Write(hello), "Could not send the settings stream greeting");
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (!service.state().ready && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(1ms);
    }
    const auto reported = service.state();
    requireSettings(reported, expected);

    if (rejectVersion) {
        require(reported.counters.has_value(), "Expected counters before testing an incompatible report");
        ping.mutable_stats()->set_daemon_version("1.5.8.1");
        grpc::ClientContext incompatibleHeartbeat;
        require(stub.Ping(&incompatibleHeartbeat, ping, &pong).error_code() == grpc::StatusCode::FAILED_PRECONDITION &&
                    !service.state().settings, "Settings outlived the compatible daemon version");
        require(!service.state().counters, "Counters outlived the compatible daemon version");
    }
    require(stream->WritesDone() && stream->Finish().ok(), "Could not close the settings stream cleanly");
    require(!service.state().settings, "Settings outlived their notification stream");
}

std::array<uint64_t, 9> counterValues(const DaemonCounters& counters)
{
    return {counters.connections, counters.accepted, counters.dropped, counters.ignored,
            counters.dnsResponses, counters.ruleHits, counters.ruleMisses, counters.ruleCount, counters.uptimeSeconds};
}

void exerciseCounters(UiService& service, protocol::UI::Stub& stub)
{
    protocol::ClientConfig config;
    protocol::ClientConfig subscribed;
    grpc::ClientContext subscription;
    require(stub.Subscribe(&subscription, config, &subscribed).ok(), "Could not subscribe for the counter test");
    require(!service.state().counters, "Subscribe populated counters without a Ping report");

    protocol::PingRequest ping;
    auto* stats = ping.mutable_stats();
    stats->set_daemon_version("1.8.0");
    constexpr auto maxCount = std::numeric_limits<uint64_t>::max();
    constexpr std::array<uint64_t, 9> firstValues {maxCount, maxCount - 1, maxCount - 2, 0,
                                                 maxCount - 4, maxCount - 5, maxCount - 6, 73, 12345};
    stats->set_connections(firstValues[0]);
    stats->set_accepted(firstValues[1]);
    stats->set_dropped(firstValues[2]);
    stats->set_ignored(firstValues[3]);
    stats->set_dns_responses(firstValues[4]);
    stats->set_rule_hits(firstValues[5]);
    stats->set_rule_misses(firstValues[6]);
    stats->set_rules(firstValues[7]);
    stats->set_uptime(firstValues[8]);
    const auto sendPing = [&] {
        grpc::ClientContext context;
        protocol::PingReply reply;
        require(stub.Ping(&context, ping, &reply).ok() && reply.id() == ping.id(), "Counter Ping was not echoed");
    };
    const auto firstSentAt = std::chrono::steady_clock::now();
    sendPing();
    const auto firstReceivedBy = std::chrono::steady_clock::now();
    require(!service.state().counters, "A compatible Ping exposed counters without the notification stream");

    grpc::ClientContext streamContext;
    streamContext.set_deadline(std::chrono::system_clock::now() + 3s);
    auto stream = stub.Notifications(&streamContext);
    protocol::NotificationReply hello;
    require(stream->Write(hello), "Could not send the counter stream greeting");
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (!service.state().ready && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(1ms);
    }
    const auto verified = service.state();
    require(verified.ready && !verified.activity && verified.counters &&
                counterValues(*verified.counters) == firstValues && verified.counters->receivedAt >= firstSentAt &&
                verified.counters->receivedAt <= firstReceivedBy,
            "An empty-event report lost exact uint64 counters, zero or its receipt time");

    std::this_thread::sleep_for(1ms);
    stats->set_connections(1);
    sendPing();
    const auto duplicate = service.state().counters;
    require(duplicate && counterValues(*duplicate) == firstValues && duplicate->receivedAt == verified.counters->receivedAt,
            "A repeated Ping ID changed counter data or receipt time");

    auto* unsafeEvent = stats->add_events();
    unsafeEvent->mutable_connection()->set_process_path("/usr/bin/example");
    unsafeEvent->mutable_rule()->set_name("example\nrule");
    unsafeEvent->mutable_connection()->set_src_ip("bad address");
    unsafeEvent->mutable_connection()->set_src_port(70000);
    unsafeEvent->mutable_connection()->set_process_id(std::numeric_limits<uint32_t>::max());
    sendPing();
    const auto laterActivity = service.state();
    require(laterActivity.activity && laterActivity.activity->size() == 1 && laterActivity.counters &&
                laterActivity.activity->front().ruleName.empty() &&
                laterActivity.activity->front().sourceAddress.empty() && laterActivity.activity->front().sourcePort == 0 &&
                laterActivity.activity->front().processId == 0 &&
                counterValues(*laterActivity.counters) == firstValues,
            "Counter de-duplication consumed an activity report with the same Ping ID");

    ping.set_id(1);
    stats->Clear();
    stats->set_daemon_version("1.8.0");
    stats->set_accepted(2);
    stats->set_dns_responses(1);
    sendPing();
    constexpr std::array<uint64_t, 9> lowerValues {0, 2, 0, 0, 1, 0, 0, 0, 0};
    const auto lowered = service.state().counters;
    require(lowered && counterValues(*lowered) == lowerValues && lowered->receivedAt > verified.counters->receivedAt,
            "A fresh report with lower daemon counters did not replace the snapshot");

    service.clearActivity();
    const auto cleared = service.state();
    require(!cleared.activity && cleared.counters && counterValues(*cleared.counters) == lowerValues &&
                cleared.counters->receivedAt == lowered->receivedAt,
            "Clearing activity changed the live daemon counters");
    require(stream->WritesDone() && stream->Finish().ok(), "Could not close the counter stream cleanly");
    require(!service.state().counters, "Counter data outlived its notification stream");
    ping.set_id(2);
    sendPing();
    require(!service.state().counters, "A report after disconnect was exposed outside the verified session");
}

template <typename Check>
void exerciseSystemFirewall(UiService& service, protocol::UI::Stub& stub,
                            const protocol::ClientConfig& config, Check check, bool rejectVersion = false)
{
    protocol::ClientConfig reply;
    grpc::ClientContext subscription;
    require(stub.Subscribe(&subscription, config, &reply).ok() && reply.id() == config.id() &&
                reply.config().empty() && !reply.has_systemfirewall(),
            "Reading the system firewall changed the Subscribe reply");
    require(!service.state().systemFirewall, "Subscribe exposed the system firewall without readiness");

    grpc::ClientContext streamContext;
    streamContext.set_deadline(std::chrono::system_clock::now() + 3s);
    auto stream = stub.Notifications(&streamContext);
    protocol::NotificationReply hello;
    require(stream->Write(hello), "Could not send the system firewall stream greeting");
    require(!service.state().systemFirewall, "System firewall data was exposed before verifying the version");

    protocol::PingRequest ping;
    ping.mutable_stats()->set_daemon_version("1.8.0");
    grpc::ClientContext heartbeat;
    protocol::PingReply pong;
    require(stub.Ping(&heartbeat, ping, &pong).ok(), "The system firewall heartbeat failed");
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (!service.state().ready && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(1ms);
    }
    const auto state = service.state();
    require(state.ready, "The system firewall test session did not become ready");
    check(state.systemFirewall);

    if (rejectVersion) {
        ping.mutable_stats()->set_daemon_version("1.5.8.1");
        grpc::ClientContext incompatibleHeartbeat;
        require(stub.Ping(&incompatibleHeartbeat, ping, &pong).error_code() == grpc::StatusCode::FAILED_PRECONDITION &&
                    !service.state().systemFirewall, "System firewall data outlived the compatible daemon version");
    }
    require(stream->WritesDone() && stream->Finish().ok(), "Could not close the system firewall stream cleanly");
    require(!service.state().systemFirewall, "System firewall data outlived its notification stream");
}

void exerciseSystemFirewallMixed(UiService& service, protocol::UI::Stub& stub)
{
    protocol::ClientConfig config;
    config.set_id(92);
    auto* firewall = config.mutable_systemfirewall();
    firewall->set_enabled(true);
    auto* mixed = firewall->add_systemrules();
    auto* legacy = mixed->mutable_rule();
    legacy->set_table("filter\nlegacy");
    legacy->set_chain("INPUT");
    legacy->set_description("Legacy\tentry");
    legacy->set_target("DROP");
    legacy->set_parameters("synthetic legacy parameter");
    auto* chain = mixed->add_chains();
    chain->set_family("inet");
    chain->set_table("opensnitch");
    chain->set_name("input\xE2\x80\xAE");
    chain->set_hook("input");
    chain->set_policy("accept");
    auto* first = chain->add_rules();
    first->set_description("First");
    first->set_position(99);
    first->set_enabled(true);
    first->set_target("ACCEPT\r");
    first->set_uuid("synthetic identifier");
    first->set_targetparameters("synthetic target parameter");
    first->add_expressions()->mutable_statement()->set_name("synthetic expression");
    auto* second = chain->add_rules();
    second->set_description(std::string(4096, 'x'));
    second->set_position(1);
    auto* wrapper = firewall->add_systemrules();
    wrapper->mutable_rule();
    wrapper->add_chains()->set_name("unpopulated chain");

    exerciseSystemFirewall(service, stub, config, [](const auto& snapshot) {
        require(snapshot && snapshot->enabled && !snapshot->truncated && snapshot->chains.size() == 3,
                "Mixed firewall entries, configured status or empty legacy wrapper projected incorrectly");
        const auto& legacyRow = snapshot->chains[0];
        require(legacyRow.legacy && legacyRow.family.empty() && legacyRow.hook.empty() && legacyRow.policy.empty() &&
                    legacyRow.table == "filter\\u000alegacy" && legacyRow.chain == "INPUT" &&
                    legacyRow.rules.size() == 1 && legacyRow.rules[0].description == "Legacy\\u0009entry" &&
                    legacyRow.rules[0].target == "DROP" && !legacyRow.rules[0].enabled,
                "Legacy firewall data was lost or exposed unsafe text");
        const auto& modernRow = snapshot->chains[1];
        require(!modernRow.legacy && modernRow.family == "inet" && modernRow.table == "opensnitch" &&
                    modernRow.chain == "input\\u202e" && modernRow.hook == "input" && modernRow.policy == "accept" &&
                    modernRow.rules.size() == 2 && modernRow.rules[0].description == "First" &&
                    modernRow.rules[0].target == "ACCEPT\\u000d" && modernRow.rules[0].enabled &&
                    modernRow.rules[1].description == std::string(512, 'x') + "..." &&
                    snapshot->chains[2].chain == "unpopulated chain" && snapshot->chains[2].rules.empty(),
                "Modern firewall data lost its input order, limits or safe text");
    }, true);
}

void exerciseVerifiedStartup(UiService& service, protocol::UI::Stub& stub)
{
    protocol::ClientConfig config;
    config.set_isfirewallrunning(true);
    grpc::ClientContext subscription;
    protocol::ClientConfig subscribed;
    require(stub.Subscribe(&subscription, config, &subscribed).ok() && subscribed.config().empty(),
            "Verified startup changed daemon configuration");
    require(!service.state().ready, "Version identity skipped the notification greeting");

    grpc::ClientContext streamContext;
    auto stream = stub.Notifications(&streamContext);
    const auto closeStream = qScopeGuard([&] {
        streamContext.TryCancel();
        stream->Finish();
    });
    require(stream->Write(protocol::NotificationReply()), "Could not greet the verified startup stream");
    const auto until = std::chrono::steady_clock::now() + 2s;
    while (!service.state().ready && std::chrono::steady_clock::now() < until) {
        std::this_thread::sleep_for(1ms);
    }
    require(service.state().ready && !service.state().counters, "Verified startup waited for a heartbeat");

    protocol::Rule reply;
    auto decision = std::async(std::launch::async, [&] { return ask(stub, reply); });
    const auto prompt = waitForPrompt(service);
    service.decide(prompt.id, Decision::Deny, Duration::Once);
    require(decision.get().ok() && reply.action() == "deny" && reply.duration() == "once",
            "The verified daemon could not receive its first decision before a heartbeat");

    protocol::Rule revoked;
    auto active = std::async(std::launch::async, [&] { return ask(stub, revoked); });
    const auto revokedId = waitForPrompt(service).id;
    protocol::PingRequest ping;
    ping.mutable_stats()->set_daemon_version("unexpected");
    grpc::ClientContext heartbeat;
    protocol::PingReply pong;
    require(stub.Ping(&heartbeat, ping, &pong).error_code() == grpc::StatusCode::FAILED_PRECONDITION &&
                service.state().incompatible && !service.state().ready &&
                ask(stub, reply).error_code() == grpc::StatusCode::FAILED_PRECONDITION,
            "A later heartbeat could not revoke an incompatible startup identity");
    service.decide(revokedId, Decision::Allow, Duration::Once);
    require(active.get().error_code() == grpc::StatusCode::CANCELLED && revoked.action().empty() &&
                service.state().prompts.empty(), "Version rejection did not revoke the pending request");
}

void exerciseDelayedStartupVerification(UiService& service, protocol::UI::Stub& stub)
{
    protocol::ClientConfig config;
    config.set_isfirewallrunning(true);
    grpc::ClientContext subscription;
    protocol::ClientConfig subscribed;
    require(stub.Subscribe(&subscription, config, &subscribed).ok(), "Could not start the delayed verification session");
    grpc::ClientContext streamContext;
    auto stream = stub.Notifications(&streamContext);
    const auto closeStream = qScopeGuard([&] {
        streamContext.TryCancel();
        stream->Finish();
    });
    require(stream->Write(protocol::NotificationReply()), "Could not greet the delayed verification stream");
    protocol::Rule reply, second;
    auto result = std::async(std::launch::async, [&] { return ask(stub, reply); });
    auto concurrent = std::async(std::launch::async, [&] { return ask(stub, second, 3s, 1001); });
    require(result.wait_for(50ms) == std::future_status::timeout &&
                concurrent.wait_for(0ms) == std::future_status::timeout &&
                !service.state().prompt && service.state().prompts.empty(),
            "The cold-start request fell back or prompted before verification");
    service.acceptVerifiedVersion();
    const auto prompts = waitForPrompts(service, 2);
    service.decide(prompts.front().id, Decision::Deny, Duration::Once);
    require(waitForPrompt(service).id == prompts.back().id, "The next startup request was lost");
    service.decide(prompts.back().id, Decision::Deny, Duration::Once);
    require(result.get().ok() && reply.action() == "deny" && concurrent.get().ok() && second.action() == "deny",
            "A stock startup request did not survive the verification window");

    protocol::Rule stopped;
    auto pending = std::async(std::launch::async, [&] { return ask(stub, stopped); });
    const auto id = waitForPrompt(service).id;
    service.stop();
    service.decide(id, Decision::Allow, Duration::Once);
    require(pending.get().error_code() == grpc::StatusCode::CANCELLED &&
                stopped.action().empty() && service.state().prompts.empty(),
            "A late decision survived service shutdown");
}

UiService::State waitForControl(UiService& service)
{
    const auto until = std::chrono::steady_clock::now() + 2s;
    do {
        const auto state = service.state();
        if (state.ready && !state.controls.busy) {
            return state;
        }
        std::this_thread::sleep_for(1ms);
    } while (std::chrono::steady_clock::now() < until);
    throw std::runtime_error("Expected a ready control stream");
}

void exerciseControls(UiService& service, protocol::UI::Stub& stub)
{
    protocol::ClientConfig config;
    config.set_isfirewallrunning(true);
    auto* sample = config.add_rules();
    sample->set_name("app");
    sample->set_created(123);
    sample->set_description("example");
    sample->set_action("allow");
    sample->set_duration("until restart");
    sample->set_precedence(true);
    sample->set_enabled(true);
    sample->set_nolog(true);
    auto* op = sample->mutable_operator_();
    op->set_type("simple");
    op->set_sensitive(true);
    op->set_operand("process.path");
    op->set_data("/usr/bin/example");
    for (const auto* name : {"duplicate", "duplicate", "malformed", "timer", "unsafe/path"}) {
        auto* rule = config.add_rules();
        *rule = *sample;
        rule->set_name(name);
    }
    config.mutable_rules(3)->mutable_operator_()->set_type("list");
    config.mutable_rules(4)->set_duration("5m");

    grpc::ClientContext subscribe;
    protocol::ClientConfig response;
    require(stub.Subscribe(&subscribe, config, &response).ok(), "Control subscription failed");
    grpc::ClientContext context;
    context.set_deadline(std::chrono::system_clock::now() + 3s);
    auto stream = stub.Notifications(&context);
    require(!service.requestControl(0, {}, false) && stream->Write(protocol::NotificationReply()),
            "Controls require a verified notification stream");
    const auto initial = waitForControl(service);
    const auto session = initial.controls.session;
    const auto id = initial.rules->front().id;
    require(session && initial.controls.interception == Interception::Unknown &&
                initial.rules->front().controllableEnabled == true &&
                !service.requestControl(session + 1, {}, false) && !service.requestControl(session, id, true),
            "Wrong initial interception state, stale session or duplicate request accepted");
    for (const auto& row : *initial.rules) {
        if (row.id != id) {
            require(!row.controllableEnabled && !service.requestControl(session, row.id, false),
                    "Unsafe, duplicate or expiring rule was editable");
        }
    }

    protocol::Notification command;
    protocol::NotificationReply reply;
    for (bool enable : {false, true}) {
        require(service.requestControl(session, {}, enable) && stream->Read(&command) &&
                    command.type() == (enable ? protocol::ENABLE_INTERCEPTION : protocol::DISABLE_INTERCEPTION) &&
                    command.rules().empty() && command.id() && command.id() != reply.id() &&
                    service.state().controls.busy && !service.requestControl(session, id, false),
                "Expected one interception request and no overlapping changes");
        reply.set_id(command.id());
        require(stream->Write(reply) && waitForControl(service).controls.interception ==
                    (enable ? Interception::Resumed : Interception::Paused) &&
                    !service.requestControl(session, {}, enable),
                "Interception acknowledgment did not guard against duplicate changes");
    }
    require(service.requestControl(session, id, false) && stream->Read(&command) &&
                command.type() == protocol::DISABLE_RULE && command.rules_size() == 1 &&
                service.state().rules == initial.rules, "Disabling a rule changed state before acknowledgment");
    auto expected = *sample;
    expected.set_enabled(false);
    require(command.rules(0).SerializeAsString() == expected.SerializeAsString(),
            "Toggling changed the full rule beyond its enabled flag");
    reply.set_id(command.id());
    require(stream->Write(reply) && waitForControl(service).rules->front().controllableEnabled == false,
            "Acknowledged disable was lost");
    require(service.requestControl(session, id, true) && stream->Read(&command) &&
                command.type() == protocol::ENABLE_RULE, "Expected an enable command");
    reply.set_id(command.id());
    reply.set_code(protocol::ERROR);
    reply.set_data("untrusted daemon message");
    require(stream->Write(reply), "Failed to send daemon error");
    const auto failed = waitForControl(service);
    require(!failed.rules->front().controllableEnabled &&
                !containsText(failed.controls.notice, "untrusted") && !service.requestControl(session, id, true),
            "Failed replacement was trusted or leaked raw error text");
    require(service.requestControl(session, {}, false) && stream->Read(&command), "Expected pause after rule error");
    reply.Clear();
    reply.set_id(command.id() + 1);
    require(stream->Write(reply) && stream->Finish().error_code() == grpc::StatusCode::INVALID_ARGUMENT &&
                !service.state().ready && !service.requestControl(session, {}, true),
            "A mismatched acknowledgment retained active controls");
}

void exerciseUbuntuDaemonProtocol()
{
    UiService::RuleRequests requests;
    UiService service(requests, true, false, DaemonVersion::Ubuntu15);
    LegacyUiService legacy(service);
    grpc::ServerBuilder builder;
    builder.RegisterService(&legacy);
    auto server = builder.BuildAndStart();
    require(server != nullptr, "Could not start the legacy RPC service");
    const auto shutdown = qScopeGuard([&] {
        service.stop();
        server->Shutdown(std::chrono::system_clock::now());
    });
    auto stub = shoof_legacy::UI::NewStub(server->InProcessChannel({}));
    require(std::string_view(shoof_legacy::UI::service_full_name()) == "protocol.UI",
            "The Ubuntu daemon RPC name changed");

    shoof_legacy::ClientConfig config;
    config.set_id(92);
    config.set_isfirewallrunning(true);
    auto* inventoryRule = config.add_rules();
    inventoryRule->set_name("existing-compound");
    inventoryRule->set_action("deny");
    inventoryRule->set_duration("always");
    inventoryRule->set_precedence(true);
    auto* existingMatch = inventoryRule->mutable_operator_();
    existingMatch->set_type("list");
    existingMatch->set_operand("list");
    existingMatch->set_data(
        R"([{"type":"simple","operand":"dest.port","data":"8080"}])");
    grpc::ClientContext subscription;
    shoof_legacy::ClientConfig subscribed;
    require(stub->Subscribe(&subscription, config, &subscribed).ok() &&
                subscribed.id() == 92 && subscribed.config().empty(),
            "Legacy subscription did not preserve the daemon configuration");
    require(!service.state().ready, "Legacy version proof skipped the notification greeting");

    grpc::ClientContext streamContext;
    streamContext.set_deadline(std::chrono::system_clock::now() + 4s);
    auto stream = stub->Notifications(&streamContext);
    const auto closeStream = qScopeGuard([&] {
        streamContext.TryCancel();
        stream->Finish();
    });
    require(stream->Write(shoof_legacy::NotificationReply()), "Could not greet the legacy stream");

    shoof_legacy::Connection connection;
    connection.set_process_path("/usr/bin/example");
    connection.set_process_id(12);
    connection.set_user_id(1000);
    connection.set_protocol("tcp");
    connection.set_dst_ip("192.0.2.2");
    connection.set_dst_port(8080);
    const auto askLegacy = [&](shoof_legacy::Rule& reply) {
        grpc::ClientContext context;
        context.set_deadline(std::chrono::system_clock::now() + 3s);
        return stub->AskRule(&context, connection, &reply);
    };
    const auto until = std::chrono::steady_clock::now() + 2s;
    while (!service.state().ready && std::chrono::steady_clock::now() < until) {
        std::this_thread::sleep_for(1ms);
    }
    require(service.state().ready, "Verified legacy startup waited for a heartbeat");
    const auto initial = service.state();
    const auto sessionId = initial.controls.session;
    const auto ruleId = initial.rules->front().id;
    require(initial.controls.interception == Interception::Unavailable &&
                !service.requestControl(sessionId, {}, false) && !service.requestControl(sessionId, {}, true),
            "Legacy firewall unload/load must never be used for application filtering");
    for (bool enable : {true, false}) {
        require(service.requestControl(sessionId, ruleId, enable), "Legacy toggle was refused");
        shoof_legacy::Notification command;
        require(stream->Read(&command) && command.id() &&
                    command.type() == (enable ? shoof_legacy::ENABLE_RULE : shoof_legacy::DISABLE_RULE) &&
                    command.rules_size() == 1, "Expected only an individual legacy rule action");
        const auto& rule = command.rules(0);
        require(rule.enabled() == enable && rule.name() == inventoryRule->name() && rule.precedence() &&
                    rule.duration() == "always" && rule.action() == "deny" &&
                    rule.operator_().SerializeAsString() == existingMatch->SerializeAsString(),
                "Legacy toggle lost rule conditions or flags");
        shoof_legacy::NotificationReply ack;
        ack.set_id(command.id());
        require(stream->Write(ack) && waitForControl(service).rules->front().controllableEnabled == enable,
                "The legacy toggle acknowledgment did not update the selected rule");
    }
    shoof_legacy::Rule once;
    auto result = std::async(std::launch::async, [&] { return askLegacy(once); });
    service.decide(waitForPrompt(service).id, Decision::Deny, Duration::Once);
    require(result.get().ok() && once.action() == "deny" && once.duration() == "once" &&
                once.operator_().operand() == "process.path",
            "Legacy daemon could not apply the first one-time decision");

    shoof_legacy::Rule timed;
    result = std::async(std::launch::async, [&] { return askLegacy(timed); });
    service.decide(waitForPrompt(service).id, Decision::Allow, Duration::FiveMinutes);
    require(result.get().ok() && timed.action() == "allow" && timed.duration() == "5m" &&
                timed.operator_().type() == "list" && timed.operator_().operand() == "list",
            "Legacy temporary rule missed its wire action, lifetime or operator");
    const auto conditions = QJsonDocument::fromJson(
        QByteArray::fromStdString(timed.operator_().data())).array();
    const std::array expected {
        std::pair{"process.path", "/usr/bin/example"}, std::pair{"user.id", "1000"},
        std::pair{"protocol", "tcp"}, std::pair{"dest.ip", "192.0.2.2"}, std::pair{"dest.port", "8080"},
    };
    require(conditions.size() == static_cast<qsizetype>(expected.size()),
            "Legacy rule lost one or more matching predicates");
    for (qsizetype i = 0; i < conditions.size(); ++i) {
        const auto condition = conditions[i].toObject();
        const auto& [operand, data] = expected[i];
        require(condition.value("type").toString() == "simple" && condition.value("sensitive").toBool() &&
                    condition.value("operand").toString() == operand && condition.value("data").toString() == data,
                "Legacy compound serialization altered a matching predicate");
    }
    require(containsText(service.state().rules->front().match, "dest.port"),
            "Legacy compound rules lost their visible conditions");

    connection.set_dst_host("api.example.org");
    for (const auto scope : {RuleScope::ExactConnection, RuleScope::ReportedHost, RuleScope::ProtocolPort,
                             RuleScope::AnyDestination, RuleScope::Application}) {
        shoof_legacy::Rule session;
        result = std::async(std::launch::async, [&] { return askLegacy(session); });
        service.decide(waitForPrompt(service).id, Decision::Allow, Duration::UntilRestart, scope);
        require(result.get().ok() && session.enabled() && session.action() == "allow" &&
                    session.duration() == "until restart" && session.operator_().type() == "list",
                "Ubuntu must receive an enabled rule until OpenSnitch restarts");
        auto expectedConditions = conditions;
        if (scope == RuleScope::ReportedHost) {
            expectedConditions[3] = QJsonObject {
                {"type", "simple"}, {"operand", "dest.host"}, {"data", "api.example.org"}, {"sensitive", false},
            };
        } else if (scope != RuleScope::ExactConnection) {
            expectedConditions.removeAt(3);
            if (scope != RuleScope::ProtocolPort) {
                expectedConditions.removeLast();
            }
            if (scope == RuleScope::Application) {
                expectedConditions.removeLast();
            }
        }
        require(QJsonDocument::fromJson(QByteArray::fromStdString(session.operator_().data())).array() ==
                    expectedConditions,
                "Ubuntu rule conditions differ from the selected scope");
    }

    shoof_legacy::PingRequest ping;
    ping.set_id(17);
    auto* stats = ping.mutable_stats();
    stats->set_daemon_version("1.5.8");
    stats->set_connections(1);
    auto* event = stats->add_events();
    *event->mutable_connection() = connection;
    *event->mutable_rule() = once;
    grpc::ClientContext heartbeat;
    shoof_legacy::PingReply pong;
    require(stub->Ping(&heartbeat, ping, &pong).ok() && pong.id() == 17,
            "The Ubuntu package's wire version was rejected");
    const auto state = service.state();
    require(state.activity && state.activity->size() == 1 && state.activity->front().action == "deny" &&
                state.activity->front().ruleName == once.name() && state.counters &&
                state.counters->connections == 1 && !state.systemFirewall,
            "Legacy activity or counters lost fields or invented a firewall snapshot");

    grpc::ClientContext incompatibleHeartbeat;
    stats->set_daemon_version("1.8.0");
    require(stub->Ping(&incompatibleHeartbeat, ping, &pong).error_code() == grpc::StatusCode::FAILED_PRECONDITION &&
                !service.state().ready && askLegacy(once).error_code() == grpc::StatusCode::FAILED_PRECONDITION,
            "A different daemon version retained the active legacy rule path");
}

template <typename Exercise>
void withService(Exercise run, UiService::RuleRequests& requests, bool verifiedVersion = false,
                 bool waitForStartupVersion = false, DaemonVersion version = DaemonVersion::Upstream18)
{
    UiService service(requests, verifiedVersion, waitForStartupVersion, version);
    grpc::ServerBuilder builder;
    grpc::ResourceQuota quota("opensnitch-test");
    quota.Resize(32 * 1024 * 1024).SetMaxThreads(8);
    builder.SetResourceQuota(quota);
    builder.SetSyncServerOption(grpc::ServerBuilder::SyncServerOption::MIN_POLLERS, 2);
    builder.SetSyncServerOption(grpc::ServerBuilder::SyncServerOption::MAX_POLLERS, 4);
    builder.RegisterService(&service);
    auto server = builder.BuildAndStart();
    require(server != nullptr, "Could not start the in-process UI service");
    const auto shutdown = qScopeGuard([&] {
        service.stop();
        server->Shutdown(std::chrono::system_clock::now());
        server->Wait();
    });
    auto stub = protocol::UI::NewStub(server->InProcessChannel(grpc::ChannelArguments {}));
    run(service, *stub);
}

template <typename Exercise>
void withService(Exercise run, bool verifiedVersion = false, bool waitForStartupVersion = false)
{
    UiService::RuleRequests requests;
    withService(std::move(run), requests, verifiedVersion, waitForStartupVersion);
}

} // namespace

int main()
{
    try {
        exerciseUbuntuDaemonProtocol();
        for (const auto version : {DaemonVersion::Upstream17, DaemonVersion::Upstream18}) {
            UiService::RuleRequests controls;
            withService(exerciseControls, controls, true, false, version);
        }
        UiService::RuleRequests upstream17Requests;
        withService([](auto& service, auto& stub) {
            protocol::PingRequest ping;
            ping.mutable_stats()->set_daemon_version("1.7.2");
            protocol::PingReply reply;
            grpc::ClientContext heartbeat;
            require(stub.Ping(&heartbeat, ping, &reply).ok() && !service.state().incompatible,
                    "The verified 1.7.2 heartbeat was rejected");
        }, upstream17Requests, true, false, DaemonVersion::Upstream17);
        std::array<uint64_t, 3> ruleIds {};
        uint64_t abandonedId = 0;
        UiService::RuleRequests requests;
        withService([&](auto& service, auto& stub) { exercise(service, stub, ruleIds, abandonedId); }, requests);
        require(requests.size() == 1, "The permanent request did not survive its session");
        protocol::ClientConfig inventory;
        inventory.set_isfirewallrunning(true);
        withService([&](auto& service, auto& stub) {
            exerciseRuleReadback(service, stub, inventory, "Outcome unknown", abandonedId);
        }, requests);
        require(requests.size() == 1, "An absent rule was incorrectly reconciled");
        *inventory.add_rules() = requests.front().rule;
        inventory.mutable_rules(0)->mutable_operator_()->mutable_list(4)->set_data("8081");
        withService([&](auto& service, auto& stub) {
            exerciseRuleReadback(service, stub, inventory, "Outcome unknown");
        }, requests);
        require(requests.size() == 1, "A same-name rule with different predicates was incorrectly reconciled");
        *inventory.mutable_rules(0) = requests.front().rule;
        inventory.mutable_rules(0)->set_created(requests.front().rule.created() + 1);
        auto fullInventory = inventory;
        auto mixedRequests = requests;
        auto& missing = mixedRequests.emplace_back(requests.front());
        missing.rule.set_name("shoof-missing");
        missing.row.name = missing.rule.name();
        ++missing.row.id;
        for (int i = 1; i < 1000; ++i) {
            auto* ordinary = fullInventory.add_rules();
            ordinary->set_name("ordinary-" + std::to_string(i));
            ordinary->set_enabled(true);
        }
        withService([&](auto& service, auto& stub) {
            exerciseRuleReadback(service, stub, fullInventory, "Outcome unknown", 0, requests.front().rule.name());
        }, mixedRequests);
        require(mixedRequests.size() == 2 && mixedRequests.back().rule.name() == "shoof-missing" &&
                    mixedRequests.front().rule.name() != requests.front().rule.name(),
                "The full inventory did not retain the missing and new requests");
        withService([&](auto& service, auto& stub) {
            exerciseRuleReadback(service, stub, inventory, "Enabled | Confirmed in inventory");
        }, requests);
        require(requests.empty(), "The matching daemon inventory did not reconcile the request");
        withService([&](auto& service, auto& stub) { exerciseRuleLists(service, stub, ruleIds); });
        withService(exerciseCounters);
        withService(exerciseVerifiedStartup, true);
        withService(exerciseDelayedStartupVerification, false, true);
        withService([](auto& service, auto& stub) {
            exerciseSettings(service, stub,
                R"({"DefaultAction":"deny","Firewall":"iptables","ProcMonitorMethod":"audit","InterceptUnknown":true})",
                {"deny", "iptables", "audit", true}, true);
        });
        withService([](auto& service, auto& stub) {
            exerciseSettings(service, stub, R"({"DefaultAction":"reject"})", {"reject", "", "", std::nullopt});
        });
        withService([](auto& service, auto& stub) {
            exerciseSettings(service, stub,
                R"({"DefaultAction":"deny","defaultAction":"allow","firewall":"nftables",)"
                R"("ProcMonitorMethod":"proc","InterceptUnknown":"false"})", {"", "", "proc", std::nullopt});
        });
        withService([](auto& service, auto& stub) {
            exerciseSettings(service, stub,
                R"({"DefaultAction":"ALLOW","Firewall":"/synthetic/path","ProcMonitorMethod":["ebpf"],)"
                R"("InterceptUnknown":true,"INTERCEPTUNKNOWN":false})", {});
        });
        withService([](auto& service, auto& stub) {
            exerciseSettings(service, stub, R"({"DefaultAction":"allow",)", {});
        });
        withService([](auto& service, auto& stub) {
            exerciseSettings(service, stub,
                R"({"DefaultAction":"allow","Padding":")" + std::string(64 * 1024, 'x') + R"("})", {});
        });
        withService(exerciseSystemFirewallMixed);
        withService([](auto& service, auto& stub) {
            exerciseSystemFirewall(service, stub, {}, [](const auto& firewall) {
                require(!firewall, "An omitted system firewall was shown as a reported inventory");
            });
        });
        withService([](auto& service, auto& stub) {
            protocol::ClientConfig config;
            config.mutable_systemfirewall();
            exerciseSystemFirewall(service, stub, config, [](const auto& firewall) {
                require(firewall && !firewall->enabled && !firewall->truncated && firewall->chains.empty(),
                        "An empty reported system firewall was treated as absent");
            });
        });
        withService([](auto& service, auto& stub) {
            protocol::ClientConfig config;
            auto* firewall = config.mutable_systemfirewall();
            for (int group = 0; group < 129; ++group) {
                auto* entry = firewall->add_systemrules();
                if (group >= 127) {
                    entry->add_chains()->set_name(std::to_string(group));
                }
            }
            exerciseSystemFirewall(service, stub, config, [](const auto& snapshot) {
                require(snapshot && snapshot->truncated && snapshot->chains.size() == 1 &&
                            snapshot->chains.front().chain == "127", "Firewall group cap did not retain the first groups");
            });
        });
        withService([](auto& service, auto& stub) {
            protocol::ClientConfig config;
            auto* firewall = config.mutable_systemfirewall()->add_systemrules();
            firewall->mutable_rule()->set_chain("legacy");
            for (int chain = 0; chain < 65; ++chain) {
                firewall->add_chains()->set_name(std::to_string(chain));
            }
            exerciseSystemFirewall(service, stub, config, [](const auto& snapshot) {
                require(snapshot && snapshot->truncated && snapshot->chains.size() == 64 &&
                            snapshot->chains.front().legacy && snapshot->chains.back().chain == "62",
                        "System firewall chain cap did not count the legacy row");
            });
        });
        withService([](auto& service, auto& stub) {
            protocol::ClientConfig config;
            auto* firewall = config.mutable_systemfirewall();
            auto* group = firewall->add_systemrules();
            group->mutable_rule()->set_target("legacy");
            auto* first = group->add_chains();
            for (int rule = 0; rule < 250; ++rule) {
                first->add_rules()->set_description(std::to_string(rule));
            }
            auto* second = group->add_chains();
            for (int rule = 0; rule < 8; ++rule) {
                second->add_rules()->set_description(std::to_string(rule));
            }
            firewall->add_systemrules()->mutable_rule()->set_chain("omitted legacy rule");
            exerciseSystemFirewall(service, stub, config, [](const auto& snapshot) {
                require(snapshot && snapshot->truncated && snapshot->chains.size() == 4 &&
                            snapshot->chains[0].rules.size() == 1 && snapshot->chains[1].rules.size() == 250 &&
                            !snapshot->chains[0].rulesTruncated && !snapshot->chains[1].rulesTruncated &&
                            snapshot->chains[2].rulesTruncated && snapshot->chains[2].rules.size() == 5 &&
                            snapshot->chains[2].rules.back().description == "4" && snapshot->chains[3].rulesTruncated &&
                            snapshot->chains[3].legacy && snapshot->chains[3].rules.empty(),
                        "System firewall rule cap did not count all chains and legacy rules");
            });
        });
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
    return 0;
}
