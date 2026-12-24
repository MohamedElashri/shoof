#include "legacy_ui_service.h"
#include "ui_service.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>

namespace {

using grpc::Status;
using grpc::StatusCode;

void copyConnection(const shoof_legacy::Connection& source, protocol::Connection& result)
{
    result.set_protocol(source.protocol());
    result.set_src_ip(source.src_ip());
    result.set_src_port(source.src_port());
    result.set_dst_ip(source.dst_ip());
    result.set_dst_host(source.dst_host());
    result.set_dst_port(source.dst_port());
    result.set_user_id(source.user_id());
    result.set_process_id(source.process_id());
    result.set_process_path(source.process_path());
}

void readPredicates(const std::string& data, protocol::Operator& result)
{
    if (data.size() > 16 * 1024) {
        return;
    }
    const auto list = QJsonDocument::fromJson(QByteArray::fromStdString(data)).array();
    if (list.size() > 64) {
        return;
    }
    for (const auto& entry : list) {
        const auto predicate = entry.toObject();
        const auto type = predicate.value("type");
        const auto operand = predicate.value("operand");
        const auto value = predicate.value("data");
        const auto sensitive = predicate.value("sensitive");
        const auto expectedFields = sensitive.isUndefined() ? 3 : 4;
        if (predicate.size() != expectedFields || !type.isString() || !operand.isString() ||
            !value.isString() || (!sensitive.isUndefined() && !sensitive.isBool()) || type.toString() == "list") {
            result.clear_list();
            return;
        }
        auto* condition = result.add_list();
        condition->set_type(type.toString().toStdString());
        condition->set_operand(operand.toString().toStdString());
        condition->set_data(value.toString().toStdString());
        condition->set_sensitive(sensitive.toBool());
    }
}

void copyRule(const shoof_legacy::Rule& source, protocol::Rule& result)
{
    result.set_name(source.name());
    result.set_enabled(source.enabled());
    result.set_precedence(source.precedence());
    result.set_action(source.action());
    result.set_duration(source.duration());
    if (source.has_operator_()) {
        const auto& original = source.operator_();
        auto* match = result.mutable_operator_();
        match->set_type(original.type());
        match->set_operand(original.operand());
        match->set_sensitive(original.sensitive());
        match->set_data(original.data());
        if (original.type() == "list") {
            readPredicates(original.data(), *match);
        }
    }
}

Status copyDecision(const protocol::Rule& source, shoof_legacy::Rule& result)
{
    result.set_name(source.name());
    result.set_enabled(source.enabled());
    result.set_precedence(source.precedence());
    result.set_action(source.action());
    result.set_duration(source.duration());
    const auto& original = source.operator_();
    auto* match = result.mutable_operator_();
    match->set_type(original.type());
    match->set_operand(original.operand());
    match->set_sensitive(original.sensitive());
    if (original.type() == "list") {
        // The stock 1.5 daemon loads compound conditions from Operator.data as JSON.
        // An empty list would match every connection in that daemon.
        if (original.list().empty()) {
            return {StatusCode::INTERNAL, "Cannot send an empty compound rule"};
        }
        // A toggle uses the original inventory JSON, including omitted defaults.
        // New prompt decisions have only the structured list below.
        if (!original.data().empty()) {
            match->set_data(original.data());
            return Status::OK;
        }
        QJsonArray predicates;
        for (const auto& condition : original.list()) {
            if (condition.type() != "simple" || !condition.list().empty()) {
                return {StatusCode::INTERNAL, "Cannot send an unsupported compound condition"};
            }
            predicates.append(QJsonObject {
                {"type", QString::fromStdString(condition.type())},
                {"operand", QString::fromStdString(condition.operand())},
                {"data", QString::fromStdString(condition.data())},
                {"sensitive", condition.sensitive()},
            });
        }
        match->set_data(QJsonDocument(predicates).toJson(QJsonDocument::Compact).toStdString());
    } else {
        match->set_data(original.data());
    }
    return Status::OK;
}

} // namespace

LegacyUiService::LegacyUiService(UiService& service) : service_(service) {}

Status LegacyUiService::Subscribe(grpc::ServerContext* context, const shoof_legacy::ClientConfig* request,
                                 shoof_legacy::ClientConfig* reply)
{
    protocol::ClientConfig modern;
    modern.set_id(request->id());
    modern.set_isfirewallrunning(request->isfirewallrunning());
    modern.set_config(request->config());
    const auto count = std::min(request->rules_size(), UiService::ruleLimit);
    for (int i = 0; i < count; ++i) {
        copyRule(request->rules(i), *modern.add_rules());
    }
    if (request->rules_size() > count) {
        modern.add_rules(); // Preserve the truncation signal without converting the unused rows.
    }
    protocol::ClientConfig response;
    const auto status = service_.Subscribe(context, &modern, &response);
    reply->set_id(response.id());
    return status;
}

Status LegacyUiService::Ping(grpc::ServerContext* context, const shoof_legacy::PingRequest* request,
                             shoof_legacy::PingReply* reply)
{
    protocol::PingRequest modern;
    modern.set_id(request->id());
    const auto& reported = request->stats();
    auto* stats = modern.mutable_stats();
    stats->set_daemon_version(reported.daemon_version());
    stats->set_rules(reported.rules());
    stats->set_uptime(reported.uptime());
    stats->set_dns_responses(reported.dns_responses());
    stats->set_connections(reported.connections());
    stats->set_ignored(reported.ignored());
    stats->set_accepted(reported.accepted());
    stats->set_dropped(reported.dropped());
    stats->set_rule_hits(reported.rule_hits());
    stats->set_rule_misses(reported.rule_misses());
    for (int i = std::max(0, reported.events_size() - activityLimit); i < reported.events_size(); ++i) {
        const auto& event = reported.events(i);
        auto* activity = stats->add_events();
        activity->set_unixnano(event.unixnano());
        if (event.has_connection()) {
            copyConnection(event.connection(), *activity->mutable_connection());
        }
        if (event.has_rule()) {
            activity->mutable_rule()->set_name(event.rule().name());
            activity->mutable_rule()->set_action(event.rule().action());
        }
    }
    protocol::PingReply response;
    const auto status = service_.Ping(context, &modern, &response);
    reply->set_id(response.id());
    return status;
}

Status LegacyUiService::Notifications(
    grpc::ServerContext* context,
    grpc::ServerReaderWriter<shoof_legacy::Notification, shoof_legacy::NotificationReply>* stream)
{
    return service_.watchNotifications(context, [&](protocol::NotificationReply& reply) {
        shoof_legacy::NotificationReply original;
        if (!stream->Read(&original)) {
            return false;
        }
        reply.set_id(original.id());
        reply.set_code(static_cast<protocol::NotificationReplyCode>(original.code()));
        reply.set_data(original.data());
        return true;
    }, [&](const protocol::Notification& command) {
        // Legacy actions 1 and 2 load/unload the entire firewall. Never forward
        // a modern interception action by numeric value.
        if ((command.type() != protocol::ENABLE_RULE && command.type() != protocol::DISABLE_RULE) ||
            command.rules_size() != 1) {
            return false;
        }
        shoof_legacy::Notification legacy;
        legacy.set_id(command.id());
        legacy.set_type(command.type() == protocol::ENABLE_RULE ? shoof_legacy::ENABLE_RULE
                                                                 : shoof_legacy::DISABLE_RULE);
        return copyDecision(command.rules(0), *legacy.add_rules()).ok() && stream->Write(legacy);
    });
}

Status LegacyUiService::AskRule(grpc::ServerContext* context, const shoof_legacy::Connection* request,
                                shoof_legacy::Rule* reply)
{
    protocol::Connection modern;
    copyConnection(*request, modern);
    protocol::Rule response;
    const auto status = service_.AskRule(context, &modern, &response);
    return status.ok() ? copyDecision(response, *reply) : status;
}
