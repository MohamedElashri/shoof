#pragma once

#include "ip_literal.h"
#include "rule_scope.h"
#include "ui.pb.h"

#include <charconv>
#include <cstdint>
#include <string>

// Only describe complete groups of known predicates. Never infer scope from
// the rendered match text, which can be shortened or contain arbitrary data.
inline std::string ruleSummary(const protocol::Rule& rule)
{
    const auto& match = rule.operator_();
    std::string app, uid, transport, destination, port;
    const auto number = [](const std::string& value, unsigned low, unsigned high) {
        unsigned parsed = 0;
        const auto end = value.data() + value.size();
        const auto result = std::from_chars(value.data(), end, parsed);
        return result.ec == std::errc() && result.ptr == end && parsed >= low && parsed <= high;
    };
    const auto read = [&](const protocol::Operator& predicate) {
        const auto& key = predicate.operand();
        const auto& value = predicate.data();
        if (predicate.type() != "simple" || !predicate.list().empty() || value.empty() || value.size() > 512) {
            return false;
        }
        if (key == "process.path" && app.empty() && value.starts_with('/') && predicate.sensitive()) {
            app = value.substr(value.rfind('/') + 1);
            return !app.empty() && app.find_first_not_of(
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.+") == std::string::npos;
        }
        if (key == "user.id" && uid.empty() && number(value, 0, UINT32_MAX - 1)) {
            uid = value;
        } else if (key == "protocol" && transport.empty() && (value == "tcp" || value == "udp")) {
            transport = value == "tcp" ? "TCP" : "UDP";
        } else if (key == "dest.port" && port.empty() && number(value, 1, 65535)) {
            port = value;
        } else if (key == "dest.host" && destination.empty() && validReportedHost(value)) {
            destination = value;
        } else if (key == "dest.ip" && destination.empty() && parseIpLiteral(QString::fromStdString(value))) {
            destination = value;
        } else {
            return false;
        }
        return true;
    };
    if (match.type() == "list") {
        if (match.operand() != "list" || match.list().empty() || match.list_size() > 5) {
            return {};
        }
        for (const auto& predicate : match.list()) {
            if (!read(predicate)) {
                return {};
            }
        }
    } else if (!read(match)) {
        return {};
    }

    std::string summary = app.empty() ? "Any app" : app;
    summary += destination.empty() ? " to any destination" : " to " + destination;
    summary += transport.empty() ? " over any protocol" : " over " + transport;
    if (!port.empty()) {
        summary += " port " + port;
    }
    if (!uid.empty()) {
        summary += " (UID " + uid + ")";
    }
    return summary;
}
