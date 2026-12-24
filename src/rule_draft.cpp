#include "rule_draft.h"
#include "ip_literal.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QUuid>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <optional>

namespace {

std::optional<qulonglong> parseNumber(const QString& text, qulonglong maximum)
{
    if (text.isEmpty() || text.size() > 10 || !std::ranges::all_of(text, [](QChar digit) {
            return digit >= '0' && digit <= '9';
        })) {
        return std::nullopt;
    }
    bool ok = false;
    const auto value = text.toULongLong(&ok);
    if (!ok || value > maximum) {
        return std::nullopt;
    }
    return value;
}

QJsonObject predicate(const QString& operand, const QString& value, bool sensitive = true)
{
    return {{"type", "simple"}, {"operand", operand}, {"data", value}, {"sensitive", sensitive}};
}

} // namespace

RuleDraftResult makeRuleDraft(const RuleDraft& draft)
{
    const auto& executable = draft.executable;
    if (executable.size() <= 1 || executable.size() > 4096 || !executable.startsWith('/') ||
        executable.endsWith('/') || !std::ranges::all_of(executable, [](QChar character) {
            return character >= ' ' && character <= '~';
        })) {
        return {{}, {}, QStringLiteral("Enter an absolute executable path using up to 4096 printable ASCII characters.")};
    }
    const auto uid = parseNumber(draft.uid, std::numeric_limits<std::uint32_t>::max() - 1);
    if (!uid) {
        return {{}, {}, QStringLiteral("Enter a known numeric user ID.")};
    }
    QJsonArray conditions {
        predicate("process.path", executable),
        predicate("user.id", QString::number(*uid)),
    };
    if (draft.scope != RuleScope::Application) {
        if (draft.protocol != "tcp" && draft.protocol != "udp") {
            return {{}, {}, QStringLiteral("Choose TCP or UDP.")};
        }
        conditions.append(predicate("protocol", draft.protocol));
    }
    switch (draft.scope) {
    case RuleScope::ExactConnection: {
        const auto address = parseIpLiteral(draft.address);
        if (!address) {
            return {{}, {}, QStringLiteral("Enter a numeric IPv4 or IPv6 destination address.")};
        }
        conditions.append(predicate("dest.ip", formatIpLiteral(*address)));
        break;
    }
    case RuleScope::ReportedHost:
        if (!validReportedHost(draft.address.toStdString())) {
            return {{}, {}, QStringLiteral("Enter a hostname without a wildcard, URL, or port.")};
        }
        conditions.append(predicate("dest.host", draft.address, false));
        break;
    case RuleScope::ProtocolPort:
    case RuleScope::AnyDestination:
    case RuleScope::Application:
        break;
    default:
        return {{}, {}, QStringLiteral("Choose a rule scope.")};
    }
    if (draft.scope != RuleScope::Application && draft.scope != RuleScope::AnyDestination) {
        const auto port = parseNumber(draft.port, 65535);
        if (!port || *port == 0) {
            return {{}, {}, QStringLiteral("Enter a destination port from 1 to 65535.")};
        }
        conditions.append(predicate("dest.port", QString::number(*port)));
    }

    const auto name = QStringLiteral("shoof-draft-") + QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QJsonObject match {{"type", "list"}, {"operand", "list"}, {"data", ""}, {"list", conditions}};
    const QJsonObject rule {
        {"name", name},
        {"created", QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)},
        {"enabled", false},
        {"precedence", false},
        {"nolog", false},
        {"action", draft.allow ? "allow" : "deny"},
        {"duration", "always"},
        {"operator", match},
    };
    return {name + ".json", QJsonDocument(rule).toJson(), {}};
}
