#include "rule_draft.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QUuid>

#include <array>
#include <cstdio>
#include <stdexcept>

namespace {

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

QString verifyDraft(const RuleDraft& draft, const QString& uid, const QString& address, const QString& port)
{
    const auto result = makeRuleDraft(draft);
    require(result.error.isEmpty() && !result.json.isEmpty(), "A valid draft did not serialize");
    const auto document = QJsonDocument::fromJson(result.json);
    require(document.isObject(), "The draft did not contain exactly one rule object");
    const auto rule = document.object();
    const auto name = rule.value("name").toString();
    const auto prefix = QStringLiteral("shoof-draft-");
    require(name.startsWith(prefix) && !QUuid::fromString(name.mid(prefix.size())).isNull() &&
                result.fileName == name + ".json", "The draft has an invalid name or file name");
    const auto created = rule.value("created").toString();
    require(created.size() == 24 && created[19] == '.' && created.endsWith('Z') &&
                QDateTime::fromString(created, Qt::ISODateWithMs).isValid(),
            "The draft does not contain a compatible UTC timestamp with milliseconds");
    require(rule.value("enabled") == QJsonValue(false) && rule.value("precedence") == QJsonValue(false) &&
                rule.value("nolog") == QJsonValue(false) && rule.value("duration").toString() == "always" &&
                rule.value("action").toString() == (draft.allow ? "allow" : "deny"),
            "The draft lost its disabled safety defaults or requested verdict");

    const auto match = rule.value("operator").toObject();
    const auto conditions = match.value("list").toArray();
    constexpr std::array operands {"process.path", "user.id", "protocol", "dest.ip", "dest.port"};
    const std::array values {draft.executable, uid, draft.protocol, address, port};
    require(match.value("type").toString() == "list" && match.value("operand").toString() == "list" &&
                match.value("data") == QJsonValue("") && conditions.size() == static_cast<qsizetype>(operands.size()),
            "The draft is not exactly one five-condition list");
    for (qsizetype index = 0; index < conditions.size(); ++index) {
        const auto condition = conditions[index].toObject();
        require(condition.value("type").toString() == "simple" && condition.value("sensitive") == QJsonValue(true) &&
                    condition.value("operand").toString() == operands[index] &&
                    condition.value("data").toString() == values[index],
                "A draft predicate does not preserve the exact scope");
    }
    return name;
}

void exerciseScopes(RuleDraft draft)
{
    const auto exact = QJsonDocument::fromJson(makeRuleDraft(draft).json).object()
                           .value("operator").toObject().value("list").toArray();
    const auto verify = [&](RuleScope scope, const QJsonArray& expected) {
        draft.scope = scope;
        const auto result = makeRuleDraft(draft);
        const auto rule = QJsonDocument::fromJson(result.json).object();
        const auto match = rule.value("operator").toObject();
        require(result.error.isEmpty() && rule.value("enabled") == QJsonValue(false) &&
                    rule.value("action") == "deny" && match.value("type") == "list" &&
                    match.value("list").toArray() == expected,
                "The draft included conditions outside its scope or dropped a required condition");
    };
    draft.address = "Api.example.org";
    const QJsonObject host {
        {"type", "simple"}, {"operand", "dest.host"}, {"data", draft.address}, {"sensitive", false},
    };
    verify(RuleScope::ReportedHost, {exact[0], exact[1], exact[2], host, exact[4]});
    for (const auto* invalid : {"", "192.0.2.9", "example.org:443", "https://example.org", "*.example.org"}) {
        draft.address = invalid;
        require(makeRuleDraft(draft).json.isEmpty(), "Invalid hostname accepted");
    }
    verify(RuleScope::ProtocolPort, {exact[0], exact[1], exact[2], exact[4]});
    draft.port.clear();
    require(makeRuleDraft(draft).json.isEmpty(), "A protocol and port rule accepted a missing port");
    verify(RuleScope::AnyDestination, {exact[0], exact[1], exact[2]});
    draft.protocol.clear();
    require(makeRuleDraft(draft).json.isEmpty(), "A protocol rule accepted a missing protocol");
    verify(RuleScope::Application, {exact[0], exact[1]});
    draft.uid.clear();
    require(makeRuleDraft(draft).json.isEmpty(), "An app rule accepted a missing user ID");
    draft.uid = "1000";
    draft.executable.clear();
    require(makeRuleDraft(draft).json.isEmpty(), "An app rule accepted a missing executable");
}

void exercise()
{
    RuleDraft base {"/usr/bin/Example \"Process\"", "001000", "tcp", "192.0.2.9", "00053"};
    const auto first = verifyDraft(base, "1000", "192.0.2.9", "53");
    require(verifyDraft(base, "1000", "192.0.2.9", "53") != first, "Separate drafts reused the same rule name");
    exerciseScopes(base);

    RuleDraft ipv6 = base;
    ipv6.allow = true;
    ipv6.protocol = "udp";
    ipv6.address = "2001:0DB8:0:0:0:0:0:0001";
    ipv6.uid = "4294967294";
    ipv6.port = "65535";
    verifyDraft(ipv6, "4294967294", "2001:db8::1", "65535");
    ipv6.uid = "0";
    ipv6.address = "::ffff:c000:209";
    verifyDraft(ipv6, "0", "192.0.2.9", "65535");
    ipv6.address = "::192.0.2.9";
    verifyDraft(ipv6, "0", "::c000:209", "65535");

    auto maximal = base;
    maximal.executable = "/" + QString(4095, 'a');
    verifyDraft(maximal, "1000", "192.0.2.9", "53");
    const auto reject = [&](QString RuleDraft::*field, const QString& value) {
        auto invalid = base;
        invalid.*field = value;
        const auto result = makeRuleDraft(invalid);
        require(!result.error.isEmpty() && result.fileName.isEmpty() && result.json.isEmpty(),
                "An invalid draft returned a usable file");
    };
    reject(&RuleDraft::executable, "relative/path");
    reject(&RuleDraft::executable, "/");
    reject(&RuleDraft::executable, "/usr/bin/");
    reject(&RuleDraft::executable, "/usr/bin/bad\npath");
    reject(&RuleDraft::executable, QString::fromUtf8("/usr/bin/\xc3\xa9"));
    reject(&RuleDraft::executable, maximal.executable + 'a');
    reject(&RuleDraft::uid, "4294967295");
    reject(&RuleDraft::uid, "-1");
    reject(&RuleDraft::uid, " +1");
    reject(&RuleDraft::protocol, "icmp");
    reject(&RuleDraft::address, "example.test");
    reject(&RuleDraft::address, "192.0.2.1/32");
    reject(&RuleDraft::address, "[2001:db8::1]");
    reject(&RuleDraft::address, "fe80::1%lo");
    reject(&RuleDraft::address, QString("192.0.2.1") + QChar::Null + 'x');
    reject(&RuleDraft::port, "0");
    reject(&RuleDraft::port, "65536");
    reject(&RuleDraft::port, "-53");
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);
    try {
        exercise();
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
    return 0;
}
