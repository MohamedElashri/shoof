#pragma once

#include "rule_scope.h"

#include <QByteArray>
#include <QString>

struct RuleDraft {
    QString executable;
    QString uid;
    QString protocol;
    QString address;
    QString port;
    bool allow = false;
    RuleScope scope = RuleScope::ExactConnection;
};

struct RuleDraftResult {
    QString fileName;
    QByteArray json;
    QString error;
};

RuleDraftResult makeRuleDraft(const RuleDraft& draft);
