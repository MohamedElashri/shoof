#pragma once

#include <QByteArray>
#include <QString>

struct RuleDraft {
    QString executable;
    QString uid;
    QString protocol;
    QString address;
    QString port;
    bool allow = false;
};

struct RuleDraftResult {
    QString fileName;
    QByteArray json;
    QString error;
};

RuleDraftResult makeRuleDraft(const RuleDraft& draft);
