#pragma once

#include <QString>
#include <QStringView>

class QWidget;

enum class BlocklistFormat { Domains, Addresses, Networks };

struct BlocklistDraft {
    QString text;
    QString error;
    qsizetype entries = 0;
    qsizetype duplicates = 0;
};

BlocklistDraft normalizeBlocklistDraft(BlocklistFormat format, QStringView input);
void showBlocklistDraft(QWidget* parent);
