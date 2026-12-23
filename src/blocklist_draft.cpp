#include "blocklist_draft.h"
#include "ip_literal.h"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QKeySequence>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSet>
#include <QTextDocument>
#include <QVBoxLayout>

#include <algorithm>
#include <utility>

namespace {

constexpr qsizetype textLimit = 256 * 1024;
constexpr qsizetype entryLimit = 4096;
constexpr qsizetype lineLimit = 1024;

bool letter(QChar character)
{
    return (character >= u'a' && character <= u'z') || (character >= u'A' && character <= u'Z');
}

bool digit(QChar character)
{
    return character >= u'0' && character <= u'9';
}

QString domainEntry(QStringView host)
{
    if (host.startsWith(u"0.0.0.0 ") || host.startsWith(u"0.0.0.0\t")) {
        host = host.sliced(8).trimmed();
    } else if (host.startsWith(u"127.0.0.1 ") || host.startsWith(u"127.0.0.1\t")) {
        host = host.sliced(10).trimmed();
    }
    if (host.isEmpty() || host.size() > 253) {
        return {};
    }
    const auto alphanumeric = [](QChar character) { return letter(character) || digit(character); };
    const auto labels = host.split(u'.');
    for (const auto label : labels) {
        if (label.isEmpty() || label.size() > 63 || !alphanumeric(label.front()) || !alphanumeric(label.back()) ||
            !std::ranges::all_of(label, [&](QChar character) { return alphanumeric(character) || character == u'-'; })) {
            return {};
        }
    }
    const auto name = host.toString().toLower();
    if (!std::ranges::any_of(labels.back(), letter) || name == "localhost" || name == "local" ||
        name == "localhost.localdomain" || name == "broadcasthost") {
        return {};
    }
    return QStringLiteral("0.0.0.0 ") + name;
}

QString networkEntry(QStringView value)
{
    const auto slash = value.indexOf(u'/');
    if (slash < 0) {
        return {};
    }
    const auto address = parseIpLiteral(value.first(slash));
    const auto prefixText = value.sliced(slash + 1);
    if (!address || prefixText.isEmpty() || prefixText.size() > 3 || !std::ranges::all_of(prefixText, digit)) {
        return {};
    }
    const auto prefix = prefixText.toInt();
    const int bits = address->family == AF_INET ? 32 : 128;
    if (prefix > bits) {
        return {};
    }
    for (int bit = prefix; bit < bits; ++bit) {
        if (address->bytes[bit / 8] & (1u << (7 - bit % 8))) {
            return {};
        }
    }
    return formatIpLiteral(*address, true) + u'/' + QString::number(prefix);
}

QString normalizedEntry(BlocklistFormat format, QStringView line)
{
    switch (format) {
    case BlocklistFormat::Domains: return domainEntry(line);
    case BlocklistFormat::Addresses: {
        const auto address = parseIpLiteral(line);
        return address ? formatIpLiteral(*address) : QString();
    }
    case BlocklistFormat::Networks: return networkEntry(line);
    }
    return {};
}

QString formatHelp(BlocklistFormat format)
{
    switch (format) {
    case BlocklistFormat::Domains:
        return "One exact ASCII hostname per line. Hosts lines can start with 0.0.0.0 or 127.0.0.1.";
    case BlocklistFormat::Addresses: return "One IPv4 or IPv6 address per line.";
    case BlocklistFormat::Networks: return "One IPv4 or IPv6 CIDR network per line, with host bits set to zero.";
    }
    return {};
}

QString inputTooLarge()
{
    return QString("Draft exceeds %1 characters.").arg(textLimit);
}

BlocklistDraft lineError(qsizetype lineNumber, const QString& error)
{
    return {{}, QString("Line %1. %2").arg(lineNumber).arg(error)};
}

class BlocklistDialog : public QDialog {
public:
    explicit BlocklistDialog(QWidget* parent)
        : QDialog(parent)
    {
        setObjectName("blocklistDraft");
        setAttribute(Qt::WA_DeleteOnClose);
        setWindowTitle("Prepare blocklist draft");
        resize(680, 520);

        auto* layout = new QVBoxLayout(this);
        auto* form = new QFormLayout;
        format_ = new QComboBox(this);
        format_->addItem("Domains", static_cast<int>(BlocklistFormat::Domains));
        format_->addItem("IP addresses", static_cast<int>(BlocklistFormat::Addresses));
        format_->addItem("Networks (CIDR)", static_cast<int>(BlocklistFormat::Networks));
        form->addRow("&Format", format_);
        layout->addLayout(form);

        help_ = new QLabel(this);
        help_->setWordWrap(true);
        layout->addWidget(help_);
        auto* paste = new QPushButton("&Paste text", this);
        paste->setShortcut(QKeySequence::Paste);
        layout->addWidget(paste, 0, Qt::AlignLeft);

        input_ = addField(layout, "&Pasted text");
        preview_ = addField(layout, "&Preview");
        status_ = new QLabel(this);
        status_->setWordWrap(true);
        status_->setTextFormat(Qt::PlainText);
        layout->addWidget(status_);

        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
        copy_ = buttons->addButton("&Copy preview", QDialogButtonBox::ActionRole);
        buttons->button(QDialogButtonBox::Close)->setAutoDefault(false);
        copy_->setAutoDefault(false);
        paste->setAutoDefault(false);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        connect(format_, &QComboBox::currentIndexChanged, this, [this] { updatePreview(); });
        connect(paste, &QPushButton::clicked, this, [this] { pasteText(); });
        connect(copy_, &QPushButton::clicked, this, [this] {
            if (!preview_->document()->isEmpty()) {
                QApplication::clipboard()->setText(preview_->toPlainText());
                status_->setText("Preview copied.");
            }
        });
        updatePreview();
    }

private:
    QPlainTextEdit* addField(QVBoxLayout* layout, const QString& label)
    {
        auto* caption = new QLabel(label, this);
        auto* field = new QPlainTextEdit(this);
        field->setReadOnly(true);
        field->setTabChangesFocus(true);
        caption->setBuddy(field);
        layout->addWidget(caption);
        layout->addWidget(field, 1);
        return field;
    }

    void pasteText()
    {
        auto text = QApplication::clipboard()->text();
        pasteTooLarge_ = text.size() > textLimit;
        source_ = pasteTooLarge_ ? QString() : std::move(text);
        auto visible = source_;
        visible.replace("\r\n", "\n");
        for (auto& character : visible) {
            if (character != u'\n' && character != u'\t' &&
                (character < u' ' || character > u'~')) {
                character = u'\ufffd';
            }
        }
        input_->setPlainText(visible);
        updatePreview();
    }

    void updatePreview()
    {
        const auto format = static_cast<BlocklistFormat>(format_->currentData().toInt());
        help_->setText(formatHelp(format));
        const auto draft = pasteTooLarge_ ? BlocklistDraft {{}, inputTooLarge()} : normalizeBlocklistDraft(format, source_);
        preview_->setPlainText(draft.text);
        copy_->setEnabled(draft.error.isEmpty());
        if (!draft.error.isEmpty()) {
            status_->setText(!pasteTooLarge_ && source_.isEmpty() ? "Paste list text to prepare a draft." : draft.error);
        } else {
            status_->setText(QString("%1 entries. %2 duplicates omitted.").arg(draft.entries).arg(draft.duplicates));
        }
    }

    QComboBox* format_;
    QLabel* help_;
    QPlainTextEdit* input_;
    QPlainTextEdit* preview_;
    QLabel* status_;
    QPushButton* copy_;
    QString source_;
    bool pasteTooLarge_ = false;
};

} // namespace

BlocklistDraft normalizeBlocklistDraft(BlocklistFormat format, QStringView input)
{
    if (input.size() > textLimit) {
        return {{}, inputTooLarge()};
    }
    QSet<QString> seen;
    BlocklistDraft draft;
    qsizetype lineNumber = 0;
    while (!input.isEmpty()) {
        ++lineNumber;
        const auto newline = input.indexOf(u'\n');
        auto line = newline < 0 ? input : input.first(newline);
        input = newline < 0 ? QStringView() : input.sliced(newline + 1);
        if (newline >= 0 && line.endsWith(u'\r')) {
            line.chop(1);
        }
        if (line.size() > lineLimit || !std::ranges::all_of(line, [](QChar character) {
                return character == u'\t' || (character >= u' ' && character <= u'~');
            })) {
            return lineError(lineNumber, "Use ASCII text with lines of at most 1024 characters.");
        }
        line = line.trimmed();
        if (line.isEmpty() || line.startsWith(u'#')) {
            continue;
        }
        const auto comment = line.indexOf(u'#');
        if (comment > 0 && line[comment - 1].isSpace()) {
            line = line.first(comment).trimmed();
        }
        auto entry = normalizedEntry(format, line);
        if (entry.isEmpty()) {
            return lineError(lineNumber, formatHelp(format));
        }
        if (seen.contains(entry)) {
            ++draft.duplicates;
            continue;
        }
        if (draft.entries == entryLimit || draft.text.size() + entry.size() + 1 > textLimit) {
            return lineError(lineNumber, "Draft exceeds the entry or preview size limit.");
        }
        seen.insert(entry);
        draft.text += entry + u'\n';
        ++draft.entries;
    }
    if (draft.entries == 0) {
        draft.error = "Enter at least one list entry.";
    }
    return draft;
}

void showBlocklistDraft(QWidget* parent)
{
    auto* existing = parent ? parent->findChild<QDialog*>("blocklistDraft", Qt::FindDirectChildrenOnly) : nullptr;
    if (existing && existing->isVisible()) {
        existing->raise();
        existing->activateWindow();
        return;
    }
    auto* dialog = new BlocklistDialog(parent);
    dialog->show();
}
