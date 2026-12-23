#include "blocklist_draft.h"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QEvent>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>

#include <cstdio>
#include <stdexcept>

namespace {

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void expectDraft(BlocklistFormat format, QStringView input, QStringView text, qsizetype entries, qsizetype duplicates = 0)
{
    const auto draft = normalizeBlocklistDraft(format, input);
    require(draft.error.isEmpty(), qPrintable(draft.error));
    require(draft.text == text && draft.entries == entries && draft.duplicates == duplicates,
            "Draft did not match expected text and counts");
}

void expectInvalid(BlocklistFormat format, QStringView input, QStringView errorPrefix)
{
    const auto draft = normalizeBlocklistDraft(format, input);
    require(draft.error.startsWith(errorPrefix) && draft.text.isEmpty() && draft.entries == 0 && draft.duplicates == 0,
            "Invalid draft kept partial output or omitted the failure location");
}

void normalizeFormats()
{
    expectDraft(BlocklistFormat::Domains,
                u"# source\r\n First.Example\r\n127.0.0.1\tFIRST.EXAMPLE # duplicate\r\n0.0.0.0 Sub.Example\n",
                u"0.0.0.0 first.example\n0.0.0.0 sub.example\n", 2, 1);
    expectInvalid(BlocklistFormat::Domains, u"example.test\n*.example.test\n", u"Line 2.");
    expectInvalid(BlocklistFormat::Domains, u"example.test\n0.0.0.0 localhost\n", u"Line 2.");
    expectInvalid(BlocklistFormat::Domains, u"0.0.0.0 one.test two.test\n", u"Line 1.");
    expectInvalid(BlocklistFormat::Domains, u"example.test#suffix\n", u"Line 1.");
    expectInvalid(BlocklistFormat::Domains, u"# memo\nhttps://example.test/a\n", u"Line 2.");
    expectInvalid(BlocklistFormat::Domains, u"a..b\n", u"Line 1.");
    expectInvalid(BlocklistFormat::Domains, u"a\u202eb.test\n", u"Line 1.");

    expectDraft(BlocklistFormat::Addresses,
                u"192.0.2.1\n2001:0DB8:0:0:0:0:0:1\n::FFFF:192.0.2.1\n::192.0.2.1\n::1\n",
                u"192.0.2.1\n2001:db8::1\n::c000:201\n::1\n", 4, 1);
    expectInvalid(BlocklistFormat::Addresses, u"192.0.2.01\n", u"Line 1.");
    expectInvalid(BlocklistFormat::Addresses, u"192.0.2.1:443\n", u"Line 1.");
    expectInvalid(BlocklistFormat::Addresses, u"fe80::1%lo\n", u"Line 1.");
    expectInvalid(BlocklistFormat::Addresses, u"192.0.2.1\n192.0.2.0/24\n", u"Line 2.");

    expectDraft(BlocklistFormat::Networks, u"192.0.2.0/24\n2001:0DB8::/032\n2001:db8:0:0::/32\n::/0\n",
                u"192.0.2.0/24\n2001:db8::/32\n::/0\n", 3, 1);
    expectInvalid(BlocklistFormat::Networks, u"192.0.2.1/24\n", u"Line 1.");
    expectInvalid(BlocklistFormat::Networks, u"2001:db8::1/32\n", u"Line 1.");
    expectInvalid(BlocklistFormat::Networks, u"::/129\n", u"Line 1.");
    expectInvalid(BlocklistFormat::Networks, u"::/+32\n", u"Line 1.");
    expectInvalid(BlocklistFormat::Networks, u"192.0.2.0\n", u"Line 1.");
}

void enforceLimits()
{
    expectInvalid(BlocklistFormat::Domains, u"# comment\n\n", u"Enter at least one");
    expectInvalid(BlocklistFormat::Domains, QString(1025, u'a'), u"Line 1.");
    expectInvalid(BlocklistFormat::Domains, QString(256 * 1024 + 1, u'a'), u"Draft exceeds");

    QString list;
    for (int entry = 0; entry <= 4096; ++entry) {
        list += QString("host%1.example\n").arg(entry);
    }
    expectInvalid(BlocklistFormat::Domains, list, u"Line 4097.");
    list.clear();
    const auto label = QString(59, u'a');
    for (int entry = 0; entry < 1060; ++entry) {
        list += QString("%1.%1.%1.%1%2\n").arg(label).arg(entry);
    }
    require(list.size() < 256 * 1024, "Output-limit fixture must fit the input limit");
    const auto draft = normalizeBlocklistDraft(BlocklistFormat::Domains, list);
    require(draft.error.endsWith("entry or preview size limit.") && draft.text.isEmpty(),
            "Expanded domain entries exceeded the preview size limit without rejection");
}

void previewAndCopy()
{
    QWidget window;
    window.show();
    showBlocklistDraft(&window);
    QPointer dialog = window.findChild<QDialog*>("blocklistDraft");
    require(dialog && dialog->isVisible() && !dialog->isModal(), "Expected a visible modeless list draft");
    showBlocklistDraft(&window);
    require(window.findChildren<QDialog*>("blocklistDraft", Qt::FindDirectChildrenOnly).size() == 1,
            "Opening the draft again created a second dialog");

    const auto fields = dialog->findChildren<QPlainTextEdit*>();
    require(fields.size() == 2 && fields.back()->isReadOnly(), "Expected a read-only preview");
    auto* paste = static_cast<QPushButton*>(nullptr);
    auto* copy = static_cast<QPushButton*>(nullptr);
    for (auto* button : dialog->findChildren<QPushButton*>()) {
        if (button->text() == "&Paste text") {
            paste = button;
        } else if (button->text() == "&Copy preview") {
            copy = button;
        }
    }
    require(paste && copy && !copy->isEnabled(), "Copy was available before preparing a valid draft");

    auto* clipboard = QApplication::clipboard();
    clipboard->setText("Example.Test\n");
    paste->click();
    require(copy->isEnabled() && fields.back()->toPlainText() == "0.0.0.0 example.test\n" &&
                clipboard->text() == "Example.Test\n", "Preview differed or paste changed the clipboard");
    copy->click();
    require(clipboard->text() == "0.0.0.0 example.test\n", "Explicit copy lost the normalized preview");

    auto* format = dialog->findChild<QComboBox*>();
    require(format, "Expected a format selector");
    format->setCurrentIndex(1);
    require(!copy->isEnabled() && fields.back()->toPlainText().isEmpty(), "Format switch kept a stale preview");
    clipboard->setText("192.0.2.5\n");
    paste->click();
    require(copy->isEnabled(), "Valid IP address was not available to copy");
    clipboard->setText(QString(256 * 1024 + 1, u'a'));
    paste->click();
    require(!copy->isEnabled() && fields.front()->toPlainText().isEmpty() && fields.back()->toPlainText().isEmpty(),
            "Oversized paste retained input or a stale copy action");

    dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Close)->click();
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    require(dialog.isNull(), "Close retained the draft dialog and its input");
}

} // namespace

int main(int argc, char* argv[])
{
    QApplication app(argc, argv);
    try {
        normalizeFormats();
        enforceLimits();
        previewAndCopy();
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
    return 0;
}
