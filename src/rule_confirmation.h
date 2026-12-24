#pragma once

#include <QDialog>
#include <QDialogButtonBox>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QVBoxLayout>

// Keep long, unbroken hostnames and paths readable without pushing the
// decision buttons off screen. Preserve the exact text for copying.
inline QDialog* ruleConfirmation(QWidget* parent, const QString& title, const QString& details,
                                 const QString& action, const QString& warning = {})
{
    auto* dialog = new QDialog(parent);
    dialog->setObjectName("ruleConfirmation");
    dialog->setWindowTitle(title);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    auto* layout = new QVBoxLayout(dialog);
    auto* heading = new QLabel(title, dialog);
    heading->setProperty("heading", true);
    layout->addWidget(heading);
    auto* text = new QPlainTextEdit(dialog);
    text->setAccessibleName("Rule details");
    text->setReadOnly(true);
    text->setTabChangesFocus(true);
    text->setWordWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
    text->setPlainText(details);
    layout->addWidget(text, 1);
    if (!warning.isEmpty()) {
        auto* notice = new QLabel(warning, dialog);
        notice->setWordWrap(true);
        layout->addWidget(notice);
    }
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, dialog);
    auto* save = buttons->button(QDialogButtonBox::Save);
    save->setText(action);
    save->setAutoDefault(false);
    auto* cancel = buttons->button(QDialogButtonBox::Cancel);
    cancel->setDefault(true);
    cancel->setFocus();
    layout->addWidget(buttons);
    QObject::connect(buttons, &QDialogButtonBox::accepted, dialog, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
    dialog->resize(520, dialog->sizeHint().height());
    return dialog;
}
