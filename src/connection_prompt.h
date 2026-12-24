#pragma once

#include "ui_service.h"

#include <QDialog>

class QBoxLayout;
class QButtonGroup;
class QComboBox;
class QLabel;
class QPlainTextEdit;
class QPushButton;
class QRadioButton;

class ConnectionPrompt final : public QDialog {
    Q_OBJECT

public:
    ConnectionPrompt();
    void setRequest(const Prompt& request);
    void updateDeadline(const Prompt& request);
    void dismiss();
    Duration duration() const;
    RuleScope scope() const;
    bool needsConfirmation() const;
    QString confirmationText(const Prompt& request) const;

signals:
    void decisionRequested(Decision decision);
    void activityRequested();

private:
    bool eventFilter(QObject* watched, QEvent* event) override;
    void fitToContent();
    void updateScope();
    void updateButtons();

    QLabel* icon_;
    QLabel* application_;
    QBoxLayout* connection_;
    QLabel* destination_;
    QLabel* endpoint_;
    QLabel* path_;
    QLabel* deadline_;
    QPushButton* showDetails_;
    QPlainTextEdit* details_;
    QComboBox* duration_;
    QButtonGroup* scopes_;
    QRadioButton* address_;
    QRadioButton* host_;
    bool hasHost_ = false;
    QRadioButton* any_;
    QPushButton* deny_;
    QPushButton* allow_;
};
