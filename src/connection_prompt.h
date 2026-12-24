#pragma once

#include "ui_service.h"

#include <QDialog>

class QAbstractButton;
class QButtonGroup;
class QComboBox;
class QFrame;
class QLabel;
class QMenu;
class QPlainTextEdit;
class QPushButton;
class QRadioButton;
class QScrollArea;
class QToolButton;

class ConnectionPrompt final : public QDialog {
    Q_OBJECT

public:
    ConnectionPrompt();
    void setRequest(const Prompt& request, const std::vector<ActivityRow>& recent = {});
    void updateAddressNotice(const Prompt& request, const std::vector<ActivityRow>& recent);
    void setPendingCount(int count);
    void showPendingRequests(const std::vector<Prompt>& requests, uint64_t current);
    void updateDeadline(const Prompt& request);
    void dismiss();
    Duration duration() const;
    RuleScope scope() const;
    bool needsConfirmation() const;
    QString confirmationText(const Prompt& request) const;

signals:
    void decisionRequested(Decision decision);
    void activityRequested();
    void pendingRequested();
    void pendingSelected(uint64_t id);

private:
    void changeEvent(QEvent* event) override;
    bool eventFilter(QObject* watched, QEvent* event) override;
    void fitToContent();
    void updateScope();
    void updateButtons();

    QScrollArea* content_;
    QLabel* icon_;
    QLabel* application_;
    QLabel* destination_;
    QLabel* endpoint_;
    QFrame* notice_;
    QLabel* previousAddress_;
    QLabel* scopeTitle_;
    QLabel* deadline_;
    QPushButton* pending_;
    QMenu* chooser_;
    QToolButton* showBroader_;
    QToolButton* showDetails_;
    QPlainTextEdit* details_;
    QComboBox* duration_;
    QButtonGroup* scopes_;
    QRadioButton* address_;
    QRadioButton* host_;
    bool hasHost_ = false;
    QRadioButton* any_;
    QRadioButton* port_;
    QPushButton* deny_;
    QPushButton* allow_;
    QList<QAbstractButton*> requestButtons_;
    QObject* pressedButton_ = nullptr;
};
