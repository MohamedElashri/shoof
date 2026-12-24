#pragma once

#include <QObject>
#include <QString>

#include <functional>

class PromptNotification final : public QObject {
    Q_OBJECT

public:
    explicit PromptNotification(std::function<void(const QString&)> open);
    ~PromptNotification() override;

    void show(int timeoutMs);
    void clear();

private slots:
    void activationToken(uint id, const QString& token);
    void actionInvoked(uint id, const QString& action);

private:
    std::function<void(const QString&)> open_;
    QString token_;
    uint id_ = 0;
    unsigned generation_ = 0;
};
