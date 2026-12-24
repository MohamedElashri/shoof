#include "prompt_notification.h"

#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QStringList>

#include <utility>

namespace {
const auto service = QStringLiteral("org.freedesktop.Notifications");
const auto path = QStringLiteral("/org/freedesktop/Notifications");

void closeNotification(uint id)
{
    auto call = QDBusMessage::createMethodCall(service, path, service, "CloseNotification");
    call << id;
    QDBusConnection::sessionBus().asyncCall(call);
}
}

PromptNotification::PromptNotification(std::function<void(const QString&)> open)
    : open_(std::move(open))
{
    auto bus = QDBusConnection::sessionBus();
    bus.connect(service, path, service, "ActivationToken", this, SLOT(activationToken(uint,QString)));
    bus.connect(service, path, service, "ActionInvoked", this, SLOT(actionInvoked(uint,QString)));
}

PromptNotification::~PromptNotification()
{
    clear();
}

void PromptNotification::show(int timeoutMs)
{
    clear();
    auto call = QDBusMessage::createMethodCall(service, path, service, "Notify");
    const QVariantMap hints {
        {"desktop-entry", "shoof"},
        {"urgency", QVariant::fromValue(static_cast<uchar>(2))},
        {"transient", true},
    };
    call << QString("Shoof") << 0u << QString("network-transmit-receive") << QString("Connection request")
         << QString("Open Shoof to review a pending connection.")
         << QStringList {"default", "Open connection request"} << hints << timeoutMs;
    auto* watcher = new QDBusPendingCallWatcher(QDBusConnection::sessionBus().asyncCall(call, 2000), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, generation = generation_](auto* result) {
        const QDBusPendingReply<uint> reply = *result;
        result->deleteLater();
        if (!reply.isValid()) {
            return;
        }
        if (generation == generation_) {
            id_ = reply.value();
        } else {
            closeNotification(reply.value());
        }
    });
}

void PromptNotification::clear()
{
    ++generation_;
    token_.clear();
    if (const auto id = std::exchange(id_, 0)) {
        closeNotification(id);
    }
}

void PromptNotification::activationToken(uint id, const QString& token)
{
    if (id_ && id == id_) {
        token_ = token;
    }
}

void PromptNotification::actionInvoked(uint id, const QString& action)
{
    if (id_ && id == id_ && action == "default") {
        const auto token = token_;
        clear();
        open_(token);
    }
}
