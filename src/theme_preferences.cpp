#include "theme_preferences.h"
#include "appearance.h"

#include <QActionGroup>
#include <QApplication>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QSettings>
#include <QStyleHints>

namespace {
const auto service = QStringLiteral("org.freedesktop.portal.Desktop");
const auto path = QStringLiteral("/org/freedesktop/portal/desktop");
const auto interface = QStringLiteral("org.freedesktop.portal.Settings");
const auto group = QStringLiteral("org.freedesktop.appearance");
const auto key = QStringLiteral("color-scheme");
}

ThemePreferences::ThemePreferences(QWidget* parent)
    : QMenu("&Preferences", parent),
      choice_(QSettings("shoof", "shoof").value("theme").toString()),
      initialDark_(qApp->palette().color(QPalette::Window).lightness() < 128)
{
    if (choice_ != "dark" && choice_ != "light") {
        choice_ = "system";
    }
    auto* themes = addMenu("&Theme");
    auto* choices = new QActionGroup(themes);
    const auto add = [&](const QString& name, const QString& value) {
        auto* action = themes->addAction(name);
        choices->addAction(action);
        action->setData(value);
        action->setCheckable(true);
        action->setChecked(choice_ == value);
    };
    add("Follow &system", "system");
    add("&Light", "light");
    add("&Dark", "dark");
    connect(choices, &QActionGroup::triggered, this, [this](QAction* action) {
        choice_ = action->data().toString();
        QSettings("shoof", "shoof").setValue("theme", choice_);
        apply();
    });

#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
    connect(qApp->styleHints(), &QStyleHints::colorSchemeChanged, this, &ThemePreferences::apply);
#endif
    apply();

    // Register before connecting. Qt 6.4 otherwise rejects the variant signal silently.
    qRegisterMetaType<QDBusVariant>();
    auto bus = QDBusConnection::sessionBus();
    bus.connect(service, path, interface, "SettingChanged", this,
                SLOT(settingChanged(QString,QString,QDBusVariant)));
    auto call = QDBusMessage::createMethodCall(service, path, interface, "ReadOne");
    call << group << key;
    auto* watcher = new QDBusPendingCallWatcher(bus.asyncCall(call, 2000), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this](auto* result) {
        const QDBusPendingReply<QDBusVariant> reply = *result;
        result->deleteLater();
        if (reply.isValid()) {
            settingChanged(group, key, reply.value());
        }
    });
}

void ThemePreferences::settingChanged(const QString& name, const QString& setting, const QDBusVariant& value)
{
    if (name != group || setting != key) {
        return;
    }
    switch (value.variant().toUInt()) {
    case 1: portalDark_ = true; break;
    case 2: portalDark_ = false; break;
    default: portalDark_.reset(); break;
    }
    apply();
}

void ThemePreferences::apply()
{
    bool systemDark = initialDark_;
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
    const auto scheme = qApp->styleHints()->colorScheme();
    if (scheme != Qt::ColorScheme::Unknown) {
        systemDark = scheme == Qt::ColorScheme::Dark;
    }
#endif
    const bool dark = choice_ == "system" ? portalDark_.value_or(systemDark) : choice_ == "dark";
    if (appliedDark_ == dark) {
        return;
    }
    appliedDark_ = dark;
    applyAppearance(*qApp, dark);
    emit appearanceChanged();
}
