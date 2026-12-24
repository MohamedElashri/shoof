#pragma once

#include <QDBusVariant>
#include <QMenu>

#include <optional>

class ThemePreferences final : public QMenu {
    Q_OBJECT

public:
    explicit ThemePreferences(QWidget* parent);

signals:
    void appearanceChanged();

private slots:
    void settingChanged(const QString& group, const QString& key, const QDBusVariant& value);

private:
    void apply();

    QString choice_;
    const bool initialDark_;
    std::optional<bool> portalDark_;
    std::optional<bool> appliedDark_;
};
