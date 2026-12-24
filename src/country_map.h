#pragma once

#include "dashboard_data.h"

#include <QMap>
#include <QPainterPath>
#include <QWidget>

QString countryCode(const QString& address);
QString countryName(const QString& code);

class CountryMap final : public QWidget {
    Q_OBJECT
public:
    explicit CountryMap(QWidget* parent);
    void setCounts(QMap<QString, int> counts, const QString& selection);

signals:
    void countrySelected(const QString& code);

private:
    void paintEvent(QPaintEvent*) override;
    void mouseMoveEvent(QMouseEvent*) override;
    void resizeEvent(QResizeEvent*) override;
    void leaveEvent(QEvent*) override;
    void mousePressEvent(QMouseEvent*) override;
    void updateHover(QPointF point);
    void clearHover();
    QTransform projection() const;
    QString countryAt(QPointF point) const;

    QMap<QString, QPainterPath> shapes_;
    QMap<QString, int> counts_;
    QString selection_;
    QPointF hover_ {-1, -1};
};

class QLabel;
class QPushButton;
class QTreeWidget;

class DestinationMap final : public QWidget {
    Q_OBJECT
public:
    explicit DestinationMap(QWidget* parent);
    void setActivity(const std::vector<ActivityRow>& activity);

signals:
    void countrySelected(const QString& code);

private:
    CountryMap* map_;
    QTreeWidget* countries_;
    QLabel* empty_;
    QPushButton* open_;
    QMap<QString, int> counts_;
};
