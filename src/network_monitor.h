#pragma once

#include "dashboard_data.h"

#include <QWidget>

#include <map>

class ActivityTrend;
class BandwidthMeter;
class CountryMap;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTextBrowser;
class QTreeWidget;
class QTreeWidgetItem;

class NetworkMonitor final : public QWidget {
    Q_OBJECT

public:
    NetworkMonitor(const std::vector<ActivityRow>& rows, QWidget* parent);
    void refresh();
    void setRules(const std::vector<RuleRow>& rules, bool truncated);
    void focusSearch();
    void filterRule(const QString& name);
    void reveal(const ActivityRow& row);

signals:
    void eventsRequested(std::uint64_t id);
    void draftRequested(std::uint64_t id);
    void ruleRequested(std::uint64_t id);

private:
    bool eventFilter(QObject* watched, QEvent* event) override;
    void showEvent(QShowEvent* event) override;
    void refreshTime();
    void inspect();
    void reset();
    void showMenu(const QPoint& pos);
    const ActivityRow* selected() const;

    const std::vector<ActivityRow>& rows_;
    std::map<std::string, QString> rules_;
    std::optional<std::pair<std::int64_t, std::int64_t>> interval_;
    std::int64_t earliest_ = 0;
    std::int64_t latest_ = 0;
    std::vector<std::size_t> visible_;
    QLineEdit* search_;
    QComboBox* grouping_;
    QComboBox* action_;
    QComboBox* period_;
    QComboBox* country_;
    QPushButton* mapButton_;
    QPushButton* bandwidthButton_;
    ActivityTrend* trend_;
    BandwidthMeter* bandwidth_;
    QTreeWidget* tree_;
    QLabel* empty_;
    QLabel* total_;
    CountryMap* map_;
    QTextBrowser* details_;
    QPushButton* rule_;
    QPushButton* draft_;
    QPushButton* log_;
};
