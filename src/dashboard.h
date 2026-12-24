#pragma once

#include "dashboard_data.h"

#include <QMainWindow>
#include <QPointer>

#include <cstddef>
#include <compare>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <utility>
#include <vector>

class ActivityTrend;
class DestinationMap;
class NetworkMonitor;
class QAction;
class QByteArray;
class QCheckBox;
class QCloseEvent;
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTabWidget;
class QTableWidget;
class QTableWidgetItem;
class QThread;
class QTimer;
class QTreeWidget;
class QTreeWidgetItem;

class Dashboard final : public QMainWindow {
    Q_OBJECT

public:
    using SaveActivityNote = std::function<bool(std::uint64_t, std::string)>;

    Dashboard(std::function<void()> showPrompt, std::function<void()> quit,
              std::function<void()> clearActivity, std::function<void(bool)> saveActivity,
              SaveActivityNote saveActivityNote, std::function<void()> closed = {});

    void present();
    void showAbout();
    void setStatus(const QString& status);
    void setPendingCount(int count);
    void openMonitor();
    void openRules();
    void revealEvent(std::uint64_t id);
    void setActivity(const std::vector<ActivityRow>& activity);
    void inspectApplication(const std::string& path, std::uint32_t uid);
    void setAlerts(const std::vector<AlertRow>& alerts);
    void setRules(const std::vector<RuleRow>& rules, bool truncated = false);
    void setControls(const ControlState& state);
    void setDaemonSettings(const DaemonSettings* settings);
    void setDaemonCounters(const std::optional<DaemonCounters>& counters,
                           std::chrono::steady_clock::time_point now);
    void setSystemFirewall(bool ready, std::shared_ptr<const SystemFirewallSnapshot> snapshot);
    void setHistoryOptions(bool enabled, bool available, bool failed);
    void showNotice(const QString& message);

signals:
    void controlRequested(std::uint64_t session, std::optional<std::uint64_t> ruleId, bool enable);

protected:
    void closeEvent(QCloseEvent* event) override;
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void refreshApplications();
    void refreshDestinations();
    void refreshReportedHosts();
    void refreshActivityGroups();
    void selectActivityGroup(QTreeWidgetItem* item);
    void syncActivityGroupSelection();
    void refreshActivity();
    void refreshActivitySelection();
    int currentRuleRow(const ActivityRow& activity) const;
    void showActivityRule();
    void showRule(int row);
    void refreshRuleFilter();
    void refreshRuleDetails();
    void refreshControls();
    void confirmControl(bool enable, std::optional<std::uint64_t> ruleId = {});
    void setListSources(const std::vector<RuleRow>& rules, bool truncated);
    void refreshListSources();
    std::optional<RuleListSource> listSourceAt(int row) const;
    void showListRules(int row);
    void clearListSourceScope();
    void refreshAlertFilter();
    void refreshAlertDetails();
    const ActivityRow* selectedActivity() const;
    void showActivityScopeMenu(const QPoint& position);
    void editActivityNote(const SaveActivityNote& saveNote);
    void draftRule(const ActivityRow* row = nullptr);
    void exportActivity();
    void saveExport(const QString& path, const QByteArray& json, const QString& progress, const QString& success);
    void showApplicationActivity(int row);
    void showDestinationActivity(int row);
    void showScopedActivity();
    void clearActivityInterval();
    void clearApplicationScope();
    void clearDestinationScope();
    void refreshSystemFirewallFilter();
    void refreshSystemFirewallRules();

    using ApplicationKey = std::pair<std::string, std::uint32_t>;
    struct DestinationKey {
        std::string address;
        std::uint32_t port;
        std::string protocol;
        auto operator<=>(const DestinationKey&) const = default;
    };
    const DestinationKey& destinationKey(const QTableWidgetItem& cell) const;
    void setApplicationScope(ApplicationKey key, const QString& path);
    void setDestinationScope(DestinationKey key);
    void scopeActivityToApplication(ApplicationKey key, const QString& path);
    void scopeActivityToDestination(DestinationKey key);

    std::vector<ActivityRow> activityRows_;
    std::vector<std::size_t> visibleActivityRows_;
    std::vector<DestinationKey> visibleDestinations_;
    std::set<std::string> reportedHosts_;
    std::optional<ApplicationKey> scopedApplication_;
    std::optional<DestinationKey> scopedDestination_;
    std::optional<std::pair<std::int64_t, std::int64_t>> activityInterval_;
    std::map<std::string, int> ruleRowsByName_;
    std::map<RuleListSource, std::set<std::uint64_t>> listSourceRules_;
    std::optional<RuleListSource> scopedListSource_;
    bool listSourcesLimited_ = false;
    std::function<void()> closed_;
    QThread* exportWorker_ = nullptr;
    QAction* keepActivity_;
    bool historyFailed_ = false;
    QLabel* status_;
    QPushButton* showPrompt_;
    QTabWidget* tabs_;
    NetworkMonitor* monitor_;
    DestinationMap* destinationMap_;
    QWidget* activityPage_;
    QLineEdit* applicationFilter_;
    QTableWidget* applications_;
    QPushButton* viewActivity_;
    QWidget* applicationScopeBar_;
    QLineEdit* applicationScope_;
    QLineEdit* endpointFilter_;
    QTableWidget* destinations_;
    QPushButton* viewDestinationActivity_;
    QWidget* destinationScopeBar_;
    QLineEdit* destinationScope_;
    QLineEdit* executableFilter_;
    QLineEdit* destinationFilter_;
    QLineEdit* noteFilter_;
    QCheckBox* notesOnly_;
    QComboBox* actionFilter_;
    QComboBox* timeFilter_;
    QComboBox* hostFilter_;
    QTimer* activityTimeRefresh_;
    std::int64_t activityLatest_ = 0;
    ActivityTrend* activityTrend_;
    QTreeWidget* activityGroups_;
    QTableWidget* activity_;
    QPlainTextEdit* activityDetails_;
    QLabel* activityResults_;
    QPushButton* clearActivity_;
    QPushButton* findActivityRule_;
    QPushButton* draftActivityRule_;
    QPushButton* editActivityNote_;
    QPushButton* exportActivity_;
    QWidget* rulesPage_;
    ControlState controls_;
    QPointer<QDialog> controlConfirmation_;
    bool confirmingRule_ = false;
    bool hasPendingRequests_ = false;
    QAction* filteringStatus_;
    QAction* pauseFiltering_;
    QAction* resumeFiltering_;
    QPushButton* toggleRule_;
    QPushButton* ruleActivity_;
    QWidget* listSourceScopeBar_;
    QLineEdit* listSourceScope_;
    QTreeWidget* ruleCategories_;
    QLineEdit* ruleSearch_;
    QCheckBox* ruleListsOnly_;
    QLabel* ruleResults_;
    QTableWidget* rules_;
    class RuleLabel;
    RuleLabel* ruleTitle_;
    RuleLabel* ruleSummary_;
    QPlainTextEdit* ruleDetails_;
    QLineEdit* listSourceSearch_;
    QTableWidget* listSources_;
    QLabel* listSourceResults_;
    QPushButton* viewListRules_;
    QLineEdit* alertSearch_;
    QComboBox* alertSeverity_;
    QTableWidget* alerts_;
    QLabel* alertResults_;
    QPlainTextEdit* alertDetails_;
    QLabel* settingsSource_;
    QLabel* defaultAction_;
    QLabel* firewallBackend_;
    QLabel* processMonitor_;
    QLabel* interceptUnknown_;
    QLabel* daemonCounterStatus_;
    std::vector<QLabel*> daemonCounterValues_;
    bool systemFirewallReady_ = false;
    std::shared_ptr<const SystemFirewallSnapshot> systemFirewall_;
    QLabel* systemFirewallStatus_;
    QLineEdit* systemFirewallSearch_;
    QTableWidget* systemFirewallChains_;
    QLabel* systemFirewallResults_;
    QLabel* systemFirewallRulesLabel_;
    QTableWidget* systemFirewallRules_;
};
