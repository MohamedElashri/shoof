#include "dashboard.h"
#include "appearance.h"
#include <QShortcut>
#include <QTabBar>
#include "activity_trend.h"
#include "network_monitor.h"
#include "activity_export_file.h"
#include "activity_note.h"
#include "bandwidth_meter.h"
#include "blocklist_draft.h"
#include "country_map.h"
#include "rule_confirmation.h"
#include "rule_draft.h"
#include "theme_preferences.h"
#include "verdict_delegate.h"

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QContextMenuEvent>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileIconProvider>
#include <QFileSystemModel>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QMouseEvent>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QSortFilterProxyModel>
#include <QSplitter>
#include <QStatusBar>
#include <QStringList>
#include <QTabWidget>
#include <QTableWidget>
#include <QTextDocument>
#include <QThread>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <limits>
#include <map>
#include <memory>
#include <utility>

namespace {

constexpr int executableKeyRole = Qt::UserRole;
constexpr int executableUidRole = Qt::UserRole + 1;
constexpr int groupObservationRole = Qt::UserRole + 2;
constexpr int destinationIndexRole = Qt::UserRole;
constexpr int sortValueRole = Qt::UserRole;
constexpr int ruleUsesListRole = Qt::UserRole + 1;
constexpr int ruleDetailsRole = Qt::UserRole + 2;
constexpr int ruleEnabledRole = Qt::UserRole + 3;
constexpr int ruleMatchRole = Qt::UserRole + 4;
constexpr int ruleDurationRole = Qt::UserRole + 5;
constexpr int ruleCategoryRole = Qt::UserRole + 6;
constexpr int ruleStateRole = Qt::UserRole + 7;

constexpr std::array ruleCategories {"All rules", "Enabled", "Disabled", "Temporary", "Permanent", "Allow", "Deny"};
constexpr std::size_t listSourceLimit = 250;

enum class ActionFilter { All, Allowed, Denied, Other };

bool matchesReportedAction(ActionFilter filter, const std::string& action)
{
    switch (filter) {
    case ActionFilter::All:
        return true;
    case ActionFilter::Allowed:
        return action == "allow";
    case ActionFilter::Denied:
        return deniedAction(action);
    case ActionFilter::Other:
        return action != "allow" && !deniedAction(action);
    }
    return false;
}

struct CounterField {
    const char* label;
    const char* objectName;
    std::uint64_t DaemonCounters::*value;
};

constexpr std::array daemonCounterFields {
    CounterField {"Connections", "daemonConnections", &DaemonCounters::connections},
    CounterField {"Accepted", "daemonAccepted", &DaemonCounters::accepted},
    CounterField {"Dropped", "daemonDropped", &DaemonCounters::dropped},
    CounterField {"Ignored", "daemonIgnored", &DaemonCounters::ignored},
    CounterField {"DNS responses", "daemonDnsResponses", &DaemonCounters::dnsResponses},
    CounterField {"Rule hits", "daemonRuleHits", &DaemonCounters::ruleHits},
    CounterField {"Rule misses", "daemonRuleMisses", &DaemonCounters::ruleMisses},
    CounterField {"Reported rules", "daemonRuleCount", &DaemonCounters::ruleCount},
    CounterField {"Uptime (seconds)", "daemonUptimeSeconds", &DaemonCounters::uptimeSeconds},
};

QTableWidget* makeTable(const QString& name, const QStringList& headers, QWidget* parent)
{
    auto* table = new QTableWidget(0, headers.size(), parent);
    table->setAccessibleName(name);
    table->setHorizontalHeaderLabels(headers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setAlternatingRowColors(true);
    table->setShowGrid(false);
    table->verticalHeader()->hide();
    table->horizontalHeader()->setStretchLastSection(true);
    return table;
}

QTableWidgetItem* item(QTableWidget* table, int row, int column, const QString& text)
{
    auto* cell = new QTableWidgetItem(text);
    table->setItem(row, column, cell);
    return cell;
}

class NumericTableItem final : public QTableWidgetItem {
public:
    NumericTableItem(const QString& text, qint64 value) : QTableWidgetItem(text)
    {
        setData(sortValueRole, value);
    }

    bool operator<(const QTableWidgetItem& other) const override
    {
        return data(sortValueRole).toLongLong() < other.data(sortValueRole).toLongLong();
    }
};

void numericItem(QTableWidget* table, int row, int column, const QString& text, qint64 value)
{
    table->setItem(row, column, new NumericTableItem(text, value));
}

QString endpointAddress(const std::string& reportedAddress, std::uint32_t port)
{
    const auto address = QString::fromStdString(reportedAddress);
    if (address.isEmpty() || port == 0) {
        return address;
    }
    return address.contains(':') ? QString("[%1]:%2").arg(address, QString::number(port))
                                 : QString("%1:%2").arg(address, QString::number(port));
}

bool isNumericAddress(const std::string& address)
{
    if (address.size() >= INET6_ADDRSTRLEN || address.find('\0') != std::string::npos) {
        return false;
    }
    in_addr ipv4 {};
    in6_addr ipv6 {};
    return inet_pton(AF_INET, address.c_str(), &ipv4) == 1 ||
           inet_pton(AF_INET6, address.c_str(), &ipv6) == 1;
}

bool hasDestinationIdentity(const ActivityRow& row)
{
    return row.port <= 65535 && !row.protocol.empty() && row.protocol.size() <= 16 &&
           row.protocol.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") ==
               std::string::npos &&
           isNumericAddress(row.address);
}

bool hasExactReportedHost(const std::string& host)
{
    // Display text can contain escapes or an ellipsis. Those forms cannot identify a host.
    return !host.empty() && host.size() <= 255 && !host.starts_with('.') &&
           host.find("..") == std::string::npos &&
           host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._") ==
               std::string::npos;
}

QString destination(const ActivityRow& row)
{
    const auto address = endpointAddress(row.address, row.port);
    const auto host = QString::fromStdString(row.host);
    if (!host.isEmpty() && !address.isEmpty()) {
        return QString("%1 (%2)").arg(host, address);
    }
    return host.isEmpty() ? address : host;
}

QString intervalTimestamp(std::int64_t unixNano)
{
    constexpr auto nanosPerSecond = 1'000'000'000;
    const auto second = QDateTime::fromSecsSinceEpoch(unixNano / nanosPerSecond);
    return QString("%1.%2 %3").arg(second.toString("yyyy-MM-dd HH:mm:ss"))
        .arg(unixNano % nanosPerSecond, 9, 10, QLatin1Char('0')).arg(second.timeZoneAbbreviation());
}

QString displayUid(std::uint32_t uid)
{
    return uid == std::numeric_limits<std::uint32_t>::max() ? QString("Unknown") : QString::number(uid);
}

QJsonObject activityExportRow(const ActivityRow& row)
{
    return {
        {"observedAtUnixNs", row.unixNano > 0 ? QJsonValue(QString::number(row.unixNano)) : QJsonValue()},
        {"executable", QString::fromStdString(row.executable)},
        {"destinationHost", QString::fromStdString(row.host)},
        {"destinationIp", QString::fromStdString(row.address)},
        {"destinationPort", row.port != 0 ? QJsonValue(static_cast<qint64>(row.port)) : QJsonValue()},
        {"protocol", QString::fromStdString(row.protocol)},
        {"uid", row.uid != std::numeric_limits<std::uint32_t>::max()
                    ? QJsonValue(static_cast<qint64>(row.uid)) : QJsonValue()},
        {"action", QString::fromStdString(row.action)},
    };
}

// The Qt widget picker uses JIT regexes both for wildcard matching and for
// MIME type detection. A JSON-only export needs just a literal suffix check.
class JsonFileFilter final : public QSortFilterProxyModel {
public:
    using QSortFilterProxyModel::QSortFilterProxyModel;

    // Keep the filesystem model's directory ordering and numeric size sorting.
    void sort(int column, Qt::SortOrder order) override { sourceModel()->sort(column, order); }

private:
    bool filterAcceptsRow(int row, const QModelIndex& parent) const override
    {
        const auto* files = static_cast<QFileSystemModel*>(sourceModel());
        const auto entry = files->index(row, 0, parent);
        return files->isDir(entry) || files->fileName(entry).endsWith(".json", Qt::CaseInsensitive);
    }
};

class JsonFileIcons final : public QObject, public QFileIconProvider {
public:
    using QObject::QObject;

    QString type(const QFileInfo& file) const override
    {
        if (file.isDir()) return QFileIconProvider::type(file);
        return file.fileName().endsWith(".json", Qt::CaseInsensitive) ? "JSON file" : "File";
    }
};

QFileDialog* jsonExportDialog(QWidget* parent, const QString& title, const QString& fileName)
{
    auto* dialog = new QFileDialog(parent, title, QDir::homePath(), "JSON files (*.json)");
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setAcceptMode(QFileDialog::AcceptSave);
    dialog->setOption(QFileDialog::DontConfirmOverwrite);
    dialog->setOption(QFileDialog::DontResolveSymlinks);
    dialog->setDefaultSuffix("json");
    if (auto* files = dialog->findChild<QFileSystemModel*>()) {
        files->setIconProvider(new JsonFileIcons(files));
        files->setNameFilters({});
        dialog->setProxyModel(new JsonFileFilter(dialog));
        QObject::connect(dialog, &QFileDialog::filterSelected, files, [files] { files->setNameFilters({}); });
    }
    dialog->selectFile(fileName);
    return dialog;
}

} // namespace

// Rule names and DNS labels can be wider than the inspector even with word wrap.
class Dashboard::RuleLabel final : public QLabel {
public:
    explicit RuleLabel(QWidget* parent) : QLabel(parent)
    {
        setTextFormat(Qt::PlainText);
        setTextInteractionFlags(Qt::TextSelectableByMouse);
        setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    }

    void setFullText(const QString& text)
    {
        setAccessibleName(text);
        fitText();
    }

protected:
    void resizeEvent(QResizeEvent* event) override
    {
        QLabel::resizeEvent(event);
        fitText();
    }

    void changeEvent(QEvent* event) override
    {
        QLabel::changeEvent(event);
        if (event->type() == QEvent::FontChange || event->type() == QEvent::StyleChange) fitText();
    }

private:
    void fitText()
    {
        const auto full = accessibleName();
        auto lines = full.split('\n');
        for (auto& line : lines) {
            line = fontMetrics().elidedText(line, Qt::ElideMiddle, contentsRect().width() - 2);
        }
        setText(lines.join('\n'));
        setToolTip(text() == full ? QString() : Qt::convertFromPlainText(full));
    }
};

Dashboard::Dashboard(std::function<void()> showPrompt, std::function<void()> quit,
                     std::function<void()> clearActivity, std::function<void(bool)> saveActivity,
                     SaveActivityNote saveActivityNote, std::function<void()> closed)
    : closed_(std::move(closed))
{
    setWindowTitle("shoof");
    resize(960, 600);
    auto* file = menuBar()->addMenu("&File");
    keepActivity_ = file->addAction("Keep activity between launches...");
    keepActivity_->setObjectName("keepActivity");
    keepActivity_->setCheckable(true);
    keepActivity_->setEnabled(false);
    file->addAction("&Quit", QKeySequence::Quit, this, std::move(quit));
    auto* preferences = new ThemePreferences(menuBar());
    menuBar()->addMenu(preferences);
    auto* filtering = preferences->addMenu("Application &filtering");
    filteringStatus_ = filtering->addAction(QString());
    filteringStatus_->setObjectName("filteringStatus");
    filteringStatus_->setEnabled(false);
    pauseFiltering_ = filtering->addAction("&Pause application filtering...", this, [this] { confirmControl(false); });
    resumeFiltering_ = filtering->addAction("&Resume application filtering...", this, [this] { confirmControl(true); });
    pauseFiltering_->setObjectName("pauseFiltering");
    resumeFiltering_->setObjectName("resumeFiltering");
    pauseFiltering_->setEnabled(false);
    resumeFiltering_->setEnabled(false);
    connect(preferences, &ThemePreferences::appearanceChanged, this, &Dashboard::refreshActivity);
    auto* help = menuBar()->addMenu("&Help");
    auto* about = help->addAction("&About Shoof", this, &Dashboard::showAbout);
    about->setObjectName("aboutShoof");
    connect(keepActivity_, &QAction::triggered, this, [this, saveActivity = std::move(saveActivity)](bool enable) {
        keepActivity_->setChecked(!enable);
        auto* box = new QMessageBox(QMessageBox::Question,
                                    enable ? "Keep activity between launches" : "Turn off saved activity",
                                    enable
                                        ? "Save up to 250 new connection observations on this device, including "
                                          "executable paths, destinations, and any notes you add?"
                                        : "Remove the saved observations and return to session-only activity?",
                                    QMessageBox::Yes | QMessageBox::Cancel, this);
        box->button(QMessageBox::Yes)->setText(enable ? "Enable saving" : "Remove saved activity");
        box->setDefaultButton(QMessageBox::Cancel);
        box->setAttribute(Qt::WA_DeleteOnClose);
        connect(box, &QMessageBox::finished, this, [saveActivity, enable](int result) {
            if (result == QMessageBox::Yes) {
                saveActivity(enable);
            }
        });
        box->open();
    });

    auto* contents = new QWidget(this);
    auto* layout = new QVBoxLayout(contents);
    setCentralWidget(contents);

    layout->setContentsMargins(16, 13, 16, 13);
    layout->setSpacing(12);
    auto* statusBarPanel = new QWidget(contents);
    statusBarPanel->setObjectName("daemonStatusBar");
    auto* top = new QHBoxLayout(statusBarPanel);
    top->setContentsMargins(12, 8, 12, 8);
    auto* logo = new QLabel(statusBarPanel);
    logo->setPixmap(shoofIcon().pixmap(32, 32));
    top->addWidget(logo);
    auto* title = new QLabel("Shoof", statusBarPanel);
    title->setObjectName("dashboardTitle");
    top->addWidget(title);
    top->addSpacing(10);
    auto* monitor = new QPushButton("Monitor", statusBarPanel);
    monitor->setObjectName("openMonitor");
    monitor->setShortcut(QKeySequence("Ctrl+1"));
    monitor->setToolTip("Network monitor (Ctrl+1)");
    auto* rulesButton = new QPushButton("Rules", statusBarPanel);
    rulesButton->setObjectName("openRules");
    rulesButton->setShortcut(QKeySequence("Ctrl+2"));
    rulesButton->setToolTip("Rules (Ctrl+2)");
    auto* views = new QPushButton("Views", statusBarPanel);
    views->setObjectName("moreViews");
    auto* menu = new QMenu(views);
    views->setMenu(menu);
    for (auto* button : {monitor, rulesButton, views}) {
        button->setProperty("nav", true);
        button->setFocusPolicy(Qt::TabFocus);
        button->setCheckable(true);
        button->setAutoExclusive(true);
        top->addWidget(button);
    }
    status_ = new QLabel("Waiting for OpenSnitch", statusBarPanel);
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    status_->setProperty("muted", true);
    status_->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    top->addWidget(status_, 1);
    showPrompt_ = new QPushButton(statusBarPanel);
    showPrompt_->setObjectName("showPending");
    showPrompt_->hide();
    connect(showPrompt_, &QPushButton::clicked, this, std::move(showPrompt));
    top->addWidget(showPrompt_);
    layout->addWidget(statusBarPanel);

    tabs_ = new QTabWidget(contents);
    layout->addWidget(tabs_, 1);
    // Hidden pages contribute to the tab widget's minimum size. Let the wide
    // event log and tall daemon report scroll instead of resizing every view.
    const auto scrollable = [this](QWidget* page) {
        auto* area = new QScrollArea(tabs_);
        area->setFrameShape(QFrame::NoFrame);
        area->setWidgetResizable(true);
        area->setWidget(page);
        return area;
    };

    activityPage_ = new QWidget(tabs_);
    auto* activityLayout = new QVBoxLayout(activityPage_);
    activityLayout->setContentsMargins(2, 12, 2, 2);
    activityLayout->setSpacing(10);
    applicationScopeBar_ = new QWidget(activityPage_);
    auto* scopeLayout = new QHBoxLayout(applicationScopeBar_);
    scopeLayout->setContentsMargins(0, 0, 0, 0);
    applicationScope_ = new QLineEdit(applicationScopeBar_);
    applicationScope_->setReadOnly(true);
    applicationScope_->setAccessibleName("Selected application");
    auto* clearApplication = new QPushButton("Clear application", applicationScopeBar_);
    scopeLayout->addWidget(applicationScope_, 1);
    scopeLayout->addWidget(clearApplication);
    activityLayout->addWidget(applicationScopeBar_);
    applicationScopeBar_->hide();

    destinationScopeBar_ = new QWidget(activityPage_);
    auto* destinationScopeLayout = new QHBoxLayout(destinationScopeBar_);
    destinationScopeLayout->setContentsMargins(0, 0, 0, 0);
    destinationScope_ = new QLineEdit(destinationScopeBar_);
    destinationScope_->setReadOnly(true);
    destinationScope_->setAccessibleName("Selected destination");
    auto* clearDestination = new QPushButton("Clear destination", destinationScopeBar_);
    destinationScopeLayout->addWidget(destinationScope_, 1);
    destinationScopeLayout->addWidget(clearDestination);
    activityLayout->addWidget(destinationScopeBar_);
    destinationScopeBar_->hide();

    auto* searchFilters = new QHBoxLayout;
    executableFilter_ = new QLineEdit(activityPage_);
    destinationFilter_ = new QLineEdit(activityPage_);
    executableFilter_->setObjectName("activityExecutableFilter");
    destinationFilter_->setObjectName("activityDestinationFilter");
    executableFilter_->setClearButtonEnabled(true);
    destinationFilter_->setClearButtonEnabled(true);
    auto* executableLabel = new QLabel("&Executable", activityPage_);
    executableLabel->setBuddy(executableFilter_);
    searchFilters->addWidget(executableLabel);
    searchFilters->addWidget(executableFilter_, 2);
    auto* destinationLabel = new QLabel("&Destination", activityPage_);
    destinationLabel->setBuddy(destinationFilter_);
    searchFilters->addWidget(destinationLabel);
    searchFilters->addWidget(destinationFilter_, 3);
    auto* reportedFilters = new QHBoxLayout;
    noteFilter_ = new QLineEdit(activityPage_);
    noteFilter_->setObjectName("activityNoteFilter");
    noteFilter_->setClearButtonEnabled(true);
    auto* noteFilterLabel = new QLabel("N&ote contains", activityPage_);
    noteFilterLabel->setBuddy(noteFilter_);
    reportedFilters->addWidget(noteFilterLabel);
    reportedFilters->addWidget(noteFilter_, 1);
    notesOnly_ = new QCheckBox("Has note", activityPage_);
    notesOnly_->setObjectName("activityNotesOnly");
    reportedFilters->addWidget(notesOnly_);
    actionFilter_ = new QComboBox(activityPage_);
    actionFilter_->setObjectName("activityActionFilter");
    actionFilter_->addItems({"All actions", "Allowed", "Denied", "Other or unavailable"});
    actionFilter_->setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Fixed);
    auto* actionLabel = new QLabel("Reported act&ion", activityPage_);
    actionLabel->setBuddy(actionFilter_);
    reportedFilters->addWidget(actionLabel);
    reportedFilters->addWidget(actionFilter_);
    auto* timeLabel = new QLabel("&Time range", activityPage_);
    timeFilter_ = new QComboBox(activityPage_);
    timeFilter_->setObjectName("activityTimeFilter");
    timeFilter_->setSizeAdjustPolicy(QComboBox::AdjustToContents);
    timeFilter_->addItem("All time", 0);
    timeFilter_->addItem("Last 5 minutes", 5 * 60);
    timeFilter_->addItem("Last hour", 60 * 60);
    timeFilter_->addItem("Last 24 hours", 24 * 60 * 60);
    timeLabel->setBuddy(timeFilter_);
    reportedFilters->addWidget(timeLabel);
    reportedFilters->addWidget(timeFilter_);
    auto* hostLabel = new QLabel("Reported &host", activityPage_);
    hostFilter_ = new QComboBox(activityPage_);
    hostFilter_->setObjectName("activityHostFilter");
    hostFilter_->setToolTip("Match the exact hostname reported by OpenSnitch.");
    hostFilter_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    hostFilter_->setMinimumContentsLength(12);
    hostFilter_->addItem("All hosts");
    hostFilter_->view()->installEventFilter(this);
    hostFilter_->setEnabled(false);
    hostLabel->setBuddy(hostFilter_);
    searchFilters->addWidget(hostLabel);
    searchFilters->addWidget(hostFilter_, 1);
    activityLayout->addLayout(searchFilters);
    activityLayout->addLayout(reportedFilters);
    activityTimeRefresh_ = new QTimer(this);
    activityTimeRefresh_->setInterval(std::chrono::seconds(5));
    activityTrend_ = new ActivityTrend(activityPage_, [this](const std::optional<ActivityInterval>& interval) {
        if (interval) {
            const QSignalBlocker block(timeFilter_);
            if (!activityInterval_) {
                timeFilter_->addItem("Selected interval");
            }
            activityInterval_ = interval;
            const int selected = timeFilter_->count() - 1;
            const auto dates = QString("%1 to %2").arg(intervalTimestamp(interval->first),
                                                        intervalTimestamp(interval->second));
            timeFilter_->setItemData(selected, dates, Qt::ToolTipRole);
            timeFilter_->setCurrentIndex(selected);
            timeFilter_->setToolTip(dates);
        }
        refreshActivity();
    });
    activityLayout->addWidget(activityTrend_);
    auto* monitorPanels = new QSplitter(Qt::Horizontal, activityPage_);
    activityGroups_ = new QTreeWidget(monitorPanels);
    activityGroups_->setObjectName("activityGroups");
    activityGroups_->setAccessibleName("Activity by application and destination");
    activityGroups_->setHeaderLabels({"Application and destination", "Events"});
    activityGroups_->setAlternatingRowColors(true);
    activityGroups_->setUniformRowHeights(true);
    activityGroups_->setTextElideMode(Qt::ElideMiddle);
    activityGroups_->header()->setStretchLastSection(false);
    activityGroups_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    activityGroups_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    activityGroups_->setMinimumWidth(220);
    activityGroups_->setToolTip("Counts include all retained OpenSnitch observations.");
    auto* activityPanels = new QSplitter(Qt::Vertical, monitorPanels);
    activity_ = makeTable("Observed connections",
                          {"Observed at", "Executable", "Destination", "Protocol", "UID", "Action", "Note"},
                          activityPanels);
    activity_->installEventFilter(this);
    activity_->viewport()->installEventFilter(this);
    activity_->setColumnWidth(0, 164);
    activity_->setColumnWidth(1, 220);
    activity_->setColumnWidth(2, 190);
    activity_->setColumnWidth(3, 72);
    activity_->setColumnWidth(4, 65);
    activity_->setColumnWidth(5, 68);
    activityDetails_ = new QPlainTextEdit(activityPanels);
    activityDetails_->setAccessibleName("Selected observation details");
    activityDetails_->setReadOnly(true);
    activityDetails_->document()->setDocumentMargin(10);
    activityDetails_->setTabChangesFocus(true);
    activityDetails_->setPlaceholderText("Select an observation to inspect its details.");
    activityPanels->setChildrenCollapsible(false);
    activityPanels->setSizes({280, 180});
    activityDetails_->hide();
    monitorPanels->setChildrenCollapsible(false);
    monitorPanels->setStretchFactor(1, 1);
    monitorPanels->setSizes({265, 680});
    activityLayout->addWidget(monitorPanels, 1);
    auto* activityActions = new QHBoxLayout;
    clearActivity_ = new QPushButton("Clear recent activity...", activityPage_);
    clearActivity_->setEnabled(false);
    activityActions->addWidget(clearActivity_);
    activityActions->addStretch();
    activityResults_ = new QLabel("Showing 0 of 0 observations", activityPage_);
    activityResults_->setObjectName("activityResults");
    activityActions->addWidget(activityResults_);
    auto* showActivityDetails = new QPushButton("Details", activityPage_);
    showActivityDetails->setObjectName("showActivityDetails");
    showActivityDetails->setCheckable(true);
    activityActions->addWidget(showActivityDetails);
    findActivityRule_ = new QPushButton("Find reported rule", activityPage_);
    findActivityRule_->setObjectName("findActivityRule");
    findActivityRule_->setToolTip("Find the same name in the rule inventory OpenSnitch reported at connection.");
    findActivityRule_->setEnabled(false);
    activityActions->addWidget(findActivityRule_);
    draftActivityRule_ = new QPushButton("Draft rule...", activityPage_);
    draftActivityRule_->setObjectName("draftActivityRule");
    draftActivityRule_->setEnabled(false);
    activityActions->addWidget(draftActivityRule_);
    editActivityNote_ = new QPushButton("Edit &note...", activityPage_);
    editActivityNote_->setEnabled(false);
    activityActions->addWidget(editActivityNote_);
    exportActivity_ = new QPushButton("Export shown...", activityPage_);
    exportActivity_->setEnabled(false);
    activityActions->addWidget(exportActivity_);
    activityLayout->addLayout(activityActions);
    activityPage_ = scrollable(activityPage_);
    tabs_->addTab(activityPage_, "&Activity");

    auto* applicationsPage = new QWidget(tabs_);
    auto* applicationsLayout = new QVBoxLayout(applicationsPage);
    auto* applicationSearch = new QFormLayout;
    applicationFilter_ = new QLineEdit(applicationsPage);
    applicationFilter_->setObjectName("applicationFilter");
    applicationFilter_->setClearButtonEnabled(true);
    applicationSearch->addRow("&Find executable", applicationFilter_);
    applicationsLayout->addLayout(applicationSearch);
    applications_ = makeTable("Observed applications", {"Executable", "UID", "Observations", "Last observed"},
                              applicationsPage);
    applications_->setColumnWidth(0, 495);
    applications_->setColumnWidth(1, 84);
    applications_->setColumnWidth(2, 116);
    applications_->horizontalHeader()->setSortIndicator(0, Qt::AscendingOrder);
    applications_->setSortingEnabled(true);
    applicationsLayout->addWidget(applications_, 1);
    auto* applicationActions = new QHBoxLayout;
    applicationActions->addWidget(new QLabel("Counts cover recent logged activity.", applicationsPage), 1);
    viewActivity_ = new QPushButton("View activity", applicationsPage);
    viewActivity_->setEnabled(false);
    applicationActions->addWidget(viewActivity_);
    applicationsLayout->addLayout(applicationActions);
    tabs_->addTab(applicationsPage, "A&pplications");

    auto* destinationsPage = new QWidget(tabs_);
    auto* destinationsLayout = new QVBoxLayout(destinationsPage);
    auto* endpointSearch = new QFormLayout;
    endpointFilter_ = new QLineEdit(destinationsPage);
    endpointFilter_->setObjectName("endpointFilter");
    endpointFilter_->setClearButtonEnabled(true);
    endpointSearch->addRow("&Find destination", endpointFilter_);
    destinationsLayout->addLayout(endpointSearch);
    destinations_ = makeTable("Observed destinations", {"Address", "Port", "Protocol", "Observations", "Last observed"},
                              destinationsPage);
    destinations_->setColumnWidth(0, 325);
    destinations_->setColumnWidth(1, 100);
    destinations_->setColumnWidth(2, 100);
    destinations_->setColumnWidth(3, 116);
    destinations_->horizontalHeader()->setSortIndicator(0, Qt::AscendingOrder);
    destinations_->setSortingEnabled(true);
    destinationsLayout->addWidget(destinations_, 1);
    auto* destinationActions = new QHBoxLayout;
    destinationActions->addWidget(new QLabel("Counts cover recent logged activity.", destinationsPage), 1);
    viewDestinationActivity_ = new QPushButton("View destination activity", destinationsPage);
    viewDestinationActivity_->setEnabled(false);
    destinationActions->addWidget(viewDestinationActivity_);
    destinationsLayout->addLayout(destinationActions);
    tabs_->addTab(destinationsPage, "Des&tinations");

    rulesPage_ = new QWidget(tabs_);
    auto* rulesPageLayout = new QHBoxLayout(rulesPage_);
    auto* sidebar = new QVBoxLayout;
    ruleCategories_ = new QTreeWidget(rulesPage_);
    ruleCategories_->setObjectName("ruleCategories");
    ruleCategories_->setAccessibleName("Rule categories");
    ruleCategories_->setColumnCount(2);
    ruleCategories_->setHeaderHidden(true);
    ruleCategories_->setRootIsDecorated(false);
    ruleCategories_->setUniformRowHeights(true);
    ruleCategories_->header()->setStretchLastSection(false);
    ruleCategories_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    ruleCategories_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    const auto metrics = ruleCategories_->fontMetrics();
    ruleCategories_->setFixedWidth(metrics.horizontalAdvance("Permanent   1000") + 34);
    for (const auto* label : ruleCategories) {
        auto* entry = new QTreeWidgetItem(ruleCategories_, {label, "0"});
        entry->setTextAlignment(1, Qt::AlignRight | Qt::AlignVCenter);
        entry->setSizeHint(0, QSize(0, metrics.height() + 16));
    }
    ruleCategories_->setCurrentItem(ruleCategories_->topLevelItem(0));
    sidebar->addWidget(ruleCategories_, 1);
    ruleListsOnly_ = new QCheckBox("Blocklists only", rulesPage_);
    ruleListsOnly_->setToolTip("Show only rules that use lists in the selected category.");
    sidebar->addWidget(ruleListsOnly_);
    rulesPageLayout->addLayout(sidebar);
    auto* rulesLayout = new QVBoxLayout;
    rulesPageLayout->addLayout(rulesLayout, 1);
    listSourceScopeBar_ = new QWidget(rulesPage_);
    auto* listScopeLayout = new QHBoxLayout(listSourceScopeBar_);
    listScopeLayout->setContentsMargins(0, 0, 0, 0);
    listSourceScope_ = new QLineEdit(listSourceScopeBar_);
    listSourceScope_->setReadOnly(true);
    listSourceScope_->setAccessibleName("Selected list source");
    auto* clearListScope = new QPushButton("Clear list source", listSourceScopeBar_);
    listScopeLayout->addWidget(listSourceScope_, 1);
    listScopeLayout->addWidget(clearListScope);
    rulesLayout->addWidget(listSourceScopeBar_);
    listSourceScopeBar_->hide();
    auto* ruleFilters = new QHBoxLayout;
    ruleSearch_ = new QLineEdit(rulesPage_);
    ruleSearch_->setObjectName("ruleSearch");
    ruleSearch_->setAccessibleName("Search rules");
    ruleSearch_->setPlaceholderText("Search by app, destination, protocol or rule name");
    ruleSearch_->setClearButtonEnabled(true);
    ruleFilters->addWidget(ruleSearch_, 1);
    toggleRule_ = new QPushButton("Toggle rule...", rulesPage_);
    toggleRule_->setObjectName("toggleRule");
    toggleRule_->setEnabled(false);
    connect(toggleRule_, &QPushButton::clicked, this, [this] {
        const auto* name = rules_->item(rules_->currentRow(), 0);
        if (name && name->isSelected() && name->data(ruleEnabledRole).isValid()) {
            confirmControl(!name->data(ruleEnabledRole).toBool(), name->data(Qt::UserRole).toULongLong());
        }
    });
    auto* draftRuleButton = new QPushButton("Draft rule...", rulesPage_);
    draftRuleButton->setObjectName("draftRule");
    ruleFilters->addWidget(draftRuleButton);
    connect(draftRuleButton, &QPushButton::clicked, this, [this] { draftRule(); });
    rulesLayout->addLayout(ruleFilters);

    auto* rulePanels = new QSplitter(Qt::Vertical, rulesPage_);
    auto* ruleInventory = new QWidget(rulePanels);
    auto* ruleInventoryLayout = new QVBoxLayout(ruleInventory);
    ruleInventoryLayout->setContentsMargins(0, 0, 0, 0);
    rules_ = makeTable("Daemon rules", {"Name", "Verdict", "Duration", "Matches", "State"}, ruleInventory);
    rules_->setWordWrap(false);
    rules_->setItemDelegateForColumn(1, new VerdictDelegate(rules_));
    rules_->horizontalHeader()->setStretchLastSection(false);
    rules_->horizontalHeader()->moveSection(3, 0);
    rules_->horizontalHeader()->moveSection(1, 4);
    rules_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    rules_->setColumnWidth(0, 130);
    rules_->setColumnWidth(1, metrics.horizontalAdvance("Verdict") + 32);
    rules_->setColumnWidth(2, metrics.horizontalAdvance("Until restart") + 26);
    rules_->setColumnWidth(4, metrics.horizontalAdvance("Disabled") + 26);
    rules_->verticalHeader()->setDefaultSectionSize(metrics.height() + 20);
    ruleInventoryLayout->addWidget(rules_, 1);
    ruleResults_ = new QLabel("Showing 0 of 0 rules", ruleInventory);
    ruleResults_->setObjectName("ruleResults");
    ruleResults_->setTextFormat(Qt::PlainText);
    auto* inventoryFooter = new QHBoxLayout;
    inventoryFooter->addWidget(ruleResults_);
    auto* sourceNote = new QLabel("Inventory reported at connection", ruleInventory);
    sourceNote->setProperty("muted", true);
    inventoryFooter->addWidget(sourceNote, 1, Qt::AlignRight);
    ruleInventoryLayout->addLayout(inventoryFooter);

    auto* inspector = new QWidget(rulePanels);
    inspector->setObjectName("ruleInspector");
    auto* inspectorLayout = new QVBoxLayout(inspector);
    inspectorLayout->setContentsMargins(0, 0, 0, 0);
    auto* inspectorHeading = new QHBoxLayout;
    ruleTitle_ = new RuleLabel(inspector);
    ruleTitle_->setObjectName("ruleTitle");
    ruleTitle_->setFullText("Rule details");
    auto titleFont = ruleTitle_->font();
    titleFont.setBold(true);
    ruleTitle_->setFont(titleFont);
    inspectorHeading->addWidget(ruleTitle_, 1);
    ruleActivity_ = new QPushButton("Show activity", inspector);
    ruleActivity_->setObjectName("ruleActivity");
    ruleActivity_->setEnabled(false);
    connect(ruleActivity_, &QPushButton::clicked, this, [this] {
        for (const auto& [name, row] : ruleRowsByName_) {
            if (row >= 0 && row == rules_->currentRow()) {
                openMonitor();
                monitor_->filterRule(QString::fromStdString(name));
                return;
            }
        }
    });
    inspectorHeading->addWidget(ruleActivity_);
    inspectorHeading->addWidget(toggleRule_);
    inspectorLayout->addLayout(inspectorHeading);
    ruleSummary_ = new RuleLabel(inspector);
    ruleSummary_->setObjectName("ruleSummary");
    ruleSummary_->hide();
    inspectorLayout->addWidget(ruleSummary_);
    ruleDetails_ = new QPlainTextEdit(inspector);
    ruleDetails_->setAccessibleName("Selected rule details");
    ruleDetails_->setReadOnly(true);
    ruleDetails_->setPlaceholderText("Select a rule to inspect its reported conditions.");
    inspectorLayout->addWidget(ruleDetails_, 1);
    rulePanels->setChildrenCollapsible(false);
    rulePanels->setSizes({265, 190});
    rulesLayout->addWidget(rulePanels, 1);
    tabs_->addTab(rulesPage_, "&Rules");

    auto* listSourcesPage = new QWidget(tabs_);
    auto* listSourcesLayout = new QVBoxLayout(listSourcesPage);
    auto* listSourceSearchForm = new QFormLayout;
    listSourceSearch_ = new QLineEdit(listSourcesPage);
    listSourceSearch_->setObjectName("listSourceSearch");
    listSourceSearch_->setClearButtonEnabled(true);
    listSourceSearchForm->addRow("Search sour&ces", listSourceSearch_);
    listSourcesLayout->addLayout(listSourceSearchForm);
    listSources_ = makeTable("Reported rule list sources", {"Directory", "Predicate", "Rules"}, listSourcesPage);
    listSources_->setColumnWidth(0, 550);
    listSources_->setColumnWidth(1, 200);
    listSourcesLayout->addWidget(listSources_, 1);
    auto* listActions = new QHBoxLayout;
    listSourceResults_ = new QLabel("Showing 0 of 0 list sources", listSourcesPage);
    listSourceResults_->setObjectName("listSourceResults");
    listActions->addWidget(listSourceResults_, 1);
    viewListRules_ = new QPushButton("View rules", listSourcesPage);
    viewListRules_->setEnabled(false);
    listActions->addWidget(viewListRules_);
    auto* prepareList = new QPushButton("Prepare list...", listSourcesPage);
    prepareList->setObjectName("prepareBlocklist");
    listActions->addWidget(prepareList);
    connect(prepareList, &QPushButton::clicked, this, [this] { showBlocklistDraft(this); });
    listSourcesLayout->addLayout(listActions);
    tabs_->addTab(listSourcesPage, "List so&urces");

    auto* alertsPage = new QWidget(tabs_);
    auto* alertsLayout = new QVBoxLayout(alertsPage);
    auto* alertFilters = new QFormLayout;
    alertSearch_ = new QLineEdit(alertsPage);
    alertSearch_->setObjectName("alertSearch");
    alertSearch_->setClearButtonEnabled(true);
    alertFilters->addRow("Search messa&ges", alertSearch_);
    alertSeverity_ = new QComboBox(alertsPage);
    alertSeverity_->setObjectName("alertSeverity");
    alertSeverity_->addItems({"All severities", "Error", "Warning", "Info", "Alert"});
    alertSeverity_->setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Fixed);
    alertFilters->addRow("Se&verity", alertSeverity_);
    alertsLayout->addLayout(alertFilters);
    alerts_ = makeTable("Daemon alerts", {"Severity", "Message"}, alertsPage);
    alertsLayout->addWidget(alerts_, 1);
    alertResults_ = new QLabel("Showing 0 of 0 alerts", alertsPage);
    alertResults_->setObjectName("alertResults");
    alertsLayout->addWidget(alertResults_);
    alertDetails_ = new QPlainTextEdit(alertsPage);
    alertDetails_->setAccessibleName("Selected alert");
    alertDetails_->setReadOnly(true);
    alertDetails_->setTabChangesFocus(true);
    alertDetails_->setPlaceholderText("Select an alert to read its message.");
    alertDetails_->setMaximumHeight(100);
    alertsLayout->addWidget(alertDetails_);
    tabs_->addTab(alertsPage, "A&lerts");

    auto* settingsPage = new QWidget(tabs_);
    auto* settingsLayout = new QVBoxLayout(settingsPage);
    settingsSource_ = new QLabel(settingsPage);
    settingsSource_->setObjectName("daemonSettingsSource");
    settingsSource_->setTextFormat(Qt::PlainText);
    settingsSource_->setWordWrap(true);
    settingsLayout->addWidget(settingsSource_);

    auto* settingsForm = new QFormLayout;
    const auto addField = [](QFormLayout* form, QWidget* parent, const QString& name, const char* objectName) {
        auto* value = new QLabel(parent);
        value->setObjectName(objectName);
        value->setTextFormat(Qt::PlainText);
        value->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        form->addRow(name, value);
        return value;
    };
    defaultAction_ = addField(settingsForm, settingsPage, "Default action", "daemonDefaultAction");
    firewallBackend_ = addField(settingsForm, settingsPage, "Firewall backend", "daemonFirewallBackend");
    processMonitor_ = addField(settingsForm, settingsPage, "Process monitor", "daemonProcessMonitor");
    interceptUnknown_ = addField(settingsForm, settingsPage, "Intercept connections without an attributed process",
                                 "daemonInterceptUnknown");
    settingsLayout->addLayout(settingsForm);

    auto* counterBox = new QGroupBox("Daemon statistics", settingsPage);
    auto* counterLayout = new QVBoxLayout(counterBox);
    daemonCounterStatus_ = new QLabel(counterBox);
    daemonCounterStatus_->setObjectName("daemonCounterStatus");
    daemonCounterStatus_->setTextFormat(Qt::PlainText);
    daemonCounterStatus_->setWordWrap(true);
    counterLayout->addWidget(daemonCounterStatus_);
    auto* counterForm = new QFormLayout;
    for (const auto& field : daemonCounterFields) {
        daemonCounterValues_.push_back(addField(counterForm, counterBox, field.label, field.objectName));
    }
    counterLayout->addLayout(counterForm);
    settingsLayout->addWidget(counterBox);
    settingsLayout->addStretch();
    tabs_->addTab(scrollable(settingsPage), "Dae&mon");
    setDaemonSettings(nullptr);
    setDaemonCounters(std::nullopt, {});

    auto* systemFirewallPage = new QWidget(tabs_);
    auto* systemFirewallLayout = new QVBoxLayout(systemFirewallPage);
    systemFirewallStatus_ = new QLabel("Waiting for a verified OpenSnitch connection.", systemFirewallPage);
    systemFirewallStatus_->setObjectName("systemFirewallStatus");
    systemFirewallStatus_->setTextFormat(Qt::PlainText);
    systemFirewallStatus_->setWordWrap(true);
    systemFirewallLayout->addWidget(systemFirewallStatus_);
    auto* systemFirewallFilters = new QFormLayout;
    systemFirewallSearch_ = new QLineEdit(systemFirewallPage);
    systemFirewallSearch_->setObjectName("systemFirewallSearch");
    systemFirewallSearch_->setClearButtonEnabled(true);
    systemFirewallFilters->addRow("Search &entries", systemFirewallSearch_);
    systemFirewallLayout->addLayout(systemFirewallFilters);
    systemFirewallChains_ = makeTable("Reported system firewall chains",
                                      {"Family", "Table", "Chain", "Hook", "Policy", "Entry"},
                                      systemFirewallPage);
    systemFirewallChains_->setColumnWidth(0, 76);
    systemFirewallChains_->setColumnWidth(1, 150);
    systemFirewallChains_->setColumnWidth(2, 200);
    systemFirewallChains_->setColumnWidth(3, 135);
    systemFirewallLayout->addWidget(systemFirewallChains_, 2);
    systemFirewallResults_ = new QLabel("Showing 0 of 0 entries", systemFirewallPage);
    systemFirewallResults_->setObjectName("systemFirewallResults");
    systemFirewallLayout->addWidget(systemFirewallResults_);
    systemFirewallRulesLabel_ = new QLabel(systemFirewallPage);
    systemFirewallRulesLabel_->setObjectName("systemFirewallRulesLabel");
    systemFirewallRulesLabel_->setTextFormat(Qt::PlainText);
    systemFirewallRulesLabel_->hide();
    systemFirewallLayout->addWidget(systemFirewallRulesLabel_);
    systemFirewallRules_ = makeTable("Rules in selected system firewall entry",
                                     {"Description", "Target", "Configured state"}, systemFirewallPage);
    systemFirewallRules_->setColumnWidth(0, 530);
    systemFirewallRules_->setColumnWidth(1, 150);
    systemFirewallLayout->addWidget(systemFirewallRules_, 1);
    tabs_->addTab(systemFirewallPage, "S&ystem firewall");

    destinationMap_ = new DestinationMap(tabs_);
    tabs_->insertTab(tabs_->indexOf(activityPage_) + 1, destinationMap_, "Map");
    auto* bandwidthPage = new QWidget(tabs_);
    bandwidthPage->setObjectName("bandwidthPage");
    auto* bandwidthLayout = new QVBoxLayout(bandwidthPage);
    bandwidthLayout->setContentsMargins(0, 4, 0, 0);
    auto* bandwidthTitle = new QLabel("Bandwidth", bandwidthPage);
    bandwidthTitle->setProperty("heading", true);
    bandwidthLayout->addWidget(bandwidthTitle);
    auto* bandwidthSubtitle = new QLabel("System-wide download and upload over the last minute", bandwidthPage);
    bandwidthSubtitle->setProperty("muted", true);
    bandwidthSubtitle->setWordWrap(true);
    bandwidthLayout->addWidget(bandwidthSubtitle);
    bandwidthLayout->addWidget(new BandwidthMeter(bandwidthPage), 1);
    auto* bandwidthNote = new QLabel("VPN and virtual interfaces can count the same bytes twice.", bandwidthPage);
    bandwidthNote->setProperty("muted", true);
    bandwidthNote->setWordWrap(true);
    bandwidthLayout->addWidget(bandwidthNote);
    tabs_->insertTab(tabs_->indexOf(destinationMap_) + 1, bandwidthPage, "Bandwidth");

    tabs_->tabBar()->hide();
    for (int i = 0; i < tabs_->count(); ++i) {
        if (tabs_->widget(i) == rulesPage_) continue;
        const auto label = tabs_->widget(i) == activityPage_ ? "Event log" : tabs_->tabText(i);
        menu->addAction(label, this, [this, i] { tabs_->setCurrentIndex(i); });
    }
    monitor_ = new NetworkMonitor(activityRows_, tabs_);
    tabs_->addTab(monitor_, "Monitor");
    connect(preferences, &ThemePreferences::appearanceChanged, monitor_, &NetworkMonitor::refresh);
    connect(destinationMap_, &DestinationMap::countrySelected, this, [this](const QString& code) {
        monitor_->filterCountry(code);
        openMonitor();
    });
    connect(monitor, &QPushButton::clicked, this, &Dashboard::openMonitor);
    connect(rulesButton, &QPushButton::clicked, this, &Dashboard::openRules);
    connect(tabs_, &QTabWidget::currentChanged, this, [=, this](int index) {
        auto* page = tabs_->widget(index);
        auto* current = page == monitor_ ? monitor : page == rulesPage_ ? rulesButton : views;
        current->setChecked(true);
        views->setText(current != views ? "Views" : page == activityPage_ ? "Event log" : tabs_->tabText(index));
    });
    connect(new QShortcut(QKeySequence::Find, this), &QShortcut::activated, this, [this] {
        if (tabs_->currentWidget() == monitor_) {
            monitor_->focusSearch();
        } else if (tabs_->currentWidget() == rulesPage_) {
            ruleSearch_->setFocus();
            ruleSearch_->selectAll();
        } else if (tabs_->currentWidget() == activityPage_) {
            executableFilter_->setFocus();
            executableFilter_->selectAll();
        } else if (auto* search = tabs_->currentWidget()->findChild<QLineEdit*>()) {
            search->setFocus();
        }
    });
    connect(monitor_, &NetworkMonitor::eventsRequested, this, [this](std::uint64_t id) {
        if (id && std::ranges::find(activityRows_, id, &ActivityRow::id) == activityRows_.end()) {
            showNotice("This event is no longer in recent activity.");
            return;
        }
        clearApplicationScope();
        clearDestinationScope();
        showScopedActivity();
        for (std::size_t i = 0; id && i < visibleActivityRows_.size(); ++i) {
            if (activityRows_[visibleActivityRows_[i]].id == id) {
                activity_->setCurrentCell(static_cast<int>(i), 0);
                break;
            }
        }
    });
    connect(monitor_, &NetworkMonitor::draftRequested, this, [this](std::uint64_t id) {
        auto row = std::ranges::find(activityRows_, id, &ActivityRow::id);
        if (row != activityRows_.end()) draftRule(&*row);
    });
    connect(monitor_, &NetworkMonitor::ruleRequested, this, [this](std::uint64_t id) {
        auto row = std::ranges::find(activityRows_, id, &ActivityRow::id);
        if (row != activityRows_.end()) showRule(currentRuleRow(*row));
    });
    openMonitor();
    connect(systemFirewallSearch_, &QLineEdit::textChanged, this, &Dashboard::refreshSystemFirewallFilter);
    connect(systemFirewallChains_, &QTableWidget::itemSelectionChanged, this, &Dashboard::refreshSystemFirewallRules);

    connect(clearApplication, &QPushButton::clicked, this, [this] {
        clearApplicationScope();
        refreshActivity();
    });
    connect(applicationFilter_, &QLineEdit::textChanged, this, &Dashboard::refreshApplications);
    connect(applications_, &QTableWidget::itemSelectionChanged, this, [this] {
        const auto* selected = applications_->item(applications_->currentRow(), 0);
        viewActivity_->setEnabled(selected && selected->isSelected());
    });
    connect(applications_, &QTableWidget::cellActivated, this, &Dashboard::showApplicationActivity);
    connect(viewActivity_, &QPushButton::clicked, this, [this] {
        showApplicationActivity(applications_->currentRow());
    });
    connect(clearDestination, &QPushButton::clicked, this, [this] {
        clearDestinationScope();
        refreshActivity();
    });
    connect(endpointFilter_, &QLineEdit::textChanged, this, &Dashboard::refreshDestinations);
    connect(destinations_, &QTableWidget::itemSelectionChanged, this, [this] {
        const auto* selected = destinations_->item(destinations_->currentRow(), 0);
        viewDestinationActivity_->setEnabled(selected && selected->isSelected());
    });
    connect(destinations_, &QTableWidget::cellActivated, this, &Dashboard::showDestinationActivity);
    connect(viewDestinationActivity_, &QPushButton::clicked, this, [this] {
        showDestinationActivity(destinations_->currentRow());
    });
    connect(executableFilter_, &QLineEdit::textChanged, this, &Dashboard::refreshActivity);
    connect(destinationFilter_, &QLineEdit::textChanged, this, &Dashboard::refreshActivity);
    connect(noteFilter_, &QLineEdit::textChanged, this, &Dashboard::refreshActivity);
    connect(notesOnly_, &QCheckBox::toggled, this, &Dashboard::refreshActivity);
    connect(actionFilter_, &QComboBox::currentIndexChanged, this, &Dashboard::refreshActivity);
    connect(timeFilter_, &QComboBox::currentIndexChanged, this, [this](int index) {
        if (activityInterval_ && index != timeFilter_->count() - 1) {
            clearActivityInterval();
        }
        refreshActivity();
    });
    connect(hostFilter_, &QComboBox::currentIndexChanged, this, &Dashboard::refreshActivity);
    connect(activityTimeRefresh_, &QTimer::timeout, this, [this] {
        const auto now = QDateTime::currentMSecsSinceEpoch() * 1'000'000LL;
        if (timeFilter_->currentData().toInt() || std::ranges::any_of(visibleActivityRows_, [&](auto i) {
                const auto time = activityRows_[i].unixNano;
                return (time <= activityLatest_) != (time <= now);
            })) {
            refreshActivity();
        }
    });
    connect(activityGroups_, &QTreeWidget::currentItemChanged, this, &Dashboard::selectActivityGroup);
    connect(activity_, &QTableWidget::itemSelectionChanged, this, &Dashboard::refreshActivitySelection);
    connect(showActivityDetails, &QPushButton::toggled, this, [this](bool show) {
        activityDetails_->setVisible(show);
        refreshActivitySelection();
    });
    connect(findActivityRule_, &QPushButton::clicked, this, &Dashboard::showActivityRule);
    connect(draftActivityRule_, &QPushButton::clicked, this, [this] {
        if (const auto* row = selectedActivity()) {
            draftRule(row);
        }
    });
    connect(editActivityNote_, &QPushButton::clicked, this, [this, saveActivityNote = std::move(saveActivityNote)] {
        editActivityNote(saveActivityNote);
    });
    connect(exportActivity_, &QPushButton::clicked, this, &Dashboard::exportActivity);
    connect(clearActivity_, &QPushButton::clicked, this, [this, clearActivity = std::move(clearActivity)] {
        auto* box = new QMessageBox(QMessageBox::Question, "Clear recent activity",
                                    "Clear recent activity, including any saved observations and rows hidden by filters?",
                                    QMessageBox::Discard | QMessageBox::Cancel, this);
        box->button(QMessageBox::Discard)->setText("Clear activity");
        box->setDefaultButton(QMessageBox::Cancel);
        box->setAttribute(Qt::WA_DeleteOnClose);
        connect(box, &QMessageBox::finished, this, [this, clearActivity](int result) {
            if (result == QMessageBox::Discard) {
                clearActivity();
                setActivity({});
                showNotice(keepActivity_->isChecked() || !keepActivity_->isEnabled() || historyFailed_
                               ? "Clearing activity..." : "Recent activity cleared");
            }
        });
        box->open();
    });
    connect(ruleSearch_, &QLineEdit::textChanged, this, &Dashboard::refreshRuleFilter);
    connect(ruleCategories_, &QTreeWidget::currentItemChanged, this, &Dashboard::refreshRuleFilter);
    // Clicking empty space or Ctrl-clicking must not hide an active filter.
    for (auto* filters : {ruleCategories_, activityGroups_}) {
        connect(filters, &QTreeWidget::itemSelectionChanged, this, [filters] {
            if (auto* active = filters->currentItem(); active && filters->selectedItems().isEmpty()) {
                active->setSelected(true);
            }
        });
    }
    connect(ruleListsOnly_, &QCheckBox::toggled, this, &Dashboard::refreshRuleFilter);
    connect(rules_, &QTableWidget::itemSelectionChanged, this, &Dashboard::refreshRuleDetails);
    connect(clearListScope, &QPushButton::clicked, this, [this] {
        clearListSourceScope();
        refreshRuleFilter();
    });
    connect(listSourceSearch_, &QLineEdit::textChanged, this, &Dashboard::refreshListSources);
    connect(listSources_, &QTableWidget::itemSelectionChanged, this, [this] {
        const auto* selected = listSources_->item(listSources_->currentRow(), 0);
        viewListRules_->setEnabled(selected && selected->isSelected());
    });
    connect(listSources_, &QTableWidget::cellActivated, this, &Dashboard::showListRules);
    connect(viewListRules_, &QPushButton::clicked, this, [this] { showListRules(listSources_->currentRow()); });
    connect(alertSearch_, &QLineEdit::textChanged, this, &Dashboard::refreshAlertFilter);
    connect(alertSeverity_, &QComboBox::currentIndexChanged, this, &Dashboard::refreshAlertFilter);
    connect(alerts_, &QTableWidget::itemSelectionChanged, this, &Dashboard::refreshAlertDetails);
    refreshActivityGroups();
    syncActivityGroupSelection();
    refreshControls();
}

void Dashboard::setStatus(const QString& status)
{
    if (status_->text() != status) {
        status_->setText(status);
    }
}

void Dashboard::openMonitor()
{
    tabs_->setCurrentWidget(monitor_);
}

void Dashboard::openRules()
{
    tabs_->setCurrentWidget(rulesPage_);
}

void Dashboard::revealEvent(std::uint64_t id)
{
    openMonitor();
    present();
    const auto row = std::ranges::find(activityRows_, id, &ActivityRow::id);
    if (row != activityRows_.end()) monitor_->reveal(*row);
    else showNotice("This event is no longer in recent activity.");
}

void Dashboard::setPendingCount(int count)
{
    showPrompt_->setText(count == 1 ? "1 pending request" : QString("%1 pending requests").arg(count));
    showPrompt_->setVisible(count > 0);
    hasPendingRequests_ = count > 0;
    if (hasPendingRequests_ && controlConfirmation_) controlConfirmation_->reject();
    refreshControls();
}

void Dashboard::setActivity(const std::vector<ActivityRow>& activity)
{
    activityRows_ = activity;
    monitor_->refresh();
    destinationMap_->setActivity(activityRows_);
    clearActivity_->setEnabled(!activityRows_.empty() || historyFailed_);
    if (activityRows_.empty()) {
        clearApplicationScope();
        clearDestinationScope();
    }
    refreshApplications();
    refreshDestinations();
    refreshReportedHosts();
    refreshActivityGroups();
    // Restoring a selection must not scroll to it or expand a collapsed parent.
    activityGroups_->setAutoScroll(false);
    refreshActivity();
    activityGroups_->setAutoScroll(true);
}

void Dashboard::inspectApplication(const std::string& path, std::uint32_t uid)
{
    scopeActivityToApplication({path, uid}, QString::fromStdString(path));
    present();
}

void Dashboard::present()
{
    setWindowState(windowState() & ~Qt::WindowMinimized);
    show();
    raise();
    activateWindow();
}

void Dashboard::showAbout()
{
    if (!isVisible() || isMinimized()) {
        present();
    }

    auto* dialog = findChild<QDialog*>("aboutShoofDialog", Qt::FindDirectChildrenOnly);
    if (!dialog) {
        dialog = new QDialog(this);
        dialog->setObjectName("aboutShoofDialog");
        dialog->setWindowTitle("About Shoof");
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        auto* layout = new QVBoxLayout(dialog);
        layout->setContentsMargins(22, 20, 22, 20);
        layout->setSpacing(12);
        auto* header = new QHBoxLayout;
        if (!windowIcon().isNull()) {
            auto* icon = new QLabel(dialog);
            icon->setPixmap(windowIcon().pixmap(QSize(48, 48), devicePixelRatioF()));
            header->addWidget(icon);
        }
        auto* title = new QVBoxLayout;
        title->setSpacing(2);
        auto* name = new QLabel("Shoof", dialog);
        auto font = name->font();
        font.setBold(true);
        if (font.pointSizeF() > 0) {
            font.setPointSizeF(font.pointSizeF() + 7);
        }
        name->setFont(font);
        title->addWidget(name);
        auto* version = new QLabel(QString("Version %1").arg(QCoreApplication::applicationVersion()), dialog);
        version->setObjectName("aboutShoofVersion");
        version->setTextFormat(Qt::PlainText);
        version->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        version->setProperty("muted", true);
        title->addWidget(version);
        header->addLayout(title, 1);
        layout->addLayout(header);

        auto* description = new QLabel("A native Linux frontend for OpenSnitch.\n"
                                      "Shoof means \"look!\" in Egyptian Arabic.", dialog);
        description->setTextFormat(Qt::PlainText);
        layout->addWidget(description);
        auto* links = new QLabel(
            "<a href=\"https://github.com/MohamedElashri/shoof\">Project on GitHub</a>"
            " &nbsp; <a href=\"https://github.com/MohamedElashri/shoof/releases\">Releases</a>"
            " &nbsp; <a href=\"https://github.com/MohamedElashri/shoof/issues\">Report an issue</a>"
            "<br><a href=\"https://github.com/evilsocket/opensnitch\">OpenSnitch</a>"
            " &nbsp; <a href=\"https://github.com/MohamedElashri/shoof/blob/main/LICENSE\">GPL-3.0-or-later</a>"
            "<br>IP geolocation by <a href=\"https://db-ip.com/\">DB-IP</a> "
            "(<a href=\"https://creativecommons.org/licenses/by/4.0/\">CC BY 4.0</a>)"
            " &nbsp; Map by <a href=\"https://www.naturalearthdata.com/\">Natural Earth</a>",
            dialog);
        links->setObjectName("aboutShoofLinks");
        links->setTextFormat(Qt::RichText);
        links->setTextInteractionFlags(Qt::TextBrowserInteraction);
        links->setOpenExternalLinks(true);
        layout->addWidget(links);
        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, dialog);
        connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
        layout->addWidget(buttons);
    }
    dialog->showNormal();
    dialog->raise();
    dialog->activateWindow();
}

void Dashboard::setHistoryOptions(bool enabled, bool available, bool failed)
{
    keepActivity_->setChecked(enabled);
    keepActivity_->setEnabled(available);
    historyFailed_ = failed;
    clearActivity_->setEnabled(!activityRows_.empty() || failed);
}

void Dashboard::showNotice(const QString& message)
{
    statusBar()->showMessage(message, 10000);
}

void Dashboard::setAlerts(const std::vector<AlertRow>& alerts)
{
    const auto* selected = alerts_->item(alerts_->currentRow(), 0);
    const auto selectedId = selected && selected->isSelected() ? selected->data(Qt::UserRole) : QVariant();

    const QSignalBlocker block(alerts_);
    alerts_->setRowCount(0);
    alerts_->setRowCount(static_cast<int>(alerts.size()));
    int selectedRow = -1;
    for (int index = 0; index < alerts_->rowCount(); ++index) {
        const auto& row = alerts[static_cast<std::size_t>(index)];
        const auto id = QVariant::fromValue(static_cast<qulonglong>(row.id));
        item(alerts_, index, 0, QString::fromStdString(row.severity))->setData(Qt::UserRole, id);
        item(alerts_, index, 1, QString::fromStdString(row.message));
        if (selectedId.isValid() && selectedId == id) {
            selectedRow = index;
        }
    }
    if (selectedRow != -1) {
        alerts_->setCurrentCell(selectedRow, 0);
    }
    refreshAlertFilter();
}

void Dashboard::refreshAlertFilter()
{
    const auto query = alertSearch_->text().trimmed();
    const auto severity = alertSeverity_->currentText();
    const bool allSeverities = alertSeverity_->currentIndex() == 0;
    const int selectedRow = alerts_->currentRow();

    const QSignalBlocker block(alerts_);
    int visible = 0;
    for (int row = 0; row < alerts_->rowCount(); ++row) {
        const bool shown = (allSeverities || alerts_->item(row, 0)->text() == severity) &&
            alerts_->item(row, 1)->text().contains(query, Qt::CaseInsensitive);
        alerts_->setRowHidden(row, !shown);
        visible += shown;
    }
    if (selectedRow >= 0 && alerts_->isRowHidden(selectedRow)) {
        alerts_->clearSelection();
    }
    alertResults_->setText(QString("Showing %1 of %2 alerts").arg(visible).arg(alerts_->rowCount()));
    refreshAlertDetails();
}

void Dashboard::refreshAlertDetails()
{
    const int row = alerts_->currentRow();
    const auto* message = alerts_->item(row, 1);
    const auto details = message && message->isSelected() && !alerts_->isRowHidden(row) ? message->text() : QString();
    if (alertDetails_->toPlainText() != details) {
        alertDetails_->setPlainText(details);
    }
}

void Dashboard::setRules(const std::vector<RuleRow>& rules, bool truncated)
{
    if (controlConfirmation_ && confirmingRule_) controlConfirmation_->reject();
    const auto* selected = rules_->item(rules_->currentRow(), 0);
    const auto selectedId = selected && selected->isSelected() ? selected->data(Qt::UserRole) : QVariant();
    const QSignalBlocker block(rules_);
    ruleRowsByName_.clear();
    rules_->setRowCount(0);
    rules_->setRowCount(static_cast<int>(rules.size()));
    int selectedRow = -1;
    for (int index = 0; index < rules_->rowCount(); ++index) {
        const auto& row = rules[static_cast<std::size_t>(index)];
        auto* name = item(rules_, index, 0, QString::fromStdString(row.name));
        const auto id = QVariant::fromValue(static_cast<qulonglong>(row.id));
        name->setData(Qt::UserRole, id);
        name->setData(ruleUsesListRole, row.usesList);
        name->setData(ruleDetailsRole, QString::fromStdString(row.details));
        if (!truncated && row.controllableEnabled.has_value()) {
            name->setData(ruleEnabledRole, *row.controllableEnabled);
        }
        name->setData(ruleMatchRole, QString::fromStdString(row.match));
        name->setData(ruleDurationRole, QString::fromStdString(row.duration));
        name->setData(ruleStateRole, QString::fromStdString(row.state));
        const bool enabled = row.state.starts_with("Enabled");
        const bool disabled = row.state.starts_with("Disabled");
        const bool permanent = row.duration == "always";
        const std::array categories {
            true, enabled, disabled, !permanent && !row.duration.empty(), permanent,
            row.action == "allow", deniedAction(row.action),
        };
        static_assert(categories.size() == ruleCategories.size());
        int flags = 0;
        for (std::size_t category = 0; category < categories.size(); ++category) {
            if (categories[category]) {
                flags |= 1 << category;
            }
        }
        name->setData(ruleCategoryRole, flags);
        auto action = QString::fromStdString(row.action);
        if (!action.isEmpty()) {
            action[0] = action[0].toUpper();
        }
        item(rules_, index, 1, action);
        const auto duration = permanent ? "Permanent" : row.duration == "until restart" ? "Until restart" : row.duration;
        item(rules_, index, 2, QString::fromStdString(duration));
        item(rules_, index, 3, QString::fromStdString(row.summary.empty() ? row.match : row.summary));
        item(rules_, index, 4, enabled ? "Enabled" : disabled ? "Disabled" : QString::fromStdString(row.state));
        if (!truncated && !row.lookupName.empty()) {
            const auto [entry, inserted] = ruleRowsByName_.try_emplace(row.lookupName, index);
            if (!inserted) {
                entry->second = -1;
            }
        }
        if (selectedId.isValid() && selectedId == id) {
            selectedRow = index;
        }
    }
    if (selectedRow != -1) {
        rules_->setCurrentCell(selectedRow, 0);
    }
    monitor_->setRules(rules, truncated);
    setListSources(rules, truncated);
    refreshRuleFilter();
    refreshActivitySelection();
}

void Dashboard::setListSources(const std::vector<RuleRow>& rules, bool truncated)
{
    listSourceRules_.clear();
    listSourcesLimited_ = truncated;
    for (const auto& rule : rules) {
        listSourcesLimited_ |= rule.listSourcesLimited;
        for (const auto& source : rule.listSources) {
            if (listSourceRules_.size() == listSourceLimit && !listSourceRules_.contains(source)) {
                listSourcesLimited_ = true;
                continue;
            }
            listSourceRules_[source].insert(rule.id);
        }
    }
    if (scopedListSource_ && !listSourceRules_.contains(*scopedListSource_)) {
        clearListSourceScope();
    }
    refreshListSources();
}

std::optional<RuleListSource> Dashboard::listSourceAt(int row) const
{
    const auto* directory = listSources_->item(row, 0);
    if (!directory) {
        return std::nullopt;
    }
    return RuleListSource {directory->text().toStdString(), listSources_->item(row, 1)->text().toStdString()};
}

void Dashboard::refreshListSources()
{
    const auto current = listSources_->currentRow();
    const auto* selected = listSources_->item(current, 0);
    const auto previous = selected && selected->isSelected() ? listSourceAt(current) : std::nullopt;
    const auto query = listSourceSearch_->text().trimmed();
    const int scroll = listSources_->verticalScrollBar()->value();

    const QSignalBlocker block(listSources_);
    listSources_->setRowCount(0);
    listSources_->setRowCount(static_cast<int>(listSourceRules_.size()));
    int row = 0;
    int selectedRow = -1;
    for (const auto& [source, rules] : listSourceRules_) {
        const auto directory = QString::fromStdString(source.directory);
        const auto predicate = QString::fromStdString(source.predicate);
        if (!directory.contains(query, Qt::CaseInsensitive) && !predicate.contains(query, Qt::CaseInsensitive)) {
            continue;
        }
        item(listSources_, row, 0, directory);
        item(listSources_, row, 1, predicate);
        item(listSources_, row, 2, QString::number(rules.size()));
        if (previous == source) {
            selectedRow = row;
        }
        ++row;
    }
    listSources_->setRowCount(row);
    if (selectedRow != -1) {
        listSources_->setCurrentCell(selectedRow, 0);
    }
    listSources_->verticalScrollBar()->setValue(scroll);
    viewListRules_->setEnabled(selectedRow != -1);
    auto results = QString("Showing %1 of %2 list sources").arg(row).arg(listSourceRules_.size());
    if (listSourcesLimited_) {
        results += " | Some sources omitted";
    }
    listSourceResults_->setText(results);
}

void Dashboard::showListRules(int row)
{
    const auto source = listSourceAt(row);
    if (!source || !listSourceRules_.contains(*source)) {
        return;
    }
    scopedListSource_ = source;
    listSourceScope_->setText(QString("%1 (%2)").arg(QString::fromStdString(source->directory),
                                                     QString::fromStdString(source->predicate)));
    listSourceScopeBar_->show();
    const QSignalBlocker blockSearch(ruleSearch_);
    const QSignalBlocker blockLists(ruleListsOnly_);
    const QSignalBlocker blockCategories(ruleCategories_);
    ruleCategories_->setCurrentItem(ruleCategories_->topLevelItem(0));
    ruleSearch_->clear();
    ruleListsOnly_->setChecked(false);
    refreshRuleFilter();
    tabs_->setCurrentWidget(rulesPage_);
    rules_->setFocus();
}

void Dashboard::clearListSourceScope()
{
    scopedListSource_.reset();
    listSourceScope_->clear();
    listSourceScopeBar_->hide();
}

void Dashboard::refreshRuleFilter()
{
    const auto query = ruleSearch_->text().trimmed();
    const bool listsOnly = ruleListsOnly_->isChecked();
    const int category = std::max(0, ruleCategories_->indexOfTopLevelItem(ruleCategories_->currentItem()));
    const int selectedRow = rules_->currentRow();
    const auto source = scopedListSource_ ? listSourceRules_.find(*scopedListSource_) : listSourceRules_.end();
    const auto matchesSearch = [&](int row) {
        for (int column = 0; column < rules_->columnCount(); ++column) {
            if (rules_->item(row, column)->text().contains(query, Qt::CaseInsensitive)) {
                return true;
            }
        }
        const auto* name = rules_->item(row, 0);
        for (int role : {ruleMatchRole, ruleDurationRole, ruleStateRole, ruleDetailsRole}) {
            if (name->data(role).toString().contains(query, Qt::CaseInsensitive)) {
                return true;
            }
        }
        return false;
    };

    const QSignalBlocker block(rules_);
    std::array<int, ruleCategories.size()> counts {};
    int visible = 0;
    for (int row = 0; row < rules_->rowCount(); ++row) {
        const auto* rule = rules_->item(row, 0);
        const bool usesList = rule->data(ruleUsesListRole).toBool();
        const bool inScope = !scopedListSource_ ||
            (source != listSourceRules_.end() && source->second.contains(rule->data(Qt::UserRole).toULongLong()));
        const auto flags = rule->data(ruleCategoryRole).toInt();
        const bool matches = inScope && (!listsOnly || usesList) && (query.isEmpty() || matchesSearch(row));
        if (matches) {
            for (std::size_t i = 0; i < counts.size(); ++i) {
                counts[i] += (flags >> i) & 1;
            }
        }
        const bool shown = matches && (flags & (1 << category));
        rules_->setRowHidden(row, !shown);
        visible += shown;
    }
    if (selectedRow >= 0 && rules_->isRowHidden(selectedRow)) {
        rules_->clearSelection();
    }
    for (std::size_t i = 0; i < counts.size(); ++i) {
        ruleCategories_->topLevelItem(i)->setText(1, QString::number(counts[i]));
    }
    ruleResults_->setText(QString("Showing %1 of %2 rules").arg(visible).arg(rules_->rowCount()));
    refreshRuleDetails();
}

void Dashboard::refreshRuleDetails()
{
    const int row = rules_->currentRow();
    const auto* selected = rules_->item(row, 0);
    const bool visible = selected && selected->isSelected() && !rules_->isRowHidden(row);
    ruleActivity_->setEnabled(visible && std::ranges::any_of(ruleRowsByName_, [row](const auto& entry) {
        return entry.second == row;
    }));
    const auto enabled = visible ? selected->data(ruleEnabledRole) : QVariant();
    toggleRule_->setText(!enabled.isValid() ? "Toggle rule..." :
                         enabled.toBool() ? "Disable rule..." : "Enable rule...");
    toggleRule_->setEnabled(enabled.isValid() && controls_.session && !controls_.busy && !hasPendingRequests_);
    toggleRule_->setToolTip(enabled.isValid() ? "Change this rule in OpenSnitch" :
                            "Select a unique, fully reported simple rule lasting until restart or permanently.");
    const auto details = visible ? selected->data(ruleDetailsRole).toString() : QString();
    ruleTitle_->setFullText(visible ? selected->text() : "Rule details");
    QString summary;
    if (visible) {
        summary = QString("%1  |  %2  |  %3")
                      .arg(rules_->item(row, 1)->text(), rules_->item(row, 2)->text(),
                           selected->data(ruleStateRole).toString());
        const auto match = rules_->item(row, 3)->text();
        if (match != selected->data(ruleMatchRole).toString()) {
            summary += '\n' + match;
        }
    }
    ruleSummary_->setFullText(summary);
    ruleSummary_->setVisible(visible);
    if (ruleDetails_->toPlainText() != details) {
        ruleDetails_->setPlainText(details);
    }
}

void Dashboard::setControls(const ControlState& state)
{
    if (controls_ == state) {
        return;
    }
    if (controlConfirmation_ && (controls_.session != state.session ||
                                 controls_.interception != state.interception || controls_.busy != state.busy)) {
        controlConfirmation_->reject();
    }
    if (controls_.busy && controls_.session != state.session) {
        showNotice("OpenSnitch disconnected during a change. Check the rule or filtering state.");
    } else if (!state.notice.empty() && state.notice != controls_.notice) {
        showNotice(QString::fromStdString(state.notice));
    }
    controls_ = state;
    refreshControls();
}

void Dashboard::refreshControls()
{
    const auto& state = controls_;
    const bool supported = state.session && state.interception != Interception::Unavailable;
    pauseFiltering_->setEnabled(supported && !state.busy && !hasPendingRequests_ && state.interception != Interception::Paused);
    resumeFiltering_->setEnabled(supported && !state.busy && !hasPendingRequests_ && state.interception != Interception::Resumed);
    QString explanation;
    if (!state.session) explanation = "Waiting for OpenSnitch to connect.";
    else if (!supported) explanation = "Requires a running OpenSnitch 1.7.2 or 1.8.0 firewall.";
    else if (state.busy) explanation = state.notice.empty() ? "Waiting for OpenSnitch to acknowledge the change."
                                                            : QString::fromStdString(state.notice);
    else if (hasPendingRequests_) explanation = "Answer pending requests before changing filtering.";
    else if (state.interception == Interception::Unknown) explanation = "Current filtering state unknown.";
    filteringStatus_->setText(explanation);
    filteringStatus_->setVisible(!explanation.isEmpty());
    refreshRuleDetails();
}

void Dashboard::confirmControl(bool enable, std::optional<std::uint64_t> ruleId)
{
    if (controlConfirmation_ || !controls_.session || controls_.busy || hasPendingRequests_) {
        return;
    }
    if (isHidden() || isMinimized()) present();
    const auto confirm = [this, session = controls_.session, ruleId, enable](QDialog* dialog, int accepted) {
        controlConfirmation_ = dialog;
        confirmingRule_ = ruleId.has_value();
        connect(dialog, &QDialog::finished, this, [=, this](int result) {
            if (controlConfirmation_ != dialog) return;
            controlConfirmation_.clear();
            confirmingRule_ = false;
            if (result == accepted && controls_.session == session && !controls_.busy && !hasPendingRequests_) {
                emit controlRequested(session, ruleId, enable);
            }
        });
        dialog->open();
    };
    QString action;
    QString message;
    if (ruleId) {
        const int row = rules_->currentRow();
        action = enable ? "Enable rule" : "Disable rule";
        message = QString("%1 \"%2\"?\n\nAction: %3\nDuration: %4\n%5")
                      .arg(action, rules_->item(row, 0)->text(), rules_->item(row, 1)->text(),
                           rules_->item(row, 2)->text(), ruleDetails_->toPlainText());
        auto* dialog = ruleConfirmation(this, action, message, action,
            "OpenSnitch replaces the rule using this snapshot. This can overwrite external changes. "
            "Permanent changes are saved to disk.");
        confirm(dialog, QDialog::Accepted);
        return;
    } else {
        action = enable ? "Resume filtering" : "Pause filtering";
        message = enable
            ? "Resume OpenSnitch application filtering and process monitoring for all users? "
              "On iptables this can reset connection tracking."
            : "Pause OpenSnitch application filtering and process monitoring for all users? "
              "New connections can bypass application rules, including denials, until filtering resumes. "
              "Closing Shoof will not resume filtering.";
        if (enable && controls_.interception == Interception::Unknown) {
            message += "\n\nOpenSnitch did not report the interception state. Resume only if you know it is paused. "
                       "Enabling it twice can duplicate firewall rules.";
        }
    }
    auto* box = new QMessageBox(QMessageBox::Warning, action, QString(),
                                QMessageBox::Yes | QMessageBox::Cancel, this);
    box->setTextFormat(Qt::PlainText);
    box->setText(message);
    box->button(QMessageBox::Yes)->setText(action);
    box->setDefaultButton(QMessageBox::Cancel);
    box->setAttribute(Qt::WA_DeleteOnClose);
    confirm(box, QMessageBox::Yes);
}

void Dashboard::setDaemonSettings(const DaemonSettings* settings)
{
    const DaemonSettings empty;
    const auto& reported = settings ? *settings : empty;
    const bool hasValues = !reported.defaultAction.empty() || !reported.firewallBackend.empty() ||
                           !reported.processMonitor.empty() || reported.interceptUnknown.has_value();
    settingsSource_->setText(!settings ? "Waiting for a verified OpenSnitch connection."
                             : hasValues ? "Configuration file reported at connection."
                                         : "Configuration values unavailable for this connection.");
    const auto text = [](const std::string& value) {
        return value.empty() ? QString("Unavailable") : QString::fromStdString(value);
    };
    defaultAction_->setText(text(reported.defaultAction));
    firewallBackend_->setText(text(reported.firewallBackend));
    processMonitor_->setText(text(reported.processMonitor));
    const auto intercept = reported.interceptUnknown;
    interceptUnknown_->setText(intercept.has_value() ? (*intercept ? "Yes" : "No") : "Unavailable");
}

void Dashboard::setDaemonCounters(const std::optional<DaemonCounters>& counters,
                                  std::chrono::steady_clock::time_point now)
{
    for (std::size_t index = 0; index < daemonCounterFields.size(); ++index) {
        const auto field = daemonCounterFields[index].value;
        daemonCounterValues_[index]->setText(counters ? QString::number(static_cast<qulonglong>((*counters).*field))
                                                      : QString("Unavailable"));
    }
    if (counters) {
        const auto age = std::chrono::duration_cast<std::chrono::seconds>(now - counters->receivedAt).count();
        daemonCounterStatus_->setText(QString("OpenSnitch report received %1 s ago.").arg(std::max<std::int64_t>(0, age)));
    } else {
        daemonCounterStatus_->setText("Waiting for a verified OpenSnitch report.");
    }
}

void Dashboard::setSystemFirewall(bool ready, std::shared_ptr<const SystemFirewallSnapshot> snapshot)
{
    if (systemFirewallReady_ == ready && systemFirewall_ == snapshot) {
        return;
    }
    systemFirewallReady_ = ready;
    systemFirewall_ = ready ? std::move(snapshot) : nullptr;

    const QSignalBlocker block(systemFirewallChains_);
    systemFirewallChains_->setRowCount(0);
    if (systemFirewall_) {
        QString status = systemFirewall_->enabled
            ? "Reported at connection. System rules configured as enabled."
            : "Reported at connection. System rules configured as disabled.";
        if (systemFirewall_->truncated) {
            status += " Report exceeds display limits.";
        } else if (systemFirewall_->chains.empty()) {
            status += " Empty inventory.";
        }
        systemFirewallStatus_->setText(status);
        systemFirewallChains_->setRowCount(static_cast<int>(systemFirewall_->chains.size()));
        for (int index = 0; index < systemFirewallChains_->rowCount(); ++index) {
            const auto& chain = systemFirewall_->chains[static_cast<std::size_t>(index)];
            item(systemFirewallChains_, index, 0, QString::fromStdString(chain.family));
            item(systemFirewallChains_, index, 1, QString::fromStdString(chain.table));
            item(systemFirewallChains_, index, 2, QString::fromStdString(chain.chain));
            item(systemFirewallChains_, index, 3, QString::fromStdString(chain.hook));
            item(systemFirewallChains_, index, 4, QString::fromStdString(chain.policy));
            item(systemFirewallChains_, index, 5, chain.legacy ? "Legacy rule" : "Chain");
        }
    } else {
        systemFirewallStatus_->setText(ready ? "System firewall configuration unavailable for this connection."
                                             : "Waiting for a verified OpenSnitch connection.");
    }
    refreshSystemFirewallFilter();
    refreshSystemFirewallRules();
}

void Dashboard::refreshSystemFirewallFilter()
{
    const auto query = systemFirewallSearch_->text().trimmed();
    const auto matchesEntry = [&](int row) {
        for (int column = 0; column < systemFirewallChains_->columnCount(); ++column) {
            if (systemFirewallChains_->item(row, column)->text().contains(query, Qt::CaseInsensitive)) {
                return true;
            }
        }
        const auto& rules = systemFirewall_->chains[static_cast<std::size_t>(row)].rules;
        return std::ranges::any_of(rules, [&](const SystemFirewallRuleRow& rule) {
            return QString::fromStdString(rule.description).contains(query, Qt::CaseInsensitive) ||
                   QString::fromStdString(rule.target).contains(query, Qt::CaseInsensitive);
        });
    };

    const QSignalBlocker block(systemFirewallChains_);
    const int selectedRow = systemFirewallChains_->currentRow();
    const int entries = systemFirewallChains_->rowCount();
    int visible = 0;
    for (int row = 0; row < entries; ++row) {
        const bool shown = query.isEmpty() || matchesEntry(row);
        systemFirewallChains_->setRowHidden(row, !shown);
        visible += shown;
    }
    if (selectedRow >= 0 && systemFirewallChains_->isRowHidden(selectedRow)) {
        systemFirewallChains_->clearSelection();
        refreshSystemFirewallRules();
    }
    systemFirewallResults_->setText(QString("Showing %1 of %2 entries").arg(visible).arg(entries));
    systemFirewallRulesLabel_->setVisible(visible > 0);
}

void Dashboard::refreshSystemFirewallRules()
{
    systemFirewallRules_->setRowCount(0);
    const int row = systemFirewallChains_->currentRow();
    const auto* selected = systemFirewallChains_->item(row, 0);
    if (!selected || !selected->isSelected() || systemFirewallChains_->isRowHidden(row)) {
        systemFirewallRulesLabel_->setText("Select a chain or legacy entry to view its rules.");
        return;
    }

    const auto& chain = systemFirewall_->chains[static_cast<std::size_t>(row)];
    const auto& rules = chain.rules;
    systemFirewallRulesLabel_->setText(chain.rulesTruncated ? "Rule list limited for this entry."
                                      : rules.empty() ? "Empty rule list for this entry."
                                                      : "Rules in selected entry");
    systemFirewallRules_->setRowCount(static_cast<int>(rules.size()));
    for (int index = 0; index < systemFirewallRules_->rowCount(); ++index) {
        const auto& rule = rules[static_cast<std::size_t>(index)];
        item(systemFirewallRules_, index, 0, QString::fromStdString(rule.description));
        item(systemFirewallRules_, index, 1, QString::fromStdString(rule.target));
        item(systemFirewallRules_, index, 2, rule.enabled ? "Enabled" : "Disabled");
    }
}

void Dashboard::closeEvent(QCloseEvent* event)
{
    QMainWindow::closeEvent(event);
    if (event->isAccepted() && closed_) {
        closed_();
    }
}

bool Dashboard::eventFilter(QObject* watched, QEvent* event)
{
    if (event->type() == QEvent::Hide && watched == hostFilter_->view()) {
        // Let Qt commit the selected host before updating the popup's rows.
        QTimer::singleShot(0, this, [this] {
            refreshReportedHosts();
            refreshActivity();
        });
    }
    if (event->type() != QEvent::ContextMenu || (watched != activity_ && watched != activity_->viewport())) {
        return QMainWindow::eventFilter(watched, event);
    }

    const auto* context = static_cast<QContextMenuEvent*>(event);
    auto position = context->globalPos();
    if (context->reason() == QContextMenuEvent::Mouse) {
        auto* clicked = activity_->itemAt(activity_->viewport()->mapFromGlobal(position));
        if (!clicked) {
            return true;
        }
        activity_->setCurrentItem(clicked);
    } else {
        const auto* current = activity_->currentItem();
        if (!current) {
            return true;
        }
        activity_->scrollToItem(current);
        position = activity_->viewport()->mapToGlobal(activity_->visualItemRect(current).bottomLeft());
    }
    showActivityScopeMenu(position);
    return true;
}

void Dashboard::refreshApplications()
{
    struct Observation {
        QString path;
        int count;
        std::int64_t lastObserved;
    };

    std::map<ApplicationKey, Observation> grouped;
    for (const auto& row : activityRows_) {
        if (!row.executableKey.empty()) {
            auto entry = grouped.try_emplace({row.executableKey, row.uid},
                                             QString::fromStdString(row.executable), 0, row.unixNano).first;
            ++entry->second.count;
            entry->second.lastObserved = std::max(entry->second.lastObserved, row.unixNano);
        }
    }

    const auto* selected = applications_->item(applications_->currentRow(), 0);
    const auto selectedPath = selected && selected->isSelected() ? selected->data(executableKeyRole) : QVariant();
    const auto selectedUid = selected && selected->isSelected() ? selected->data(executableUidRole) : QVariant();
    const int scroll = applications_->verticalScrollBar()->value();
    const auto query = applicationFilter_->text().trimmed();

    const QSignalBlocker block(applications_);
    applications_->setSortingEnabled(false);
    applications_->setRowCount(0);
    applications_->setRowCount(static_cast<int>(grouped.size()));
    int rowIndex = 0;
    QTableWidgetItem* selectedItem = nullptr;
    for (const auto& [key, observation] : grouped) {
        if (!observation.path.contains(query, Qt::CaseInsensitive)) {
            continue;
        }
        auto* pathCell = item(applications_, rowIndex, 0, observation.path);
        pathCell->setData(executableKeyRole, QByteArray::fromStdString(key.first));
        pathCell->setData(executableUidRole, key.second);
        numericItem(applications_, rowIndex, 1, displayUid(key.second), key.second);
        numericItem(applications_, rowIndex, 2, QString::number(observation.count), observation.count);
        numericItem(applications_, rowIndex, 3, observedAt(observation.lastObserved), observation.lastObserved);
        if (selectedPath == pathCell->data(executableKeyRole) && selectedUid == pathCell->data(executableUidRole)) {
            selectedItem = pathCell;
        }
        ++rowIndex;
    }
    applications_->setRowCount(rowIndex);
    applications_->setSortingEnabled(true);
    if (selectedItem) {
        applications_->setCurrentItem(selectedItem);
    }
    applications_->verticalScrollBar()->setValue(scroll);
    viewActivity_->setEnabled(selectedItem != nullptr);
}

void Dashboard::refreshDestinations()
{
    struct Observation {
        int count = 0;
        std::int64_t lastObserved = 0;
    };

    std::map<DestinationKey, Observation> grouped;
    for (const auto& row : activityRows_) {
        if (!hasDestinationIdentity(row)) {
            continue;
        }
        auto& observation = grouped[{row.address, row.port, row.protocol}];
        ++observation.count;
        observation.lastObserved = std::max(observation.lastObserved, row.unixNano);
    }

    const auto* selected = destinations_->item(destinations_->currentRow(), 0);
    const auto selectedKey = selected && selected->isSelected() ? std::optional(destinationKey(*selected))
                                                                 : std::nullopt;
    const int scroll = destinations_->verticalScrollBar()->value();
    const auto query = endpointFilter_->text().trimmed();

    const QSignalBlocker block(destinations_);
    destinations_->setSortingEnabled(false);
    destinations_->setRowCount(0);
    destinations_->setRowCount(static_cast<int>(grouped.size()));
    visibleDestinations_.clear();
    QTableWidgetItem* selectedItem = nullptr;
    for (const auto& [key, observation] : grouped) {
        const auto protocol = QString::fromStdString(key.protocol);
        const auto endpoint = endpointAddress(key.address, key.port);
        if (!QString("%1 %2").arg(endpoint, protocol).contains(query, Qt::CaseInsensitive)) {
            continue;
        }
        const auto row = static_cast<int>(visibleDestinations_.size());
        visibleDestinations_.push_back(key);
        auto* addressCell = item(destinations_, row, 0, QString::fromStdString(key.address));
        addressCell->setData(destinationIndexRole, row);
        numericItem(destinations_, row, 1, key.port == 0 ? QString("Unavailable") : QString::number(key.port), key.port);
        item(destinations_, row, 2, protocol);
        numericItem(destinations_, row, 3, QString::number(observation.count), observation.count);
        numericItem(destinations_, row, 4, observedAt(observation.lastObserved), observation.lastObserved);
        if (selectedKey == key) {
            selectedItem = addressCell;
        }
    }
    destinations_->setRowCount(static_cast<int>(visibleDestinations_.size()));
    destinations_->setSortingEnabled(true);
    if (selectedItem) {
        destinations_->setCurrentItem(selectedItem);
    }
    destinations_->verticalScrollBar()->setValue(scroll);
    viewDestinationActivity_->setEnabled(selectedItem != nullptr);
}

const Dashboard::DestinationKey& Dashboard::destinationKey(const QTableWidgetItem& cell) const
{
    return visibleDestinations_[cell.data(destinationIndexRole).toInt()];
}

void Dashboard::refreshReportedHosts()
{
    if (hostFilter_->view()->isVisible()) return;
    std::set<std::string> hosts;
    for (const auto& row : activityRows_) {
        if (hasExactReportedHost(row.host)) {
            hosts.insert(row.host);
        }
    }
    if (hosts == reportedHosts_) {
        return;
    }

    reportedHosts_ = std::move(hosts);
    const auto selected = hostFilter_->currentData();
    const QSignalBlocker block(hostFilter_);
    while (hostFilter_->count() > 1) {
        hostFilter_->removeItem(hostFilter_->count() - 1);
    }
    for (const auto& host : reportedHosts_) {
        hostFilter_->addItem(QString::fromStdString(host), QByteArray::fromStdString(host));
    }
    hostFilter_->setCurrentIndex(std::max(0, hostFilter_->findData(selected)));
    hostFilter_->setEnabled(!reportedHosts_.empty());
}

void Dashboard::showApplicationActivity(int row)
{
    const auto* selected = applications_->item(row, 0);
    if (!selected) {
        return;
    }

    scopeActivityToApplication({selected->data(executableKeyRole).toByteArray().toStdString(),
                                selected->data(executableUidRole).toUInt()}, selected->text());
}

void Dashboard::showDestinationActivity(int row)
{
    const auto* selected = destinations_->item(row, 0);
    if (!selected) {
        return;
    }

    scopeActivityToDestination(destinationKey(*selected));
}

void Dashboard::scopeActivityToApplication(ApplicationKey key, const QString& path)
{
    clearDestinationScope();
    setApplicationScope(std::move(key), path);
    showScopedActivity();
}

void Dashboard::setApplicationScope(ApplicationKey key, const QString& path)
{
    applicationScope_->setText(QString("%1 (UID %2)").arg(path, displayUid(key.second)));
    scopedApplication_ = std::move(key);
    applicationScopeBar_->show();
}

void Dashboard::scopeActivityToDestination(DestinationKey key)
{
    clearApplicationScope();
    setDestinationScope(std::move(key));
    showScopedActivity();
}

void Dashboard::setDestinationScope(DestinationKey key)
{
    destinationScope_->setText(QString("%1 (%2)").arg(endpointAddress(key.address, key.port),
                                                       QString::fromStdString(key.protocol)));
    scopedDestination_ = std::move(key);
    destinationScopeBar_->show();
}

void Dashboard::showScopedActivity()
{
    const QSignalBlocker blockExecutable(executableFilter_);
    const QSignalBlocker blockDestination(destinationFilter_);
    const QSignalBlocker blockNote(noteFilter_);
    const QSignalBlocker blockNotesOnly(notesOnly_);
    const QSignalBlocker blockAction(actionFilter_);
    const QSignalBlocker blockTime(timeFilter_);
    const QSignalBlocker blockHost(hostFilter_);
    executableFilter_->clear();
    destinationFilter_->clear();
    noteFilter_->clear();
    notesOnly_->setChecked(false);
    actionFilter_->setCurrentIndex(static_cast<int>(ActionFilter::All));
    timeFilter_->setCurrentIndex(0);
    clearActivityInterval();
    hostFilter_->setCurrentIndex(0);
    refreshActivity();
    tabs_->setCurrentWidget(activityPage_);
    activity_->setFocus();
}

void Dashboard::clearActivityInterval()
{
    if (!activityInterval_) {
        return;
    }
    activityInterval_.reset();
    const QSignalBlocker block(timeFilter_);
    timeFilter_->removeItem(timeFilter_->count() - 1);
    timeFilter_->setToolTip({});
}

void Dashboard::clearApplicationScope()
{
    scopedApplication_.reset();
    applicationScope_->clear();
    applicationScopeBar_->hide();
}

void Dashboard::clearDestinationScope()
{
    scopedDestination_.reset();
    destinationScope_->clear();
    destinationScopeBar_->hide();
}

void Dashboard::refreshActivityGroups()
{
    struct Group {
        std::size_t firstRow;
        int count = 0;
    };
    struct Application {
        Group observations;
        std::map<DestinationKey, Group> destinations;
    };
    std::map<ApplicationKey, Application> applications;
    for (std::size_t index = 0; index < activityRows_.size(); ++index) {
        const auto& row = activityRows_[index];
        if (row.executableKey.empty()) {
            continue;
        }
        auto& application = applications.try_emplace({row.executableKey, row.uid}, Group {index}).first->second;
        ++application.observations.count;
        if (hasDestinationIdentity(row)) {
            auto& destination = application.destinations.try_emplace(
                DestinationKey {row.address, row.port, row.protocol}, Group {index}).first->second;
            ++destination.count;
        }
    }

    std::set<ApplicationKey> expanded;
    for (int index = 1; index < activityGroups_->topLevelItemCount(); ++index) {
        const auto* item = activityGroups_->topLevelItem(index);
        if (item->isExpanded()) {
            expanded.emplace(item->data(0, executableKeyRole).toByteArray().toStdString(),
                             item->data(0, executableUidRole).toUInt());
        }
    }
    const auto scroll = activityGroups_->verticalScrollBar()->value();
    const QSignalBlocker block(activityGroups_);
    activityGroups_->clear();
    new QTreeWidgetItem(activityGroups_, {"All activity", QString::number(activityRows_.size())});
    for (const auto& [key, application] : applications) {
        const auto& row = activityRows_[application.observations.firstRow];
        const auto path = QString::fromStdString(row.executable);
        const auto filename = path.section('/', -1);
        auto* app = new QTreeWidgetItem(activityGroups_,
            {QString("%1 (UID %2)").arg(filename.isEmpty() ? path : filename, displayUid(row.uid)),
             QString::number(application.observations.count)});
        app->setToolTip(0, QString("<qt>%1</qt>").arg(path.toHtmlEscaped()));
        app->setData(0, executableKeyRole, QByteArray::fromStdString(key.first));
        app->setData(0, executableUidRole, key.second);
        app->setData(0, groupObservationRole, static_cast<qulonglong>(application.observations.firstRow));
        for (const auto& [key, group] : application.destinations) {
            auto* endpoint = new QTreeWidgetItem(app,
                {QString("%1 (%2)").arg(endpointAddress(key.address, key.port),
                                       QString::fromStdString(key.protocol)), QString::number(group.count)});
            endpoint->setData(0, groupObservationRole, static_cast<qulonglong>(group.firstRow));
        }
        app->setExpanded(expanded.contains(key));
    }
    activityGroups_->verticalScrollBar()->setValue(scroll);
}

void Dashboard::selectActivityGroup(QTreeWidgetItem* item)
{
    if (!item) {
        return;
    }
    clearApplicationScope();
    clearDestinationScope();
    const auto index = item->data(0, groupObservationRole);
    if (index.isValid()) {
        const auto& row = activityRows_[index.toULongLong()];
        setApplicationScope({row.executableKey, row.uid}, QString::fromStdString(row.executable));
        if (item->parent()) {
            setDestinationScope({row.address, row.port, row.protocol});
        }
    }
    refreshActivity();
}

void Dashboard::syncActivityGroupSelection()
{
    const QSignalBlocker block(activityGroups_);
    if (!scopedApplication_) {
        activityGroups_->setCurrentItem(scopedDestination_ ? nullptr : activityGroups_->topLevelItem(0));
        return;
    }
    for (int index = 1; index < activityGroups_->topLevelItemCount(); ++index) {
        auto* app = activityGroups_->topLevelItem(index);
        if (app->data(0, executableKeyRole).toByteArray().toStdString() != scopedApplication_->first ||
            app->data(0, executableUidRole).toUInt() != scopedApplication_->second) {
            continue;
        }
        if (!scopedDestination_) {
            activityGroups_->setCurrentItem(app);
            return;
        }
        for (int child = 0; child < app->childCount(); ++child) {
            auto* endpoint = app->child(child);
            const auto& row = activityRows_[endpoint->data(0, groupObservationRole).toULongLong()];
            if (row.address == scopedDestination_->address && row.port == scopedDestination_->port &&
                row.protocol == scopedDestination_->protocol) {
                activityGroups_->setCurrentItem(endpoint);
                return;
            }
        }
        break;
    }
    activityGroups_->setCurrentItem(nullptr);
}

void Dashboard::refreshActivity()
{
    syncActivityGroupSelection();
    const auto* selected = activity_->item(activity_->currentRow(), 0);
    const auto selectedId = selected && selected->isSelected() ? selected->data(Qt::UserRole)
                                                               : QVariant();
    const int scroll = activity_->verticalScrollBar()->value();
    const auto executableText = executableFilter_->text().trimmed();
    const auto destinationText = destinationFilter_->text().trimmed();
    const auto noteText = noteFilter_->text().trimmed();
    const bool notesOnly = notesOnly_->isChecked();
    const auto action = static_cast<ActionFilter>(actionFilter_->currentIndex());
    const auto host = hostFilter_->currentData().toByteArray().toStdString();
    const auto timeRange = std::chrono::seconds(timeFilter_->currentData().toInt());
    const bool rollingTime = timeRange.count() != 0;
    const bool limitTime = rollingTime || activityInterval_.has_value();
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const auto latest = activityInterval_ ? activityInterval_->second
        : std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
    const auto earliest = activityInterval_ ? activityInterval_->first
        : std::chrono::duration_cast<std::chrono::nanoseconds>(now - timeRange).count();
    activityLatest_ = latest;
    if (activityInterval_ || activityRows_.empty()) {
        activityTimeRefresh_->stop();
    } else if (!activityTimeRefresh_->isActive()) {
        activityTimeRefresh_->start();
    }
    const QSignalBlocker block(activity_);
    activity_->setRowCount(0);
    activity_->setRowCount(static_cast<int>(activityRows_.size()));
    visibleActivityRows_.clear();
    std::vector<std::int64_t> timestamps;
    timestamps.reserve(activityRows_.size());
    int rowIndex = 0;
    int selectedRow = -1;
    const bool dark = palette().color(QPalette::Base).lightness() < 128;
    const QColor allowed(dark ? "#bac9ff" : "#334c96");
    const QColor denied(dark ? "#ffc0d0" : "#982f4c");
    for (std::size_t index = 0; index < activityRows_.size(); ++index) {
        const auto& row = activityRows_[index];
        if (!matchesReportedAction(action, row.action) || (!host.empty() && row.host != host) ||
            (limitTime && (row.unixNano <= 0 || row.unixNano < earliest || row.unixNano > latest))) {
            continue;
        }
        if (scopedApplication_ &&
            (row.executableKey != scopedApplication_->first || row.uid != scopedApplication_->second)) {
            continue;
        }
        if (scopedDestination_ &&
            (row.address != scopedDestination_->address || row.port != scopedDestination_->port ||
             row.protocol != scopedDestination_->protocol)) {
            continue;
        }
        const auto path = QString::fromStdString(row.executable);
        const auto endpoint = destination(row);
        const auto note = QString::fromStdString(row.note);
        if (!path.contains(executableText, Qt::CaseInsensitive) ||
            !endpoint.contains(destinationText, Qt::CaseInsensitive) ||
            (notesOnly && note.isEmpty()) || !note.contains(noteText, Qt::CaseInsensitive)) {
            continue;
        }
        visibleActivityRows_.push_back(index);
        if (row.unixNano > 0 && row.unixNano <= latest) {
            timestamps.push_back(row.unixNano);
        }
        const QVariant id = QVariant::fromValue(static_cast<qulonglong>(row.id));
        item(activity_, rowIndex, 0, observedAt(row.unixNano))->setData(Qt::UserRole, id);
        item(activity_, rowIndex, 1, path);
        item(activity_, rowIndex, 2, endpoint);
        item(activity_, rowIndex, 3, QString::fromStdString(row.protocol));
        item(activity_, rowIndex, 4, displayUid(row.uid));
        auto* verdict = item(activity_, rowIndex, 5, QString::fromStdString(row.action));
        if (row.action == "allow" || deniedAction(row.action)) {
            auto font = verdict->font();
            font.setBold(true);
            verdict->setFont(font);
            verdict->setForeground(row.action == "allow" ? allowed : denied);
        }
        item(activity_, rowIndex, 6, note);
        if (selectedId.isValid() && selectedId == id) {
            selectedRow = rowIndex;
        }
        ++rowIndex;
    }
    activity_->setRowCount(rowIndex);
    activityTrend_->setObservations(timestamps, limitTime, earliest, latest);
    activityResults_->setText(QString("Showing %1 of %2 observations").arg(rowIndex).arg(activityRows_.size()));
    if (selectedRow != -1) {
        activity_->setCurrentCell(selectedRow, 0);
    }
    activity_->verticalScrollBar()->setValue(scroll);
    refreshActivitySelection();
    exportActivity_->setEnabled(!visibleActivityRows_.empty() && !exportWorker_);
}

const ActivityRow* Dashboard::selectedActivity() const
{
    const auto row = activity_->currentRow();
    const auto* cell = activity_->item(row, 0);
    return cell && cell->isSelected() ? &activityRows_[visibleActivityRows_[row]] : nullptr;
}

int Dashboard::currentRuleRow(const ActivityRow& activity) const
{
    const auto match = ruleRowsByName_.find(activity.ruleName);
    return match == ruleRowsByName_.end() ? -1 : match->second;
}

void Dashboard::showActivityRule()
{
    const auto* activity = selectedActivity();
    if (activity) showRule(currentRuleRow(*activity));
}

void Dashboard::showRule(int row)
{
    if (row < 0) {
        return;
    }

    clearListSourceScope();
    const QSignalBlocker blockSearch(ruleSearch_);
    const QSignalBlocker blockLists(ruleListsOnly_);
    const QSignalBlocker blockCategories(ruleCategories_);
    ruleCategories_->setCurrentItem(ruleCategories_->topLevelItem(0));
    ruleSearch_->clear();
    ruleListsOnly_->setChecked(false);
    refreshRuleFilter();
    tabs_->setCurrentWidget(rulesPage_);
    rules_->setCurrentCell(row, 0);
    rules_->scrollToItem(rules_->item(row, 0));
    rules_->setFocus();
}

void Dashboard::showActivityScopeMenu(const QPoint& position)
{
    const auto* row = selectedActivity();
    if (!row) {
        return;
    }

    auto* menu = new QMenu(activity_);
    menu->setObjectName("activityScopeMenu");
    connect(menu, &QMenu::aboutToHide, menu, &QObject::deleteLater);
    const auto stillSelected = [this, id = row->id] {
        const auto* selected = selectedActivity();
        return selected && selected->id == id ? selected : nullptr;
    };
    auto* application = menu->addAction("Filter by this application", menu, [this, stillSelected] {
        if (const auto* selected = stillSelected()) {
            scopeActivityToApplication({selected->executableKey, selected->uid},
                                       QString::fromStdString(selected->executable));
        }
    });
    application->setEnabled(!row->executableKey.empty());
    auto* destination = menu->addAction("Filter by this destination", menu, [this, stillSelected] {
        if (const auto* selected = stillSelected()) {
            scopeActivityToDestination({selected->address, selected->port, selected->protocol});
        }
    });
    destination->setEnabled(hasDestinationIdentity(*row));
    auto* host = menu->addAction("Filter by this reported host", menu, [this, stillSelected] {
        if (const auto* selected = stillSelected(); selected && hasExactReportedHost(selected->host)) {
            const auto key = QByteArray::fromStdString(selected->host);
            hostFilter_->setCurrentIndex(hostFilter_->findData(key));
        }
    });
    host->setEnabled(hasExactReportedHost(row->host));
    menu->addSeparator();
    menu->addAction("Draft rule for this connection...", menu, [this, stillSelected] {
        if (const auto* selected = stillSelected()) {
            draftRule(selected);
        }
    });
    menu->popup(position);
}

void Dashboard::refreshActivitySelection()
{
    const auto* row = selectedActivity();
    editActivityNote_->setEnabled(row != nullptr);
    draftActivityRule_->setEnabled(row != nullptr);
    findActivityRule_->setEnabled(row && currentRuleRow(*row) >= 0);
    if (!row || activityDetails_->isHidden()) {
        activityDetails_->clear();
        return;
    }

    const auto reported = [](const std::string& value) {
        return value.empty() ? QString("Unavailable") : QString::fromStdString(value);
    };
    const auto reportedNumber = [](std::uint32_t value) {
        return value == 0 ? QString("Unavailable") : QString::number(value);
    };
    const auto timestamp = observedAt(row->unixNano);
    const auto details = QStringList {
        QString("Observed at: %1").arg(timestamp.isEmpty() ? QString("Unavailable") : timestamp),
        QString("Executable: %1").arg(reported(row->executable)),
        QString("UID: %1").arg(displayUid(row->uid)),
        QString("Process ID: %1").arg(reportedNumber(row->processId)),
        QString("Source address: %1").arg(reported(row->sourceAddress)),
        QString("Source port: %1").arg(reportedNumber(row->sourcePort)),
        QString("Destination host: %1").arg(reported(row->host)),
        QString("Destination address: %1").arg(reported(row->address)),
        QString("Destination port: %1").arg(reportedNumber(row->port)),
        QString("Protocol: %1").arg(reported(row->protocol)),
        QString("Reported action: %1").arg(reported(row->action)),
        QString("Reported rule: %1").arg(reported(row->ruleName)),
        QString("Local note: %1").arg(row->note.empty() ? QString("None") : QString::fromStdString(row->note)),
    }.join('\n');
    if (activityDetails_->toPlainText() != details) {
        activityDetails_->setPlainText(details);
    }
}

void Dashboard::editActivityNote(const SaveActivityNote& saveNote)
{
    const auto* row = selectedActivity();
    if (!row) {
        return;
    }

    auto* dialog = new QDialog(this);
    dialog->setObjectName("activityNoteDialog");
    dialog->setWindowTitle("Edit activity note");
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    auto* layout = new QVBoxLayout(dialog);
    auto* note = new QLineEdit(dialog);
    note->setObjectName("activityNoteText");
    note->setAccessibleName("Activity note");
    note->setMaxLength(activityNoteLimit + 1);
    note->setText(QString::fromStdString(row->note));
    layout->addWidget(note);
    auto* hint = new QLabel("Clear the field to remove the note.", dialog);
    layout->addWidget(hint);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, dialog);
    buttons->button(QDialogButtonBox::Cancel)->setDefault(true);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, dialog, [this, id = row->id, note, hint, dialog, saveNote] {
        const auto text = note->text().toStdString();
        if (!validActivityNote(text)) {
            hint->setText("Use a single line of up to 256 characters without control characters.");
            return;
        }
        const auto trimmed = note->text().trimmed();
        if (!saveNote(id, trimmed.toStdString())) {
            hint->setText("This observation is no longer available.");
            return;
        }
        dialog->accept();
        showNotice(trimmed.isEmpty() ? "Note cleared" : "Note updated");
    });
    dialog->resize(470, dialog->sizeHint().height());
    note->setFocus();
    note->selectAll();
    dialog->open();
}

void Dashboard::draftRule(const ActivityRow* row)
{
    auto* dialog = new QDialog(this);
    dialog->setObjectName("ruleDraftDialog");
    dialog->setWindowTitle("Draft a rule");
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    auto* layout = new QVBoxLayout(dialog);
    auto* description = new QLabel("Every scope matches the executable and user below. "
                                   "Save a disabled rule to import and review in OpenSnitch.", dialog);
    description->setWordWrap(true);
    layout->addWidget(description);

    auto* fields = new QFormLayout;
    auto* executable = new QLineEdit(dialog);
    executable->setObjectName("ruleDraftExecutable");
    executable->setMaxLength(4097);
    fields->addRow("&Executable path", executable);
    auto* uid = new QLineEdit(dialog);
    uid->setObjectName("ruleDraftUid");
    uid->setMaxLength(11);
    fields->addRow("User &ID", uid);
    auto* scope = new QComboBox(dialog);
    scope->setObjectName("ruleDraftScope");
    scope->addItem("IP, protocol and port", static_cast<int>(RuleScope::ExactConnection));
    scope->addItem("Hostname, protocol and port (any IP)", static_cast<int>(RuleScope::ReportedHost));
    scope->addItem("Protocol and port, any destination", static_cast<int>(RuleScope::ProtocolPort));
    scope->addItem("Protocol, any destination and port", static_cast<int>(RuleScope::AnyDestination));
    scope->addItem("App, any protocol and destination", static_cast<int>(RuleScope::Application));
    fields->addRow("Rule &scope", scope);
    auto* protocol = new QComboBox(dialog);
    protocol->setObjectName("ruleDraftProtocol");
    protocol->addItems({"tcp", "udp"});
    fields->addRow("&Protocol", protocol);
    auto* address = new QLineEdit(dialog);
    address->setObjectName("ruleDraftAddress");
    address->setMaxLength(INET6_ADDRSTRLEN);
    fields->addRow("Destination IP &address", address);
    auto* host = new QLineEdit(dialog);
    host->setObjectName("ruleDraftHost");
    host->setMaxLength(254);
    fields->addRow("Destination &hostname", host);
    auto* port = new QLineEdit(dialog);
    port->setObjectName("ruleDraftPort");
    port->setMaxLength(11);
    fields->addRow("Destination po&rt", port);
    auto* action = new QComboBox(dialog);
    action->setObjectName("ruleDraftAction");
    action->addItem("Deny", false);
    action->addItem("Allow", true);
    fields->addRow("Rule ac&tion", action);
    layout->addLayout(fields);
    if (row) {
        if (row->executable == row->executableKey) {
            executable->setText(QString::fromStdString(row->executableKey));
        }
        if (row->uid != std::numeric_limits<std::uint32_t>::max()) {
            uid->setText(QString::number(row->uid));
        }
        protocol->setCurrentIndex(protocol->findText(QString::fromStdString(row->protocol)));
        address->setText(QString::fromStdString(row->address));
        if (validReportedHost(row->host)) {
            host->setText(QString::fromStdString(row->host));
        }
        port->setText(QString::number(row->port));
    }

    auto* error = new QLabel(dialog);
    error->setObjectName("ruleDraftError");
    error->setTextFormat(Qt::PlainText);
    error->setWordWrap(true);
    for (auto* field : {executable, uid, address, host, port}) {
        connect(field, &QLineEdit::textChanged, error, &QLabel::clear);
    }
    connect(protocol, &QComboBox::currentIndexChanged, error, &QLabel::clear);
    layout->addWidget(error);
    const auto selectedScope = [scope] { return static_cast<RuleScope>(scope->currentData().toInt()); };
    const auto updateFields = [=] {
        const auto match = selectedScope();
        protocol->setEnabled(match != RuleScope::Application);
        fields->setRowVisible(address, match == RuleScope::ExactConnection);
        fields->setRowVisible(host, match == RuleScope::ReportedHost);
        port->setEnabled(match != RuleScope::Application && match != RuleScope::AnyDestination);
        error->clear();
    };
    connect(scope, &QComboBox::currentIndexChanged, dialog, updateFields);
    updateFields();
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, dialog);
    auto* save = buttons->addButton("Save draft...", QDialogButtonBox::ActionRole);
    save->setObjectName("saveRuleDraft");
    save->setAutoDefault(false);
    buttons->button(QDialogButtonBox::Cancel)->setDefault(true);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
    connect(save, &QPushButton::clicked, dialog, [=, this] {
        const auto match = selectedScope();
        const auto target = match == RuleScope::ReportedHost ? host->text() : address->text();
        const auto result = makeRuleDraft({executable->text(), uid->text(), protocol->currentText(),
                                           target, port->text(), action->currentData().toBool(), match});
        error->setText(result.error);
        if (!result.error.isEmpty()) {
            return;
        }
        auto* output = jsonExportDialog(dialog, "Save disabled OpenSnitch rule", result.fileName);
        output->setObjectName("ruleDraftExportDialog");
        connect(output, &QFileDialog::fileSelected, this, [this, json = result.json](const QString& path) {
            saveExport(path, json, "Writing rule draft...", "Disabled rule draft saved");
        });
        output->open();
    });
    dialog->resize(480, dialog->sizeHint().height());
    executable->setFocus();
    dialog->open();
}

void Dashboard::exportActivity()
{
    QJsonArray rows;
    for (const auto index : visibleActivityRows_) {
        rows.append(activityExportRow(activityRows_[index]));
    }

    auto* dialog = jsonExportDialog(this, QString("Export activity (%1)").arg(rows.size()), "shoof-activity.json");
    dialog->setObjectName("activityExportDialog");
    dialog->setWindowModality(Qt::WindowModal);
    connect(dialog, &QFileDialog::fileSelected, this,
            [this, json = QJsonDocument(rows).toJson()](const QString& path) {
                saveExport(path, json, "Exporting activity...", "Activity exported");
            });
    dialog->open();
}

void Dashboard::saveExport(const QString& path, const QByteArray& json, const QString& progress,
                           const QString& success)
{
    if (exportWorker_) {
        showNotice("Another export is in progress.");
        return;
    }
    exportActivity_->setEnabled(false);
    statusBar()->showMessage(progress);
    auto result = std::make_shared<QString>();
    auto* worker = QThread::create([path, json, result] {
        *result = writePrivateExport(path, json);
    });
    exportWorker_ = worker;
    worker->setParent(this);
    connect(worker, &QThread::finished, this, [this, worker, result, success] {
        exportWorker_ = nullptr;
        exportActivity_->setEnabled(!visibleActivityRows_.empty());
        statusBar()->showMessage(result->isEmpty() ? success : *result, 10000);
        worker->deleteLater();
    });
    worker->start();
}
