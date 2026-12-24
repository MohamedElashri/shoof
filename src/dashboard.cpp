#include "dashboard.h"
#include "activity_export_file.h"
#include "activity_note.h"
#include "blocklist_draft.h"
#include "rule_draft.h"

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
#include <QScrollBar>
#include <QSignalBlocker>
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
constexpr std::size_t listSourceLimit = 250;

enum class ActionFilter { All, Allowed, Denied, Other };
using ActivityInterval = std::pair<std::int64_t, std::int64_t>;

bool matchesReportedAction(ActionFilter filter, const std::string& action)
{
    switch (filter) {
    case ActionFilter::All:
        return true;
    case ActionFilter::Allowed:
        return action == "allow";
    case ActionFilter::Denied:
        return action == "deny";
    case ActionFilter::Other:
        return action != "allow" && action != "deny";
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

QString observedAt(std::int64_t unixNano)
{
    return unixNano > 0
        ? QDateTime::fromMSecsSinceEpoch(unixNano / 1'000'000).toString("yyyy-MM-dd HH:mm:ss")
        : QString();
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

QFileDialog* jsonExportDialog(QWidget* parent, const QString& title, const QString& fileName)
{
    auto* dialog = new QFileDialog(parent, title, QDir::homePath(), "JSON files (*.json)");
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setAcceptMode(QFileDialog::AcceptSave);
    dialog->setOption(QFileDialog::DontConfirmOverwrite);
    dialog->setOption(QFileDialog::DontResolveSymlinks);
    dialog->setDefaultSuffix("json");
    dialog->selectFile(fileName);
    return dialog;
}

} // namespace

class ActivityTrend final : public QWidget {
public:
    ActivityTrend(QWidget* parent, std::function<void(std::optional<ActivityInterval>)> finishSelection)
        : QWidget(parent), finishSelection_(std::move(finishSelection))
    {
        setObjectName("activityTrend");
        setAccessibleName("Shown observations by time");
        setToolTip("Drag across the chart to select a time interval.");
        setFixedHeight(2 * fontMetrics().height() + 40);
        hide();
    }

    void setObservations(const std::vector<std::int64_t>& timestamps, bool limitTime,
                         std::int64_t earliest, std::int64_t latest)
    {
        // Keep the displayed observations and time scale stable while a selection is in progress.
        if (drag_) {
            return;
        }
        setVisible(!timestamps.empty());
        if (timestamps.empty()) {
            setAccessibleDescription({});
            axisBounds_ = {};
            return;
        }
        if (!limitTime) {
            const auto [first, last] = std::ranges::minmax(timestamps);
            earliest = first;
            latest = last;
        }
        axisBounds_ = {earliest, latest};
        setCursor(earliest < latest ? Qt::CrossCursor : Qt::ArrowCursor);
        start_ = observedAt(earliest);
        end_ = observedAt(latest);
        bins_.fill(0);
        const auto span = latest - earliest;
        const auto bucketWidth = span / binCount + 1;
        for (const auto time : timestamps) {
            ++bins_[std::min<std::int64_t>((time - earliest) / bucketWidth, binCount - 1)];
        }
        peak_ = std::ranges::max(bins_);
        setAccessibleDescription(QString("Showing %1 %2 with reported timestamps from %3 to %4. Peak %5 per interval.")
                                     .arg(timestamps.size())
                                     .arg(timestamps.size() == 1 ? "observation" : "observations", start_, end_)
                                     .arg(peak_));
        update();
    }

protected:
    void mousePressEvent(QMouseEvent* event) override
    {
        if (event->button() != Qt::LeftButton || axisBounds_.first >= axisBounds_.second || width() < 2) {
            return QWidget::mousePressEvent(event);
        }
        const int right = width() - 1;
        const int x = std::clamp(event->position().toPoint().x(), 0, right);
        drag_ = Drag {x, x, right};
        event->accept();
    }

    void mouseMoveEvent(QMouseEvent* event) override
    {
        if (!drag_) {
            return QWidget::mouseMoveEvent(event);
        }
        drag_->current = std::clamp(event->position().toPoint().x(), 0, drag_->right);
        update();
    }

    void mouseReleaseEvent(QMouseEvent* event) override
    {
        if (event->button() != Qt::LeftButton || !drag_) {
            return QWidget::mouseReleaseEvent(event);
        }
        const auto drag = *drag_;
        const int released = std::clamp(event->position().toPoint().x(), 0, drag.right);
        const auto [left, right] = std::minmax(drag.start, released);
        std::optional<ActivityInterval> selection;
        if (right - left >= QApplication::startDragDistance()) {
            const auto span = axisBounds_.second - axisBounds_.first;
            const auto timestamp = [&](int x) {
                return axisBounds_.first + span / drag.right * x + (span % drag.right) * x / drag.right;
            };
            const auto first = timestamp(left);
            const auto last = timestamp(right);
            if (first < last) {
                selection = ActivityInterval {first, last};
            }
        }
        drag_.reset();
        update();
        finishSelection_(selection);
        event->accept();
    }

    bool event(QEvent* event) override
    {
        if (event->type() == QEvent::UngrabMouse && drag_) {
            drag_.reset();
            update();
            finishSelection_(std::nullopt);
        }
        return QWidget::event(event);
    }

    void paintEvent(QPaintEvent*) override
    {
        QPainter painter(this);
        const int lineHeight = fontMetrics().height();
        const QRect heading(0, 0, width(), lineHeight);
        painter.setPen(palette().color(QPalette::WindowText));
        painter.drawText(heading, Qt::AlignLeft, accessibleName());
        painter.drawText(heading, Qt::AlignRight, QString("Peak %1 per interval").arg(peak_));

        const int baseline = height() - lineHeight - 3;
        const int barAreaHeight = baseline - lineHeight - 3;
        painter.setPen(palette().color(QPalette::Mid));
        painter.drawLine(0, baseline, width(), baseline);
        const auto fill = palette().color(QPalette::Highlight);
        for (int index = 0; index < binCount; ++index) {
            if (bins_[index] == 0) {
                continue;
            }
            const int left = width() * index / binCount;
            const int right = width() * (index + 1) / binCount;
            const int barHeight = std::max(1, barAreaHeight * bins_[index] / peak_);
            painter.fillRect(left, baseline - barHeight, std::max(1, right - left - 2), barHeight, fill);
        }
        if (drag_) {
            const auto [left, right] = std::minmax(drag_->start, drag_->current);
            auto selection = fill;
            selection.setAlpha(70);
            painter.fillRect(left, lineHeight, right - left + 1, baseline - lineHeight, selection);
        }

        const QRect labels(0, height() - lineHeight, width(), lineHeight);
        painter.setPen(palette().color(QPalette::WindowText));
        painter.drawText(labels, Qt::AlignLeft, start_);
        if (end_ != start_) {
            painter.drawText(labels, Qt::AlignRight, end_);
        }
    }

private:
    struct Drag {
        int start;
        int current;
        int right;
    };

    static constexpr int binCount = 16;
    std::array<int, binCount> bins_ {};
    int peak_ = 0;
    QString start_;
    QString end_;
    std::function<void(std::optional<ActivityInterval>)> finishSelection_;
    ActivityInterval axisBounds_ {};
    std::optional<Drag> drag_;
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
    top->setContentsMargins(15, 11, 12, 11);
    auto* statusText = new QVBoxLayout;
    statusText->setSpacing(2);
    auto* title = new QLabel("Network monitor", statusBarPanel);
    title->setObjectName("dashboardTitle");
    status_ = new QLabel("Waiting for OpenSnitch", statusBarPanel);
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    status_->setProperty("muted", true);
    statusText->addWidget(title);
    statusText->addWidget(status_);
    showPrompt_ = new QPushButton("Show pending re&quest", statusBarPanel);
    showPrompt_->setEnabled(false);
    connect(showPrompt_, &QPushButton::clicked, this, std::move(showPrompt));
    top->addLayout(statusText, 1);
    top->addWidget(showPrompt_);
    layout->addWidget(statusBarPanel);

    tabs_ = new QTabWidget(contents);
    layout->addWidget(tabs_, 1);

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
    auto* rulesLayout = new QVBoxLayout(rulesPage_);
    auto* ruleNote = new QLabel(
        "OpenSnitch reports its rules at connection. New rules may await daemon readback.",
        rulesPage_);
    ruleNote->setTextFormat(Qt::PlainText);
    ruleNote->setWordWrap(true);
    rulesLayout->addWidget(ruleNote);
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
    auto* ruleSearchForm = new QFormLayout;
    ruleSearch_ = new QLineEdit(rulesPage_);
    ruleSearch_->setObjectName("ruleSearch");
    ruleSearch_->setClearButtonEnabled(true);
    ruleSearchForm->addRow("&Search rules", ruleSearch_);
    ruleFilters->addLayout(ruleSearchForm, 1);
    ruleListsOnly_ = new QCheckBox("Rules that use lists", rulesPage_);
    ruleFilters->addWidget(ruleListsOnly_);
    auto* draftRuleButton = new QPushButton("Draft rule...", rulesPage_);
    draftRuleButton->setObjectName("draftRule");
    ruleFilters->addWidget(draftRuleButton);
    connect(draftRuleButton, &QPushButton::clicked, this, [this] { draftRule(); });
    rulesLayout->addLayout(ruleFilters);

    auto* rulePanels = new QSplitter(Qt::Vertical, rulesPage_);
    auto* ruleInventory = new QWidget(rulePanels);
    auto* ruleInventoryLayout = new QVBoxLayout(ruleInventory);
    ruleInventoryLayout->setContentsMargins(0, 0, 0, 0);
    rules_ = makeTable("Daemon rules", {"Name", "Action", "Duration", "Match", "State"}, ruleInventory);
    rules_->setColumnWidth(0, 190);
    rules_->setColumnWidth(3, 330);
    ruleInventoryLayout->addWidget(rules_, 1);
    ruleResults_ = new QLabel("Showing 0 of 0 rules", ruleInventory);
    ruleResults_->setObjectName("ruleResults");
    ruleResults_->setTextFormat(Qt::PlainText);
    ruleInventoryLayout->addWidget(ruleResults_);

    ruleDetails_ = new QPlainTextEdit(rulePanels);
    ruleDetails_->setAccessibleName("Selected rule details");
    ruleDetails_->setReadOnly(true);
    ruleDetails_->setPlaceholderText("Select a rule to inspect its reported conditions.");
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
    tabs_->addTab(settingsPage, "Dae&mon");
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
    connect(activityTimeRefresh_, &QTimer::timeout, this, &Dashboard::refreshActivity);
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
}

void Dashboard::setStatus(const QString& status)
{
    if (status_->text() != status) {
        status_->setText(status);
    }
}

void Dashboard::setPromptAvailable(bool available)
{
    showPrompt_->setEnabled(available);
}

void Dashboard::setActivity(const std::vector<ActivityRow>& activity)
{
    activityRows_ = activity;
    clearActivity_->setEnabled(!activityRows_.empty() || historyFailed_);
    if (activityRows_.empty()) {
        clearApplicationScope();
        clearDestinationScope();
    }
    refreshApplications();
    refreshDestinations();
    refreshReportedHosts();
    refreshActivityGroups();
    refreshActivity();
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
            " &nbsp; <a href=\"https://github.com/MohamedElashri/shoof/blob/main/LICENSE\">GPL-3.0-or-later</a>",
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
        item(rules_, index, 1, QString::fromStdString(row.action));
        item(rules_, index, 2, QString::fromStdString(row.duration));
        item(rules_, index, 3, QString::fromStdString(row.match));
        item(rules_, index, 4, QString::fromStdString(row.state));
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
    const int selectedRow = rules_->currentRow();
    const auto source = scopedListSource_ ? listSourceRules_.find(*scopedListSource_) : listSourceRules_.end();
    const auto matchesSearch = [&](int row) {
        for (int column = 0; column < rules_->columnCount(); ++column) {
            if (rules_->item(row, column)->text().contains(query, Qt::CaseInsensitive)) {
                return true;
            }
        }
        return false;
    };

    const QSignalBlocker block(rules_);
    int visible = 0;
    for (int row = 0; row < rules_->rowCount(); ++row) {
        const auto* rule = rules_->item(row, 0);
        const bool usesList = rule->data(ruleUsesListRole).toBool();
        const bool inScope = !scopedListSource_ ||
            (source != listSourceRules_.end() && source->second.contains(rule->data(Qt::UserRole).toULongLong()));
        const bool shown = inScope && (!listsOnly || usesList) && (query.isEmpty() || matchesSearch(row));
        rules_->setRowHidden(row, !shown);
        visible += shown;
    }
    if (selectedRow >= 0 && rules_->isRowHidden(selectedRow)) {
        rules_->clearSelection();
    }
    ruleResults_->setText(QString("Showing %1 of %2 rules").arg(visible).arg(rules_->rowCount()));
    refreshRuleDetails();
}

void Dashboard::refreshRuleDetails()
{
    const int row = rules_->currentRow();
    const auto* selected = rules_->item(row, 0);
    const auto details = selected && selected->isSelected() && !rules_->isRowHidden(row)
        ? selected->data(ruleDetailsRole).toString() : QString();
    if (ruleDetails_->toPlainText() != details) {
        ruleDetails_->setPlainText(details);
    }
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
    if (!rollingTime || activityRows_.empty()) {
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
        if (row.action == "allow" || row.action == "deny") {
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
    const int row = activity ? currentRuleRow(*activity) : -1;
    if (row < 0) {
        return;
    }

    clearListSourceScope();
    const QSignalBlocker blockSearch(ruleSearch_);
    const QSignalBlocker blockLists(ruleListsOnly_);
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
    auto* description = new QLabel("Save a disabled rule to import and review in OpenSnitch.", dialog);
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
    auto* protocol = new QComboBox(dialog);
    protocol->setObjectName("ruleDraftProtocol");
    protocol->addItems({"tcp", "udp"});
    fields->addRow("&Protocol", protocol);
    auto* address = new QLineEdit(dialog);
    address->setObjectName("ruleDraftAddress");
    address->setMaxLength(INET6_ADDRSTRLEN);
    fields->addRow("Destination &address", address);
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
        port->setText(QString::number(row->port));
    }

    auto* error = new QLabel(dialog);
    error->setObjectName("ruleDraftError");
    error->setTextFormat(Qt::PlainText);
    error->setWordWrap(true);
    layout->addWidget(error);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, dialog);
    auto* save = buttons->addButton("Save draft...", QDialogButtonBox::ActionRole);
    save->setObjectName("saveRuleDraft");
    save->setAutoDefault(false);
    buttons->button(QDialogButtonBox::Cancel)->setDefault(true);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
    connect(save, &QPushButton::clicked, dialog, [=, this] {
        const auto result = makeRuleDraft({executable->text(), uid->text(), protocol->currentText(),
                                           address->text(), port->text(), action->currentData().toBool()});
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
