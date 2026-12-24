#include "network_monitor.h"

#include "activity_trend.h"
#include "bandwidth_meter.h"
#include "country_map.h"
#include "ip_literal.h"
#include "rule_scope.h"
#include "verdict_delegate.h"

#include <QClipboard>
#include <QDataStream>
#include <QComboBox>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPushButton>
#include <QScrollArea>
#include <QShortcut>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QSplitter>
#include <QTextBrowser>
#include <QTimer>
#include <QTreeWidget>

#include <limits>
#include <set>

namespace {
constexpr int indexesRole = Qt::UserRole;
constexpr int keyRole = Qt::UserRole + 1;

QString appName(const ActivityRow& row)
{
    auto name = QString::fromStdString(row.executable).section('/', -1);
    return name.isEmpty() ? QString("Unknown app") : name;
}

QString target(const ActivityRow& row)
{
    return QString::fromStdString(row.host.empty() ? row.address : row.host);
}

QString transport(const ActivityRow& row)
{
    return QString::fromStdString(row.protocol).toUpper() + (row.port ? " " + QString::number(row.port) : "");
}

QString verdict(const std::string& action)
{
    if (action == "allow") return "Allowed";
    if (action == "deny") return "Denied";
    if (action == "reject") return "Rejected";
    return action.empty() ? "Unknown" : QString::fromStdString(action);
}

QString uid(const ActivityRow& row)
{
    return row.uid == std::numeric_limits<uint32_t>::max() ? "Unknown" : QString::number(row.uid);
}

QIcon appIcon(const ActivityRow& row)
{
    const auto name = appName(row);
    const auto icon = QIcon::fromTheme(name);
    if (!icon.isNull()) return icon;
    QPixmap tile(52, 52);
    tile.fill(Qt::transparent);
    QPainter painter(&tile);
    painter.setRenderHint(QPainter::Antialiasing);
    const QColor accent = QColor::fromHsv(qHash(name) % 360, 135, 152);
    painter.setPen(Qt::NoPen);
    painter.setBrush(accent);
    painter.drawRoundedRect(tile.rect(), 13, 13);
    painter.setPen(Qt::white);
    auto font = painter.font();
    font.setBold(true);
    font.setPixelSize(28);
    painter.setFont(font);
    painter.drawText(tile.rect(), Qt::AlignCenter, row.executableKey.empty() ? "?" : name.left(1).toUpper());
    painter.end();
    return QIcon(tile);
}

QString field(const QString& caption, const QString& value)
{
    return "<p><b>" + caption + "</b><br>" + (value.isEmpty() ? "Unavailable" : value.toHtmlEscaped()) + "</p>";
}
}

NetworkMonitor::NetworkMonitor(const std::vector<ActivityRow>& rows, QWidget* parent)
    : QWidget(parent), rows_(rows)
{
    setObjectName("networkMonitor");
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 4, 0, 0);
    auto* toolbar = new QHBoxLayout;
    layout->addLayout(toolbar);
    search_ = new QLineEdit(this);
    search_->setObjectName("monitorSearch");
    search_->setPlaceholderText("Search app, host, IP, protocol or rule");
    search_->setAccessibleName("Search connections");
    search_->setClearButtonEnabled(true);
    toolbar->addWidget(search_, 1);
    const auto combo = [&](const char* name, const QString& label, const QStringList& items) {
        auto* box = new QComboBox(this);
        box->setObjectName(name);
        box->setAccessibleName(label);
        box->addItems(items);
        toolbar->addWidget(box);
        return box;
    };
    grouping_ = combo("monitorGrouping", "Group by", {"By app", "By destination"});
    action_ = combo("monitorAction", "Decision", {"All actions", "Allowed", "Denied", "Other"});
    period_ = combo("monitorPeriod", "Time range", {"All time", "Last 15 minutes", "Last hour", "Last 24 hours"});
    auto* filters = new QPushButton("Filters", this);
    filters->setObjectName("monitorFilters");
    filters->setCheckable(true);
    toolbar->addWidget(filters);
    auto* inspector = new QPushButton("Inspector", this);
    inspector->setCheckable(true);
    inspector->setChecked(true);
    inspector->setShortcut(QKeySequence("Ctrl+I"));
    inspector->setToolTip("Show or hide details (Ctrl+I)");
    toolbar->addWidget(inspector);
    auto* advanced = new QWidget(this);
    auto* extra = new QHBoxLayout(advanced);
    extra->setContentsMargins(0, 0, 0, 0);
    country_ = new QComboBox(advanced);
    country_->setObjectName("monitorCountry");
    country_->setAccessibleName("Destination country");
    country_->addItem("All countries");
    country_->view()->installEventFilter(this);
    extra->addWidget(country_);
    auto* resetFilters = new QPushButton("Reset filters", advanced);
    extra->addWidget(resetFilters);
    extra->addStretch();
    auto* events = new QPushButton("Advanced event log...", advanced);
    extra->addWidget(events);
    layout->addWidget(advanced);
    advanced->hide();
    connect(filters, &QPushButton::toggled, advanced, &QWidget::setVisible);
    connect(resetFilters, &QPushButton::clicked, this, [this] { reset(); refresh(); });
    connect(events, &QPushButton::clicked, this, [this] { emit eventsRequested(0); });

    auto* panels = new QSplitter(Qt::Horizontal, this);
    panels->setChildrenCollapsible(false);
    layout->addWidget(panels, 1);
    auto* scroll = new QScrollArea(panels);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setWidgetResizable(true);
    auto* left = new QWidget;
    left->setBackgroundRole(QPalette::Window);
    auto* column = new QVBoxLayout(left);
    column->setContentsMargins(0, 0, 0, 0);
    auto* options = new QHBoxLayout;
    total_ = new QLabel(left);
    total_->setObjectName("monitorCount");
    total_->setProperty("heading", true);
    options->addWidget(total_, 1);
    bandwidthButton_ = new QPushButton("Bandwidth", left);
    bandwidthButton_->setObjectName("showBandwidth");
    bandwidthButton_->setCheckable(true);
    bandwidthButton_->setToolTip("System-wide rates across network interfaces");
    mapButton_ = new QPushButton("Map", left);
    mapButton_->setObjectName("showMap");
    mapButton_->setCheckable(true);
    options->addWidget(bandwidthButton_);
    options->addWidget(mapButton_);
    column->addLayout(options);
    trend_ = new ActivityTrend(left, [this](const std::optional<ActivityInterval>& range) {
        if (range) {
            const QSignalBlocker block(period_);
            interval_ = range;
            if (period_->count() == 4) period_->addItem("Selected interval");
            period_->setCurrentIndex(4);
        }
        refresh();
    });
    trend_->setObjectName("monitorTimeline");
    trend_->setAccessibleName("Events over time");
    column->addWidget(trend_);
    bandwidth_ = new BandwidthMeter(left);
    column->addWidget(bandwidth_);
    bandwidth_->hide();
    map_ = new CountryMap(left);
    column->addWidget(map_, 2);
    auto* credit = new QLabel("Approximate countries  /  DB-IP Lite, Dec 2026  /  Natural Earth", left);
    credit->setObjectName("mapCredit");
    credit->setWordWrap(true);
    credit->setProperty("muted", true);
    column->addWidget(credit);
    map_->hide();
    credit->hide();
    connect(mapButton_, &QPushButton::toggled, this, [=, this](bool shown) {
        map_->setVisible(shown);
        credit->setVisible(shown);
        if (shown) filters->setChecked(true);
        refresh();
    });
    connect(map_, &CountryMap::countrySelected, this, [=, this](const QString& code) {
        filters->setChecked(true);
        const int index = country_->findData(code);
        if (index >= 0) country_->setCurrentIndex(country_->currentIndex() == index ? 0 : index);
    });
    connect(bandwidthButton_, &QPushButton::toggled, this, [this](bool shown) {
        bandwidth_->setVisible(shown);
        inspect();
    });

    tree_ = new QTreeWidget(left);
    tree_->setObjectName("monitorConnections");
    tree_->setAccessibleName("Grouped connections");
    tree_->setHeaderLabels({"Application / destination", "Decision", "Events", "Last seen"});
    tree_->setMinimumHeight(tree_->header()->sizeHint().height() + 4 * tree_->fontMetrics().height() + 30);
    tree_->setToolTip("Select a group to focus its timeline. Press Escape for all matching events.");
    auto* clear = new QShortcut(QKeySequence(Qt::Key_Escape), tree_);
    clear->setContext(Qt::WidgetShortcut);
    connect(clear, &QShortcut::activated, this, [this] { tree_->setCurrentItem(nullptr); });
    tree_->setIconSize(QSize(26, 26));
    tree_->setIndentation(18);
    tree_->setTextElideMode(Qt::ElideMiddle);
    tree_->setItemDelegateForColumn(1, new VerdictDelegate(tree_));
    tree_->header()->setStretchLastSection(false);
    tree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    for (int c = 1; c < 4; ++c) {
        tree_->header()->setSectionResizeMode(c, QHeaderView::ResizeToContents);
    }
    tree_->setContextMenuPolicy(Qt::CustomContextMenu);
    column->addWidget(tree_, 3);
    empty_ = new QLabel(left);
    empty_->setAlignment(Qt::AlignCenter);
    empty_->setWordWrap(true);
    empty_->setProperty("muted", true);
    column->addWidget(empty_, 1);
    scroll->setWidget(left);

    auto* side = new QWidget(panels);
    side->setObjectName("monitorInspector");
    auto* info = new QVBoxLayout(side);
    info->setContentsMargins(10, 4, 0, 0);
    details_ = new QTextBrowser(side);
    details_->setObjectName("monitorDetails");
    details_->setAccessibleName("Connection inspector");
    details_->setOpenLinks(false);
    details_->setOpenExternalLinks(false);
    details_->document()->setDocumentMargin(15);
    details_->setWordWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
    info->addWidget(details_, 1);
    rule_ = new QPushButton("Show reported rule", side);
    rule_->setObjectName("monitorRule");
    info->addWidget(rule_);
    auto* actions = new QHBoxLayout;
    draft_ = new QPushButton("Draft rule...", side);
    draft_->setObjectName("monitorDraft");
    log_ = new QPushButton("Event log", side);
    log_->setObjectName("monitorLog");
    actions->addWidget(draft_);
    actions->addWidget(log_);
    info->addLayout(actions);
    panels->setSizes({740, 330});
    connect(inspector, &QPushButton::toggled, side, &QWidget::setVisible);
    // A live refresh can replace the latest event between press and release.
    const auto bindEvent = [this](QPushButton* button, auto request) {
        connect(button, &QPushButton::pressed, this, [this, button] {
            const auto* row = selected();
            button->setProperty("eventId", QVariant::fromValue<qulonglong>(row ? row->id : 0));
        });
        connect(button, &QPushButton::clicked, this, [this, button, request] {
            const auto id = button->property("eventId").toULongLong();
            if (id || button == log_) (this->*request)(id);
        });
    };
    bindEvent(rule_, &NetworkMonitor::ruleRequested);
    bindEvent(draft_, &NetworkMonitor::draftRequested);
    bindEvent(log_, &NetworkMonitor::eventsRequested);
    connect(tree_, &QTreeWidget::itemCollapsed, this, [this](QTreeWidgetItem* group) {
        const auto* current = tree_->currentItem();
        if (current && current->isSelected() && current->parent() == group) tree_->setCurrentItem(group);
    });
    connect(tree_, &QTreeWidget::itemSelectionChanged, this, &NetworkMonitor::inspect);
    connect(tree_, &QTreeWidget::customContextMenuRequested, this, &NetworkMonitor::showMenu);
    connect(search_, &QLineEdit::textChanged, this, &NetworkMonitor::refresh);
    for (auto* selector : {grouping_, action_, country_}) {
        connect(selector, &QComboBox::currentIndexChanged, this, &NetworkMonitor::refresh);
    }
    connect(country_, &QComboBox::currentIndexChanged, this, [=, this] {
        filters->setText(country_->currentIndex() ? "Filters (1)" : "Filters");
    });
    connect(period_, &QComboBox::currentIndexChanged, this, [this](int index) {
        if (index != 4 && interval_) {
            interval_.reset();
            period_->removeItem(4);
        }
        refresh();
    });
    auto* timer = new QTimer(this);
    connect(timer, &QTimer::timeout, this, [this] {
        if (isVisible()) refreshTime();
    });
    timer->start(5000);
    refresh();
}

void NetworkMonitor::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    refreshTime();
}

void NetworkMonitor::refreshTime()
{
    if (interval_ || rows_.empty()) return;
    if (period_->currentIndex() > 0) {
        refresh();
        return;
    }
    // All-time rows stay visible, but their timestamps can cross the chart's cutoff.
    const auto now = QDateTime::currentMSecsSinceEpoch() * 1'000'000LL;
    if (std::ranges::any_of(visible_, [&](auto i) {
            const auto time = rows_[i].unixNano;
            return (time <= latest_) != (time <= now);
        })) {
        latest_ = now;
        inspect();
    }
}

bool NetworkMonitor::eventFilter(QObject* watched, QEvent* event)
{
    if (event->type() == QEvent::Hide && watched == country_->view()) {
        // Wait until Qt has committed the highlighted country before rebuilding the list.
        QTimer::singleShot(0, this, &NetworkMonitor::refresh);
    }
    return QWidget::eventFilter(watched, event);
}

void NetworkMonitor::focusSearch()
{
    search_->setFocus();
    search_->selectAll();
}

void NetworkMonitor::filterRule(const QString& name)
{
    reset();
    search_->setText("rule:" + name);
}

void NetworkMonitor::reset()
{
    const QSignalBlocker search(search_), period(period_), action(action_);
    search_->clear();
    interval_.reset();
    period_->setCurrentIndex(0);
    if (period_->count() > 4) period_->removeItem(4);
    action_->setCurrentIndex(0);
    country_->setCurrentIndex(0);
}

void NetworkMonitor::setRules(const std::vector<RuleRow>& rules, bool truncated)
{
    rules_.clear();
    if (!truncated) {
        std::set<std::string> duplicates;
        for (const auto& rule : rules) {
            if (rule.lookupName.empty()) continue;
            const auto& text = rule.summary.empty() ? rule.match : rule.summary;
            const auto duration = rule.duration == "always" ? "permanent" : rule.duration;
            auto summary = QString::fromStdString(text);
            if (!duration.empty()) summary += " (" + QString::fromStdString(duration) + ")";
            if (!rules_.try_emplace(rule.lookupName, summary).second) {
                duplicates.insert(rule.lookupName);
            }
        }
        for (const auto& name : duplicates) rules_.erase(name);
    }
    inspect();
}

void NetworkMonitor::refresh()
{
    const QSignalBlocker block(tree_);
    const int scroll = tree_->verticalScrollBar()->value();
    const auto* current = tree_->currentItem();
    const auto key = current && current->isSelected() ? current->data(0, keyRole).toByteArray() : QByteArray();
    std::set<QByteArray> collapsed;
    for (int i = 0; i < tree_->topLevelItemCount(); ++i) {
        const auto* item = tree_->topLevelItem(i);
        if (!item->isExpanded()) collapsed.insert(item->data(0, keyRole).toByteArray());
    }
    tree_->clear();
    visible_.clear();
    const bool byApp = grouping_->currentIndex() == 0;
    tree_->headerItem()->setText(0, byApp ? "Application / destination" : "Destination / application");
    const bool matchRule = search_->text().startsWith("rule:");
    const auto query = matchRule ? search_->text().mid(5) : search_->text().trimmed();
    const auto region = country_->currentData().toString();
    QMap<QString, int> counts;
    constexpr int seconds[] = {0, 900, 3600, 86400, 0};
    const int window = seconds[period_->currentIndex()];
    // Keep the chart and its rows on the same clock until the next refresh.
    latest_ = interval_ ? interval_->second : QDateTime::currentMSecsSinceEpoch() * 1'000'000LL;
    earliest_ = interval_ ? interval_->first : latest_ - window * 1'000'000'000LL;
    std::map<QByteArray, QTreeWidgetItem*> groups;
    for (std::size_t i = 0; i < rows_.size(); ++i) {
        const auto& row = rows_[i];
        const int action = row.action == "allow" ? 1 : deniedAction(row.action) ? 2 : 3;
        if ((action_->currentIndex() && action != action_->currentIndex()) ||
            ((window || interval_) && (row.unixNano < earliest_ || row.unixNano > latest_))) continue;
        const auto path = QString::fromStdString(row.executable);
        const auto ip = QString::fromStdString(row.address);
        const auto host = QString::fromStdString(row.host);
        if (matchRule) {
            if (QString::fromStdString(row.ruleName) != query) continue;
        } else if (!query.isEmpty() && !QStringList{path, ip, host, transport(row), uid(row), verdict(row.action),
                                             QString::fromStdString(row.ruleName), QString::fromStdString(row.note)}
                                      .join('\n').contains(query, Qt::CaseInsensitive)) continue;
        auto code = countryCode(ip);
        if (code.isEmpty()) code = "ZZ";
        ++counts[code];
        if (!region.isEmpty() && code != region) continue;
        visible_.push_back(i);

        QByteArray app, endpoint;
        QDataStream(&app, QIODevice::WriteOnly) << 'a' << row.uid << QByteArray::fromStdString(row.executableKey) << path;
        QDataStream(&endpoint, QIODevice::WriteOnly) << 'd' << ip << host << transport(row);
        const auto parentKey = byApp ? app : endpoint;
        QTreeWidgetItem* parent = nullptr;
        for (const auto& id : {parentKey, parentKey + (byApp ? endpoint : app)}) {
            auto*& item = groups[id];
            if (!item) {
                item = parent ? new QTreeWidgetItem(parent) : new QTreeWidgetItem(tree_);
                item->setData(0, keyRole, id);
                const bool appItem = parent ? !byApp : byApp;
                if (appItem) {
                    item->setIcon(0, appIcon(row));
                    item->setText(0, appName(row) + "  /  UID " + uid(row));
                    item->setToolTip(0, Qt::convertFromPlainText(path));
                } else {
                    const auto label = (host.isEmpty() ? ip : host + "\n" + ip) + "  " + transport(row);
                    item->setText(0, label);
                    item->setToolTip(0, Qt::convertFromPlainText(label));
                }
                if (!parent) {
                    auto font = item->font(0);
                    font.setBold(true);
                    item->setFont(0, font);
                    item->setExpanded(!collapsed.contains(id));
                }
                item->setText(1, verdict(row.action));
                item->setTextAlignment(2, Qt::AlignCenter);
                if (key == id) tree_->setCurrentItem(item);
            }
            if (item->text(1) != verdict(row.action)) item->setText(1, "Mixed");
            auto indexes = item->data(0, indexesRole).toList();
            const auto index = QVariant::fromValue(static_cast<qulonglong>(i));
            if (indexes.empty() || row.unixNano > rows_[indexes.first().toUInt()].unixNano) {
                indexes.prepend(index);
                const auto time = observedAt(row.unixNano);
                item->setText(3, time.right(8));
                item->setToolTip(3, time);
            } else {
                indexes.append(index);
            }
            item->setData(0, indexesRole, indexes);
            item->setText(2, QString::number(indexes.size()));
            parent = item;
        }
    }
    // Keep popup rows stable under the pointer while live observations arrive.
    if (!country_->view()->isVisible()) {
        const QSignalBlocker countryBlock(country_);
        country_->clear();
        country_->addItem("All countries", "");
        if (!region.isEmpty() && !counts.contains(region)) counts.insert(region, 0);
        for (auto it = counts.cbegin(); it != counts.cend(); ++it) {
            const auto name = it.key() == "ZZ" ? countryName({}) : countryName(it.key());
            country_->addItem(QString("%1 (%2)").arg(name).arg(it.value()), it.key());
        }
        country_->setCurrentIndex(country_->findData(region));
    }
    counts.remove("ZZ");
    if (counts.value(region) == 0) counts.remove(region);
    map_->setCounts(counts, region);
    empty_->setText(rows_.empty() ? "Waiting for OpenSnitch to report connections." :
                                    "No matching connections. Try resetting the filters.");
    empty_->setVisible(visible_.empty());
    tree_->setVisible(!visible_.empty());
    if (scroll) tree_->verticalScrollBar()->setValue(scroll);
    inspect();
}

const ActivityRow* NetworkMonitor::selected() const
{
    const auto* item = tree_->currentItem();
    if (!item || !item->isSelected() || !item->parent()) return nullptr;
    return &rows_[item->data(0, indexesRole).toList().first().toUInt()];
}

void NetworkMonitor::inspect()
{
    const auto* item = tree_->currentItem();
    if (item && !item->isSelected()) item = nullptr;
    std::vector<std::size_t> indexes;
    if (item) {
        for (const auto& index : item->data(0, indexesRole).toList()) indexes.push_back(index.toUInt());
    } else {
        indexes = visible_;
    }
    int allowed = 0, denied = 0;
    std::vector<std::int64_t> times;
    for (auto i : indexes) {
        const auto& row = rows_[i];
        if (row.unixNano > 0 && row.unixNano <= latest_) times.push_back(row.unixNano);
        if (row.action == "allow") ++allowed;
        if (deniedAction(row.action)) ++denied;
    }
    if (bandwidthButton_->isChecked()) {
        trend_->hide();
    } else {
        trend_->setObservations(times, period_->currentIndex() != 0, earliest_, latest_);
    }
    total_->setText(QString("%1%2 %3").arg(item ? QString("%1 of ").arg(indexes.size()) : QString())
                        .arg(visible_.size()).arg(visible_.size() == 1 ? "event" : "events"));
    const auto* row = selected();
    draft_->setEnabled(row);
    rule_->setVisible(row && rules_.contains(row->ruleName));
    log_->setEnabled(!rows_.empty());
    const auto heading = row ? target(*row) : item ? item->text(0) : QString("Connections");
    QString html = "<h3>" + heading.toHtmlEscaped() + "</h3>";
    if (row) {
        html += "<p>" + appName(*row).toHtmlEscaped() + " &nbsp; / &nbsp; " + transport(*row).toHtmlEscaped() + "</p>";
        html += "<p><b>Latest decision</b> &nbsp; " + verdict(row->action).toHtmlEscaped() + "</p>";
    }
    html += QString("<p>%1 total &nbsp; %2 allowed &nbsp; %3 denied</p>").arg(indexes.size()).arg(allowed).arg(denied);
    if (!times.empty()) {
        const auto [start, end] = std::ranges::minmax(times);
        html += "<p><b>Last seen</b> &nbsp; " + observedAt(end);
        if (start != end) html += "<br><b>First seen</b> &nbsp; " + observedAt(start);
        html += "</p>";
    }
    if (!row) {
        if (item && grouping_->currentIndex() == 0) {
            html += field("Executable", QString::fromStdString(rows_[indexes.front()].executable));
        }
        html += "<p>Select a connection under a group to inspect the latest event or draft a rule.</p>";
    } else {
        const auto ip = QString::fromStdString(row->address);
        html += field("Application", QString::fromStdString(row->executable) + " (UID " + uid(*row) + ")");
        html += field("IP and approximate country", ip + " / " + countryName(countryCode(ip)));
        html += field("Reported rule", QString::fromStdString(row->ruleName));
        if (rules_.contains(row->ruleName)) html += field("Current rule", rules_.at(row->ruleName));
        if (!row->note.empty()) html += field("Note", QString::fromStdString(row->note));
        const auto address = parseIpLiteral(ip);
        if (address && validReportedHost(row->host) && !row->executableKey.empty() &&
            row->uid != std::numeric_limits<std::uint32_t>::max() && std::ranges::any_of(rows_, [&](const auto& other) {
                if (other.executableKey != row->executableKey || other.uid != row->uid ||
                    other.protocol != row->protocol || other.port != row->port || !validReportedHost(other.host) ||
                    target(other).compare(target(*row), Qt::CaseInsensitive) != 0) return false;
                const auto otherAddress = parseIpLiteral(QString::fromStdString(other.address));
                return otherAddress && formatIpLiteral(*otherAddress) != formatIpLiteral(*address);
            })) {
            html += "<p><b>Why another request?</b><br>This hostname has used several IPs. An exact IP rule covers only one address.</p>";
        }
    }
    if (details_->property("content") != html) {
        details_->setProperty("content", html);
        details_->setHtml(html);
    }
}

void NetworkMonitor::reveal(const ActivityRow& row)
{
    reset();
    refresh();
    for (int i = 0; i < tree_->topLevelItemCount(); ++i) {
        auto* group = tree_->topLevelItem(i);
        for (int j = 0; j < group->childCount(); ++j) {
            auto* item = group->child(j);
            const auto newest = item->data(0, indexesRole).toList().first().toUInt();
            if (rows_[newest].id != row.id) continue;
            group->setExpanded(true);
            tree_->setCurrentItem(item);
            tree_->scrollToItem(item);
            return;
        }
    }
    // The inspector represents the latest decision. Older decisions need their exact log row.
    emit eventsRequested(row.id);
}

void NetworkMonitor::showMenu(const QPoint& pos)
{
    auto* item = tree_->itemAt(pos);
    if (!item) return;
    tree_->setCurrentItem(item);
    const auto& row = rows_[item->data(0, indexesRole).toList().first().toUInt()];
    auto* menu = new QMenu(tree_);
    menu->setAttribute(Qt::WA_DeleteOnClose);
    const auto add = [&](const QString& name, const std::string& value) {
        if (value.empty()) return;
        const auto text = QString::fromStdString(value);
        menu->addAction("Search for " + name, this, [this, text] { search_->setText(text); });
        menu->addAction("Copy " + name, this, [text] { QApplication::clipboard()->setText(text); });
    };
    if (item->parent() || grouping_->currentIndex() == 0) add("executable", row.executable);
    if (item->parent() || grouping_->currentIndex() == 1) {
        add("IP address", row.address);
        add("hostname", row.host);
    }
    if (item->parent()) {
        menu->addSeparator();
        menu->addAction("Show event in log", this, [this, id = row.id] { emit eventsRequested(id); });
        menu->addAction("Draft rule...", this, [this, id = row.id] { emit draftRequested(id); });
        if (rules_.contains(row.ruleName)) {
            menu->addAction("Show reported rule", this, [this, id = row.id] { emit ruleRequested(id); });
        }
    }
    menu->popup(tree_->viewport()->mapToGlobal(pos));
}
