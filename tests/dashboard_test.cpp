#include "dashboard.h"

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QContextMenuEvent>
#include <QDialogButtonBox>
#include <QElapsedTimer>
#include <QEvent>
#include <QFile>
#include <QFileDialog>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSplitter>
#include <QStatusBar>
#include <QTabWidget>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QThread>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

QString cell(const QTableWidget& table, int row, int column)
{
    const auto* item = table.item(row, column);
    require(item != nullptr, "Expected a table cell");
    return item->text();
}

int tabIndex(const QTabWidget& tabs, const QString& name)
{
    for (int index = 0; index < tabs.count(); ++index) {
        if (tabs.tabText(index) == name) {
            return index;
        }
    }
    throw std::runtime_error("Expected a dashboard tab");
}

void exercise(Dashboard& dashboard, const int& clearRequests)
{
    auto* tabs = dashboard.findChild<QTabWidget*>();
    auto* applicationFilter = dashboard.findChild<QLineEdit*>("applicationFilter");
    auto* executableFilter = dashboard.findChild<QLineEdit*>("activityExecutableFilter");
    auto* destinationFilter = dashboard.findChild<QLineEdit*>("activityDestinationFilter");
    auto* noteFilter = dashboard.findChild<QLineEdit*>("activityNoteFilter");
    auto* notesOnly = dashboard.findChild<QCheckBox*>("activityNotesOnly");
    auto* actionFilter = dashboard.findChild<QComboBox*>("activityActionFilter");
    auto* results = dashboard.findChild<QLabel*>("activityResults");
    require(tabs && applicationFilter && executableFilter && destinationFilter && noteFilter && notesOnly &&
                actionFilter && results,
            "Expected application and activity controls");

    const auto table = [&](const QString& name) -> QTableWidget& {
        for (auto* candidate : dashboard.findChildren<QTableWidget*>()) {
            if (candidate->accessibleName() == name) {
                return *candidate;
            }
        }
        throw std::runtime_error("Expected a dashboard table");
    };
    const auto button = [&](const QString& text) -> QPushButton& {
        for (auto* candidate : dashboard.findChildren<QPushButton*>()) {
            if (candidate->text() == text) {
                return *candidate;
            }
        }
        throw std::runtime_error("Expected an application action");
    };
    auto& applications = table("Observed applications");
    auto& activity = table("Observed connections");
    auto& viewActivity = button("View activity");
    auto& clearApplication = button("Clear application");
    auto& clearActivity = button("Clear recent activity...");
    auto& exportActivity = button("Export shown...");
    require(!exportActivity.isEnabled(), "Empty activity can be exported");
    require(!clearActivity.isEnabled(), "Empty activity can be cleared");
    require(actionFilter->currentText() == "All actions" && results->text() == "Showing 0 of 0 observations",
            "Expected unfiltered activity and an empty count at launch");

    const std::string executable = "/opt/client\\u000a";
    const std::string rawKey = "/opt/client\n";
    std::vector<ActivityRow> observations {
        {1, 6'000'000'000, executable, "192.0.2.1", "alpha.example", "tcp", "allow", 443, 1000, rawKey},
        {2, 1'776'000'000'001'234'567, executable, "192.0.2.2", "beta.example", "tcp", "deny", 443, 1000, rawKey},
        {3, 4'000'000'000, executable, "192.0.2.3", "beta.example", "tcp", "allow", 443, 1001, rawKey},
        {4, 3'000'000'000, executable, "192.0.2.4", "other.example", "tcp", "allow", 443, 1000, executable},
        {5, 2'000'000'000, "/opt/client\\u000a-helper", "192.0.2.5", "helper.example", "tcp", "deny-unknown",
         443, 1000, rawKey + "-helper"},
        {6, 1'000'000'000, "Unknown executable", "192.0.2.6", "unknown.example", "tcp", "",
         443, 1000, ""},
    };
    observations[1].note = "Local investigation note";
    observations[2].note = "Local investigation follow-up";
    dashboard.setActivity(observations);
    require(applications.rowCount() == 4 && activity.rowCount() == 6,
            "Application grouping merged distinct identities or included an unattributed observation");
    require(applications.columnCount() == 4, "Expected executable, UID, count and last-observed columns");
    notesOnly->setChecked(true);
    require(activity.rowCount() == 2 && results->text() == "Showing 2 of 6 observations",
            "Has note did not show only annotated observations");
    noteFilter->setText("  FoLlOw-Up  ");
    require(activity.rowCount() == 1 && cell(activity, 0, 6) == "Local investigation follow-up",
            "Note search did not match a case-insensitive substring");
    notesOnly->setChecked(false);
    noteFilter->clear();
    actionFilter->setCurrentText("Allowed");
    require(activity.rowCount() == 3 && results->text() == "Showing 3 of 6 observations",
            "The allowed filter or activity count included a different action");
    actionFilter->setCurrentText("Other or unavailable");
    require(activity.rowCount() == 2 && cell(activity, 0, 5) == "deny-unknown" && cell(activity, 1, 5).isEmpty(),
            "The other filter did not include both unrecognized and missing reported actions");
    actionFilter->setCurrentText("Denied");
    require(activity.rowCount() == 1 && cell(activity, 0, 5) == "deny",
            "The denied filter matched an unrecognized action");

    const auto selectApplication = [&] {
        for (int row = 0; row < applications.rowCount(); ++row) {
            if (cell(applications, row, 0) == QString::fromStdString(executable) &&
                cell(applications, row, 1) == "1000" && cell(applications, row, 2) == "2") {
                require(!cell(applications, row, 3).isEmpty(), "Expected last observed time");
                applications.setCurrentCell(row, 0);
                return;
            }
        }
        throw std::runtime_error("Expected the two observations for the selected executable and UID");
    };

    tabs->setCurrentIndex(tabIndex(*tabs, "A&pplications"));
    applicationFilter->setText("helper");
    require(applications.rowCount() == 1 && cell(applications, 0, 0).endsWith("-helper"),
            "Application search did not narrow the result");
    applicationFilter->clear();
    selectApplication();

    executableFilter->setText("unrelated executable");
    destinationFilter->setText("unrelated destination");
    noteFilter->setText("unrelated note");
    notesOnly->setChecked(true);
    require(activity.rowCount() == 0, "Expected the existing activity filters to be active");
    require(!exportActivity.isEnabled(), "A filter with no matches can be exported");

    observations[3].unixNano = 7'000'000'000;
    std::rotate(observations.begin(), observations.begin() + 3, observations.begin() + 4);
    dashboard.setActivity(observations);
    require(viewActivity.isEnabled(), "Application selection was lost on refresh");
    viewActivity.click();
    require(tabs->currentIndex() == tabIndex(*tabs, "&Activity"), "Drill-down did not open Activity");
    require(executableFilter->text().isEmpty() && destinationFilter->text().isEmpty() &&
                noteFilter->text().isEmpty() && !notesOnly->isChecked() && actionFilter->currentText() == "All actions",
            "Drill-down retained an old activity filter");
    require(activity.rowCount() == 2 && cell(activity, 0, 4) == "1000" && cell(activity, 1, 4) == "1000",
            "Drill-down matched a different UID, a display collision or a path prefix");

    destinationFilter->setText("beta.example");
    require(activity.rowCount() == 1 && cell(activity, 0, 2).contains("192.0.2.2"),
            "Destination filtering escaped the exact application scope");
    clearApplication.click();
    require(destinationFilter->text() == "beta.example" && activity.rowCount() == 2,
            "Clearing the application scope also changed the destination filter");

    tabs->setCurrentIndex(tabIndex(*tabs, "A&pplications"));
    selectApplication();
    viewActivity.click();
    actionFilter->setCurrentText("Denied");
    destinationFilter->setText("alpha.example");
    require(activity.rowCount() == 0 && !exportActivity.isEnabled(),
            "The action filter did not intersect with the destination text");
    destinationFilter->clear();
    noteFilter->setText("follow-up");
    require(activity.rowCount() == 0 && !exportActivity.isEnabled(),
            "Note search escaped the exact application scope or action filter");
    noteFilter->setText("investigation");
    const QTemporaryDir directory;
    require(directory.isValid(), "Could not create an export test directory");
    QFile exported(directory.filePath("observed.json"));
    const auto chooseExport = [&] {
        require(exportActivity.isEnabled(), "Filtered activity cannot be exported");
        exportActivity.click();
        auto* dialog = dashboard.findChild<QFileDialog*>("activityExportDialog");
        require(dialog && dialog->isVisible() && dialog->windowModality() == Qt::WindowModal,
                "Expected a file chooser modal only to the dashboard");
        dialog->setDirectory(directory.path());
        dialog->selectFile("observed.json");
        return dialog;
    };
    chooseExport()->reject();
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    require(!exported.exists(), "Cancelling the file chooser wrote an export");

    auto* dialog = chooseExport();
    dashboard.setActivity({});
    require(applications.rowCount() == 0 && activity.rowCount() == 0,
            "Empty activity left daemon observations visible");
    require(!exported.exists(), "Activity was written before accepting the export");
    auto* actions = dialog->findChild<QDialogButtonBox*>();
    auto* save = actions ? actions->button(QDialogButtonBox::Save) : nullptr;
    require(save && save->isEnabled(), "Expected an export save action");
    save->click();

    QElapsedTimer timeout;
    timeout.start();
    while (dashboard.statusBar()->currentMessage() == "Exporting activity..." && timeout.elapsed() < 3000) {
        QCoreApplication::processEvents();
        QThread::msleep(1);
    }
    require(dashboard.statusBar()->currentMessage() == "Activity exported" && exported.open(QIODevice::ReadOnly),
            "The confirmed activity export did not complete");
    const auto rows = QJsonDocument::fromJson(exported.readAll()).array();
    const QJsonObject expected {
        {"observedAtUnixNs", "1776000000001234567"},
        {"executable", QString::fromStdString(executable)},
        {"destinationHost", "beta.example"},
        {"destinationIp", "192.0.2.2"},
        {"destinationPort", 443},
        {"protocol", "tcp"},
        {"uid", 1000},
        {"action", "deny"},
    };
    require(rows.size() == 1 && rows.first().toObject() == expected,
            "Export changed the original filtered snapshot or exposed fields outside the activity view");

    noteFilter->clear();
    actionFilter->setCurrentText("All actions");
    dashboard.setActivity({observations.front()});
    require(activity.rowCount() == 1 && cell(activity, 0, 2).contains("192.0.2.4"),
            "An old application scope survived an empty activity snapshot");

    dashboard.setActivity(observations);
    tabs->setCurrentIndex(tabIndex(*tabs, "A&pplications"));
    selectApplication();
    viewActivity.click();
    actionFilter->setCurrentText("Denied");
    destinationFilter->setText("no matching destination");
    noteFilter->setText("investigation");
    notesOnly->setChecked(true);
    dashboard.setHistoryOptions(false, true, false);
    const auto confirmClear = [&] {
        require(clearActivity.isEnabled(), "Activity hidden by filters cannot be cleared");
        clearActivity.click();
        auto* box = dashboard.findChild<QMessageBox*>();
        require(box && box->isVisible() && box->windowModality() == Qt::WindowModal &&
                    box->defaultButton() == box->button(QMessageBox::Cancel),
                "Expected a clear confirmation with Cancel as the default");
        return box;
    };
    confirmClear()->button(QMessageBox::Cancel)->click();
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    require(clearRequests == 0 && applications.rowCount() == 4, "Cancelling clear discarded activity");

    confirmClear()->button(QMessageBox::Discard)->click();
    require(clearRequests == 1 && applications.rowCount() == 0 && activity.rowCount() == 0 &&
                !clearActivity.isEnabled() && !exportActivity.isEnabled(),
            "Confirmed clear left activity in the dashboard or applications list");
    require(dashboard.statusBar()->currentMessage() == "Recent activity cleared",
            "The status bar did not confirm that activity was cleared");
    require(destinationFilter->text() == "no matching destination" && actionFilter->currentText() == "Denied" &&
                noteFilter->text() == "investigation" && notesOnly->isChecked() &&
                results->text() == "Showing 0 of 0 observations",
            "Clearing activity reset the filters or left a stale observation count");
    destinationFilter->clear();
    noteFilter->clear();
    notesOnly->setChecked(false);
    actionFilter->setCurrentText("All actions");
    dashboard.setActivity({observations.front()});
    require(activity.rowCount() == 1 && cell(activity, 0, 2).contains("192.0.2.4"),
            "Clearing activity left a stale application scope or hid a new observation");

    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    dashboard.setActivity({});
    dashboard.setHistoryOptions(false, true, true);
    confirmClear()->button(QMessageBox::Discard)->click();
    require(clearRequests == 2 && dashboard.statusBar()->currentMessage() == "Clearing activity...",
            "The dashboard claimed a failed restore was cleared before verifying the disk");
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    dashboard.setHistoryOptions(false, true, false);
}

void exerciseHistoryOption(Dashboard& dashboard, const std::vector<bool>& requests)
{
    auto* keep = dashboard.findChild<QAction*>("keepActivity");
    require(keep && !keep->isChecked(), "Saved activity was enabled by default");
    const auto openConfirmation = [&] {
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
        keep->trigger();
        auto* box = dashboard.findChild<QMessageBox*>();
        require(box && box->isVisible() && box->defaultButton() == box->button(QMessageBox::Cancel),
                "Changing saved activity did not require explicit confirmation");
        return box;
    };

    dashboard.setHistoryOptions(false, true, false);
    openConfirmation()->button(QMessageBox::Cancel)->click();
    require(requests.empty() && !keep->isChecked(), "Cancelling enabled saved activity");
    openConfirmation()->button(QMessageBox::Yes)->click();
    require(requests == std::vector<bool> {true}, "Opt-in did not request saved activity");

    dashboard.setHistoryOptions(true, true, false);
    openConfirmation()->button(QMessageBox::Cancel)->click();
    require(requests.size() == 1 && keep->isChecked(), "Cancelling removed saved activity");
    openConfirmation()->button(QMessageBox::Yes)->click();
    require(requests == std::vector<bool> {true, false}, "Confirmed removal did not turn off saved activity");
}

void exerciseDestinations(Dashboard& dashboard)
{
    auto* tabs = dashboard.findChild<QTabWidget*>();
    require(tabs != nullptr, "Expected dashboard tabs");
    const auto destinationsIndex = tabIndex(*tabs, "Des&tinations");
    const auto activityIndex = tabIndex(*tabs, "&Activity");
    const auto applicationsIndex = tabIndex(*tabs, "A&pplications");
    auto* destinationsPage = tabs->widget(destinationsIndex);
    auto* destinations = destinationsPage->findChild<QTableWidget*>();
    auto* search = destinationsPage->findChild<QLineEdit*>("endpointFilter");
    auto* view = destinationsPage->findChild<QPushButton*>();
    auto* activity = tabs->widget(activityIndex)->findChild<QTableWidget*>();
    auto* executableFilter = dashboard.findChild<QLineEdit*>("activityExecutableFilter");
    auto* destinationFilter = dashboard.findChild<QLineEdit*>("activityDestinationFilter");
    auto* actionFilter = dashboard.findChild<QComboBox*>("activityActionFilter");
    require(destinations && search && view && activity && executableFilter && destinationFilter && actionFilter,
            "Expected destination grouping and activity controls");
    QLineEdit* scope = nullptr;
    for (auto* field : tabs->widget(activityIndex)->findChildren<QLineEdit*>()) {
        if (field->accessibleName() == "Selected destination") {
            scope = field;
        }
    }
    require(scope != nullptr, "Expected a destination scope label");
    auto* clear = scope->parentWidget()->findChild<QPushButton*>();
    require(clear && clear->text() == "Clear destination", "Expected a destination scope action");

    std::vector<ActivityRow> observations {
        {51, 1'000'000'000, "/app", "192.0.2.1", "alias.example", "tcp", "allow", 443, 1000, "/app"},
        {52, 2'000'000'000, "/other", "192.0.2.1", "other.example", "tcp", "deny", 443, 1001, "/other"},
        {53, 3'000'000'000, "/app", "192.0.2.1", "alias.example", "udp", "allow", 443, 1000, "/app"},
        {54, 4'000'000'000, "/app", "192.0.2.1", "alias.example", "tcp", "allow", 8443, 1000, "/app"},
        {55, 5'000'000'000, "/other", "192.0.2.10", "alias.example", "tcp", "allow", 443, 1001, "/other"},
        {56, 6'000'000'000, "/app", "2001:db8::1", "", "udp", "deny", 53, 1000, "/app"},
        {57, 7'000'000'000, "/app", "192.0.2.1", "", "icmp", "allow", 0, 1000, "/app"},
        {58, 8'000'000'000, "/app", "", "alias.example", "tcp", "allow", 443, 1000, "/app"},
        {59, 9'000'000'000, "/app", "192.0.2.1", "", "tcp", "allow", 65536, 1000, "/app"},
        {60, 10'000'000'000, "/app", "192.0.2.1", "", "truncated...", "allow", 443, 1000, "/app"},
        {61, 11'000'000'000, "/app", std::string("192.0.2.1\0bad", 13), "", "tcp", "allow", 443, 1000, "/app"},
    };
    const auto observationCount = static_cast<int>(observations.size());
    dashboard.setActivity(observations);
    require(destinations->rowCount() == 6 && activity->rowCount() == observationCount,
            "Destination grouping merged distinct endpoints or omitted observations from Activity");
    require(cell(*destinations, 0, 1) == "Unavailable", "Missing port was displayed as a reported port");
    require(!view->isEnabled(), "Destination drill-down was enabled without a selection");

    tabs->setCurrentIndex(destinationsIndex);
    search->setText("[2001:db8::1]:53 UDP");
    require(destinations->rowCount() == 1 && cell(*destinations, 0, 0) == "2001:db8::1",
            "Combined destination search did not find the IPv6 endpoint");
    search->setText("192.0.2.1:443 TCP");
    require(destinations->rowCount() == 1 && cell(*destinations, 0, 3) == "2",
            "The same endpoint was split by host, UID or application");
    const auto lastObserved = cell(*destinations, 0, 4);
    destinations->setCurrentCell(0, 0);
    search->clear();

    executableFilter->setText("stale executable filter");
    destinationFilter->setText("stale destination filter");
    actionFilter->setCurrentText("Allowed");
    observations.insert(observations.begin(),
                        {62, 12'000'000'000, "/new", "192.0.2.0", "", "tcp", "allow", 443, 1000, "/new"});
    dashboard.setActivity(observations);
    require(view->isEnabled() && cell(*destinations, destinations->currentRow(), 0) == "192.0.2.1",
            "Selected destination was lost or changed when table rows moved");
    view->click();
    require(tabs->currentIndex() == activityIndex && scope->isVisible() && scope->text() == "192.0.2.1:443 (tcp)" &&
                executableFilter->text().isEmpty() && destinationFilter->text().isEmpty() &&
                actionFilter->currentText() == "All actions",
            "Drill-down did not show the destination scope with fresh filters");
    require(activity->rowCount() == 2 && cell(*activity, 0, 2) == "alias.example (192.0.2.1:443)" &&
                cell(*activity, 1, 2) == "other.example (192.0.2.1:443)" &&
                lastObserved == cell(*activity, 1, 0) && !lastObserved.isEmpty(),
            "Destination drill-down matched a different endpoint or reported the wrong timestamp");
    executableFilter->setText("/other");
    require(activity->rowCount() == 1, "Executable filtering escaped the destination scope");
    actionFilter->setCurrentText("Allowed");
    require(activity->rowCount() == 0, "The action filter escaped the exact destination scope");
    clear->click();
    require(!scope->isVisible() && executableFilter->text() == "/other" && actionFilter->currentText() == "Allowed" &&
                activity->rowCount() == 1 && cell(*activity, 0, 2).contains("192.0.2.10"),
            "Clearing the destination scope changed an activity filter");

    tabs->setCurrentIndex(destinationsIndex);
    view->click();
    auto* applicationsPage = tabs->widget(applicationsIndex);
    auto* applications = applicationsPage->findChild<QTableWidget*>();
    auto* viewApplication = applicationsPage->findChild<QPushButton*>();
    require(applications && viewApplication, "Expected application drill-down controls");
    tabs->setCurrentIndex(applicationsIndex);
    applications->setCurrentCell(0, 0);
    viewApplication->click();
    require(!scope->isVisible() && activity->rowCount() > 2, "Application drill-down kept the destination scope");
    tabs->setCurrentIndex(destinationsIndex);
    view->click();
    require(scope->isVisible() && activity->rowCount() == 2, "Destination drill-down kept the application scope");

    dashboard.setActivity({});
    require(destinations->rowCount() == 0 && !view->isEnabled() && !scope->isVisible(),
            "An empty snapshot left old destination rows or scope");
    dashboard.setActivity({observations.front()});
    require(activity->rowCount() == 1, "A cleared destination scope hid new observations");
}

void exerciseActivityScopeMenu(Dashboard& dashboard)
{
    auto* tabs = dashboard.findChild<QTabWidget*>();
    require(tabs != nullptr, "Expected dashboard tabs");
    tabs->setCurrentIndex(tabIndex(*tabs, "&Activity"));
    auto* page = tabs->currentWidget();
    auto* activity = page->findChild<QTableWidget*>();
    auto* textFilter = page->findChild<QLineEdit*>("activityDestinationFilter");
    QLineEdit* applicationScope = nullptr;
    QLineEdit* destinationScope = nullptr;
    for (auto* field : page->findChildren<QLineEdit*>()) {
        if (field->accessibleName() == "Selected application") {
            applicationScope = field;
        } else if (field->accessibleName() == "Selected destination") {
            destinationScope = field;
        }
    }
    require(activity && textFilter && applicationScope && destinationScope, "Expected Activity and scope controls");
    const std::vector<ActivityRow> observations {
        {71, 1'000'000'000, "/app", "192.0.2.1", "target.example", "tcp", "allow", 443, 1000, "/app"},
        {72, 2'000'000'000, "/app", "192.0.2.1", "", "tcp", "allow", 8443, 1000, "/app"},
        {73, 3'000'000'000, "/app", "192.0.2.1", "", "tcp", "deny", 443, 1001, "/app"},
        {74, 4'000'000'000, "/app", "192.0.2.10", "", "tcp", "allow", 443, 1001, "/app"},
        {75, 5'000'000'000, "", "", "unknown.example", "tcp", "allow", 443, 1000, ""},
    };
    dashboard.setActivity(observations);

    const auto requestMenu = [&](QContextMenuEvent::Reason reason, const QPoint& position) {
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
        QContextMenuEvent event(reason, position, activity->viewport()->mapToGlobal(position));
        QCoreApplication::sendEvent(reason == QContextMenuEvent::Mouse ? activity->viewport() : activity, &event);
        return activity->findChild<QMenu*>("activityScopeMenu");
    };
    const auto openMenu = [&](int row, QContextMenuEvent::Reason reason) {
        const auto position = activity->visualItemRect(activity->item(row, 2)).center();
        auto* menu = requestMenu(reason, position);
        require(menu && menu->isVisible() && menu->actions().size() == 2, "Expected a row scoping menu");
        return menu;
    };
    const auto choose = [](QMenu* menu, const QString& text) {
        for (auto* action : menu->actions()) {
            if (action->text() == text) {
                require(action->isEnabled(), "A valid row scope was disabled");
                action->trigger();
                menu->hide();
                return;
            }
        }
        throw std::runtime_error("Expected a row scoping action");
    };
    require(!requestMenu(QContextMenuEvent::Mouse, QPoint(3, activity->viewport()->height() - 3)),
            "Clicking below the observations opened a row menu");
    activity->setCurrentCell(2, 0);
    auto* menu = openMenu(0, QContextMenuEvent::Mouse);
    require(activity->currentRow() == 0, "The row menu targeted the previous selection");
    textFilter->setText("target.example");
    choose(menu, "Filter by this application");
    require(textFilter->text().isEmpty() && applicationScope->isVisible() && applicationScope->text() == "/app (UID 1000)" &&
                activity->rowCount() == 2 && cell(*activity, 1, 2).endsWith(":8443"),
            "The application row menu kept a text filter or matched a different UID");

    menu = openMenu(0, QContextMenuEvent::Keyboard);
    choose(menu, "Filter by this destination");
    require(destinationScope->isVisible() && destinationScope->text() == "192.0.2.1:443 (tcp)" &&
                !applicationScope->isVisible() && activity->rowCount() == 2 && cell(*activity, 1, 4) == "1001",
            "The destination row menu kept the application scope or matched a different endpoint");

    menu = openMenu(0, QContextMenuEvent::Mouse);
    dashboard.setActivity({});
    dashboard.setActivity({observations.back()});
    choose(menu, "Filter by this destination");
    require(!destinationScope->isVisible() && activity->rowCount() == 1,
            "A stale row menu scoped a new activity snapshot");
    menu = openMenu(0, QContextMenuEvent::Mouse);
    require(!menu->actions().at(0)->isEnabled() && !menu->actions().at(1)->isEnabled(),
            "The row menu offered scopes without a reported application or numeric destination");
    menu->hide();
    dashboard.setActivity({});
}

void exerciseSummarySorting(Dashboard& dashboard)
{
    auto* tabs = dashboard.findChild<QTabWidget*>();
    require(tabs != nullptr, "Expected dashboard tabs");
    const auto applicationsIndex = tabIndex(*tabs, "A&pplications");
    const auto destinationsIndex = tabIndex(*tabs, "Des&tinations");
    auto* applicationsPage = tabs->widget(applicationsIndex);
    auto* destinationsPage = tabs->widget(destinationsIndex);
    auto* applications = applicationsPage->findChild<QTableWidget*>();
    auto* destinations = destinationsPage->findChild<QTableWidget*>();
    auto* viewApplication = applicationsPage->findChild<QPushButton*>();
    auto* viewDestination = destinationsPage->findChild<QPushButton*>();
    auto* activity = tabs->widget(tabIndex(*tabs, "&Activity"))->findChild<QTableWidget*>();
    require(applications && destinations && viewApplication && viewDestination && activity &&
                applications->isSortingEnabled() && destinations->isSortingEnabled(),
            "Expected sortable summary tables with Activity drill-down");

    const ActivityRow target {81, 3'000'000'700, "/alpha", "192.0.2.1", "", "tcp", "allow", 10000, 1000, "/alpha"};
    std::vector<ActivityRow> observations {
        target,
        {82, 3'000'000'100, "/alpha", "192.0.2.1", "alias.example", "tcp", "allow", 10000, 1000, "/alpha"},
        {83, 3'000'000'800, "/alpha", "192.0.2.1", "", "tcp", "allow", 443, 90, "/alpha"},
    };
    for (std::uint64_t id = 84; id < 95; ++id) {
        observations.push_back({id, 3'000'000'500, "/zulu", "192.0.2.1", "", "tcp", "allow", 90, 7, "/zulu"});
    }
    dashboard.setActivity(observations);
    tabs->setCurrentIndex(applicationsIndex);
    applications->horizontalHeader()->setSortIndicator(3, Qt::DescendingOrder);
    require(cell(*applications, 0, 3) == cell(*applications, 2, 3) && cell(*applications, 0, 1) == "90" &&
                cell(*applications, 1, 1) == "1000" && cell(*applications, 2, 1) == "7",
            "Application timestamps were sorted by their formatted text");
    applications->horizontalHeader()->setSortIndicator(1, Qt::AscendingOrder);
    require(cell(*applications, 0, 1) == "7" && cell(*applications, 2, 1) == "1000",
            "Application UIDs were sorted as strings");
    applications->setCurrentCell(2, 0);
    applications->horizontalHeader()->setSortIndicator(2, Qt::DescendingOrder);
    require(cell(*applications, 0, 2) == "11" && cell(*applications, 1, 2) == "2" &&
                applications->currentRow() == 1 && cell(*applications, 1, 1) == "1000",
            "Application count sort misordered numbers or changed the selected UID");

    tabs->setCurrentIndex(destinationsIndex);
    destinations->horizontalHeader()->setSortIndicator(1, Qt::AscendingOrder);
    require(cell(*destinations, 0, 1) == "90" && cell(*destinations, 2, 1) == "10000",
            "Destination ports were sorted as strings");
    destinations->setCurrentCell(2, 0);
    destinations->horizontalHeader()->setSortIndicator(4, Qt::DescendingOrder);
    require(cell(*destinations, 0, 1) == "443" && cell(*destinations, 2, 1) == "90" &&
                destinations->currentRow() == 1 && cell(*destinations, 1, 1) == "10000",
            "Destination timestamp sort lost precision or changed the selected port");
    destinations->horizontalHeader()->setSortIndicator(3, Qt::DescendingOrder);
    require(cell(*destinations, 0, 3) == "11" && cell(*destinations, 1, 3) == "2",
            "Destination counts were sorted as strings");

    for (std::uint64_t id = 95; id < 105; ++id) {
        observations.push_back(target);
        observations.back().id = id;
    }
    dashboard.setActivity(observations);
    require(viewDestination->isEnabled() && destinations->currentRow() == 0 &&
                cell(*destinations, 0, 1) == "10000" && cell(*destinations, 0, 3) == "12",
            "Destination selection or sort order changed after a report");
    viewDestination->click();
    require(activity->rowCount() == 12 && cell(*activity, 0, 2).endsWith(":10000"),
            "Destination drill-down used the wrong endpoint after sorting");
    tabs->setCurrentIndex(applicationsIndex);
    require(viewApplication->isEnabled() && applications->currentRow() == 0 && cell(*applications, 0, 1) == "1000" &&
                cell(*applications, 0, 2) == "12",
            "Application selection or sort order changed after a report");
    viewApplication->click();
    require(activity->rowCount() == 12 && cell(*activity, 0, 4) == "1000",
            "Application drill-down used the wrong UID after sorting");
    dashboard.setActivity({});
}

void exerciseDaemonSettings(Dashboard& dashboard)
{
    auto* tabs = dashboard.findChild<QTabWidget*>();
    require(tabs != nullptr, "Expected dashboard tabs");
    tabs->setCurrentIndex(tabIndex(*tabs, "Dae&mon"));
    const auto value = [&](const char* name) {
        const auto* label = tabs->currentWidget()->findChild<QLabel*>(name);
        require(label && label->isVisible() && label->textFormat() == Qt::PlainText,
                "Expected a visible plain-text daemon setting");
        return label->text();
    };
    const auto allUnavailable = [&] {
        return value("daemonDefaultAction") == "Unavailable" &&
               value("daemonFirewallBackend") == "Unavailable" &&
               value("daemonProcessMonitor") == "Unavailable" &&
               value("daemonInterceptUnknown") == "Unavailable";
    };
    require(value("daemonSettingsSource") == "Waiting for a verified OpenSnitch connection." && allUnavailable(),
            "Settings appeared without a verified connection");

    const DaemonSettings settings {"deny", "nftables", "proc", false};
    dashboard.setDaemonSettings(&settings);
    require(value("daemonSettingsSource") == "Configuration file reported at connection." &&
                value("daemonDefaultAction") == "deny" && value("daemonFirewallBackend") == "nftables" &&
                value("daemonProcessMonitor") == "proc" && value("daemonInterceptUnknown") == "No",
            "The daemon settings view lost a reported value or treated false as unavailable");

    const DaemonSettings partial { {}, {}, "ebpf", true };
    dashboard.setDaemonSettings(&partial);
    require(value("daemonDefaultAction") == "Unavailable" && value("daemonFirewallBackend") == "Unavailable" &&
                value("daemonProcessMonitor") == "ebpf" && value("daemonInterceptUnknown") == "Yes",
            "A replacement snapshot retained settings from the previous connection");

    const DaemonSettings missing;
    dashboard.setDaemonSettings(&missing);
    require(allUnavailable() && value("daemonSettingsSource") == "Configuration values unavailable for this connection.",
            "An unavailable file was presented as a verified set of values");
    dashboard.setDaemonSettings(nullptr);
    require(allUnavailable() && value("daemonSettingsSource") == "Waiting for a verified OpenSnitch connection.",
            "Disconnect left daemon settings visible");
}

void exerciseDaemonCounters(Dashboard& dashboard)
{
    using namespace std::chrono_literals;
    auto* tabs = dashboard.findChild<QTabWidget*>();
    require(tabs != nullptr, "Expected dashboard tabs");
    tabs->setCurrentIndex(tabIndex(*tabs, "Dae&mon"));
    const auto value = [&](const char* name) {
        const auto* label = tabs->currentWidget()->findChild<QLabel*>(name);
        require(label && label->isVisible() && label->textFormat() == Qt::PlainText,
                "Expected a visible plain-text daemon counter");
        return label->text();
    };
    const auto waiting = [&] {
        return value("daemonCounterStatus") == "Waiting for a verified OpenSnitch report." &&
               value("daemonConnections") == "Unavailable" && value("daemonAccepted") == "Unavailable" &&
               value("daemonDropped") == "Unavailable" && value("daemonIgnored") == "Unavailable" &&
               value("daemonDnsResponses") == "Unavailable" && value("daemonRuleHits") == "Unavailable" &&
               value("daemonRuleMisses") == "Unavailable";
    };
    require(waiting(), "Counters appeared before a verified report");

    const auto received = std::chrono::steady_clock::time_point(100s);
    const DaemonCounters report {std::numeric_limits<std::uint64_t>::max(), 42, 0, 3, 7, 18, 5, received};
    dashboard.setDaemonCounters(report, received + 1s);
    require(value("daemonConnections") == "18446744073709551615" && value("daemonAccepted") == "42" &&
                value("daemonDropped") == "0" && value("daemonIgnored") == "3" &&
                value("daemonDnsResponses") == "7" && value("daemonRuleHits") == "18" &&
                value("daemonRuleMisses") == "5" &&
                value("daemonCounterStatus") == "OpenSnitch report received 1 s ago.",
            "The display changed a reported counter, lost a zero, or showed an incorrect age");

    dashboard.setDaemonCounters(report, received + 6s);
    require(value("daemonCounterStatus") == "OpenSnitch report received 6 s ago." &&
                value("daemonAccepted") == "42", "An idle report did not keep its value and show its age");

    const DaemonCounters reset {1, 0, 1, 0, 0, 0, 1, received + 7s};
    dashboard.setDaemonCounters(reset, reset.receivedAt);
    require(value("daemonConnections") == "1" && value("daemonAccepted") == "0" &&
                value("daemonCounterStatus") == "OpenSnitch report received 0 s ago.",
            "A new report did not replace previous counts and age");
    dashboard.setDaemonCounters(std::nullopt, reset.receivedAt);
    require(waiting(), "Disconnect left a previous counter report visible");
}

void exerciseSystemFirewall(Dashboard& dashboard)
{
    auto* tabs = dashboard.findChild<QTabWidget*>();
    require(tabs != nullptr, "Expected dashboard tabs");
    tabs->setCurrentIndex(tabIndex(*tabs, "S&ystem firewall"));
    auto* page = tabs->currentWidget();
    const auto table = [page](const QString& name) -> QTableWidget& {
        for (auto* candidate : page->findChildren<QTableWidget*>()) {
            if (candidate->accessibleName() == name) {
                return *candidate;
            }
        }
        throw std::runtime_error("Expected a system firewall table");
    };
    auto& chains = table("Reported system firewall chains");
    auto& rules = table("Rules in selected system firewall entry");
    auto* status = page->findChild<QLabel*>("systemFirewallStatus");
    auto* ruleLabel = page->findChild<QLabel*>("systemFirewallRulesLabel");
    auto* search = page->findChild<QLineEdit*>("systemFirewallSearch");
    auto* results = page->findChild<QLabel*>("systemFirewallResults");
    require(status && ruleLabel && search && results && status->textFormat() == Qt::PlainText &&
                chains.rowCount() == 0 && rules.rowCount() == 0 && status->text().startsWith("Waiting") &&
                results->text() == "Showing 0 of 0 entries",
            "System firewall rows appeared before the connection was verified");

    dashboard.setSystemFirewall(true, nullptr);
    require(status->text().contains("unavailable"), "An absent report appeared as an empty inventory");
    dashboard.setSystemFirewall(true, std::make_shared<const SystemFirewallSnapshot>());
    require(chains.rowCount() == 0 && status->text().contains("configured as disabled") &&
                status->text().contains("Empty inventory"),
            "An empty report was confused with an unavailable report");

    const auto snapshot = std::make_shared<const SystemFirewallSnapshot>(SystemFirewallSnapshot {
        true,
        {
            {"inet", "opensnitch", "input", "input", "drop", false,
             {{"<em>Example</em>", "accept", true}, {"Reported rule", "return", false}}},
            {"", "filter", "OUTPUT", "", "", true, {{"Legacy example", "ACCEPT", false}}},
            {"inet", "opensnitch", "forward", "forward", "accept", false, {}, true},
            {"inet", "opensnitch", "output", "output", "accept", false, {}},
        },
        true,
    });
    dashboard.setSystemFirewall(true, snapshot);
    require(chains.rowCount() == 4 && rules.rowCount() == 0 &&
                status->text().contains("configured as enabled") && status->text().contains("display limits") &&
                results->text() == "Showing 4 of 4 entries",
            "The system firewall view lost an inventory row or its report state");
    require(cell(chains, 0, 0) == "inet" && cell(chains, 0, 2) == "input" && cell(chains, 0, 4) == "drop" &&
                cell(chains, 1, 5) == "Legacy rule",
            "The firewall view changed the chain metadata or lost the legacy label");

    chains.setCurrentCell(0, 0);
    require(rules.rowCount() == 2 && cell(rules, 0, 0) == "<em>Example</em>" &&
                cell(rules, 0, 1) == "accept" && cell(rules, 0, 2) == "Enabled" && cell(rules, 1, 2) == "Disabled",
            "The selected chain did not show its reported rule metadata");
    dashboard.setSystemFirewall(true, snapshot);
    require(rules.rowCount() == 2, "An unchanged report lost the selected chain");
    chains.setCurrentCell(1, 0);
    require(rules.rowCount() == 1 && cell(rules, 0, 0) == "Legacy example",
            "Selecting a legacy entry left another chain's rules visible");
    chains.setCurrentCell(2, 0);
    require(rules.rowCount() == 0 && ruleLabel->text() == "Rule list limited for this entry.",
            "The rule cap looked like an empty chain or left earlier rules visible");
    chains.setCurrentCell(3, 0);
    require(rules.rowCount() == 0 && ruleLabel->text() == "Empty rule list for this entry.",
            "An empty chain was presented as a truncated rule list");

    chains.setCurrentCell(0, 0);
    rules.setCurrentCell(1, 0);
    search->setText("  <EM>example</EM>  ");
    require(results->text() == "Showing 1 of 4 entries" && !chains.isRowHidden(0) && chains.isRowHidden(1) &&
                rules.rowCount() == 2 && rules.item(1, 0)->isSelected(),
            "Rule description search lost the matching entry or rebuilt its selected rule list");
    search->setText("RETURN");
    require(results->text() == "Showing 1 of 4 entries" && !chains.isRowHidden(0),
            "Search did not match a reported rule target");
    search->setText("  OuTpUt  ");
    require(results->text() == "Showing 2 of 4 entries" && !chains.isRowHidden(1) && !chains.isRowHidden(3) &&
                chains.isRowHidden(0) && rules.rowCount() == 0,
            "Search did not match chain and legacy metadata or left hidden entry rules visible");
    search->setText("no matching entry");
    require(results->text() == "Showing 0 of 4 entries" && rules.rowCount() == 0 && ruleLabel->isHidden() &&
                status->text().contains("display limits") && !status->text().contains("Empty inventory"),
            "An empty search result obscured the snapshot status");
    search->setText("example");
    chains.setCurrentCell(0, 0);
    dashboard.setSystemFirewall(false, nullptr);
    require(chains.rowCount() == 0 && rules.rowCount() == 0 && status->text().startsWith("Waiting") &&
                results->text() == "Showing 0 of 0 entries",
            "Disconnect left a system firewall report visible");
    dashboard.setSystemFirewall(true, snapshot);
    require(results->text() == "Showing 2 of 4 entries" && rules.rowCount() == 0,
            "A new report ignored the search or restored an old selection");
    search->clear();
    require(results->text() == "Showing 4 of 4 entries" && rules.rowCount() == 0,
            "Clearing search did not restore the full reported inventory");
    dashboard.setSystemFirewall(false, nullptr);
}

void exerciseActivityNotes(Dashboard& dashboard,
                           const std::vector<std::pair<std::uint64_t, std::string>>& noteEdits)
{
    auto* tabs = dashboard.findChild<QTabWidget*>();
    require(tabs != nullptr, "Expected dashboard tabs");
    tabs->setCurrentIndex(tabIndex(*tabs, "&Activity"));
    auto* page = tabs->currentWidget();
    auto* activity = page->findChild<QTableWidget*>();
    auto* noteFilter = page->findChild<QLineEdit*>("activityNoteFilter");
    auto* notesOnly = page->findChild<QCheckBox*>("activityNotesOnly");
    QPushButton* edit = nullptr;
    for (auto* button : page->findChildren<QPushButton*>()) {
        if (button->text() == "Edit &note...") {
            edit = button;
            break;
        }
    }
    require(activity && edit && noteFilter && notesOnly, "Expected an activity table and note controls");

    ActivityRow first {41, 1000, "/usr/bin/example", "192.0.2.1", "", "tcp", "allow", 443, 1000,
                       "/usr/bin/example", "Initial note"};
    ActivityRow second = first;
    second.id = 42;
    second.note.clear();
    dashboard.setActivity({first, second});
    require(!edit->isEnabled(), "A note could be edited without selecting an observation");

    const auto openEditor = [&] {
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
        require(edit->isEnabled(), "Could not edit the selected observation's note");
        edit->click();
        auto* dialog = dashboard.findChild<QDialog*>("activityNoteDialog");
        require(dialog && dialog->isVisible() && dialog->windowModality() == Qt::WindowModal,
                "Expected a note dialog modal only to the dashboard");
        return dialog;
    };
    activity->setCurrentCell(0, 0);
    auto* dialog = openEditor();
    auto* input = dialog->findChild<QLineEdit*>("activityNoteText");
    auto* buttons = dialog->findChild<QDialogButtonBox*>();
    require(input && input->text() == "Initial note" && buttons &&
                buttons->button(QDialogButtonBox::Cancel)->isDefault(),
            "The editor did not show the current note with Cancel as its default");
    input->setText("Cancelled edit");
    buttons->button(QDialogButtonBox::Cancel)->click();
    require(noteEdits.empty(), "Cancelling a note saved the draft");

    dialog = openEditor();
    input = dialog->findChild<QLineEdit*>("activityNoteText");
    buttons = dialog->findChild<QDialogButtonBox*>();
    require(input && buttons, "Expected the note input and actions");
    input->setText(QString("Unsafe") + QChar(0x202e));
    buttons->button(QDialogButtonBox::Save)->click();
    require(dialog->isVisible() && noteEdits.empty(), "The note editor accepted a direction-changing character");
    dashboard.setActivity({second, first});
    input->setText("  <b>Investigation note</b>  ");
    buttons->button(QDialogButtonBox::Save)->click();
    require(noteEdits.size() == 1 && noteEdits.front().first == 41 &&
                noteEdits.front().second == "<b>Investigation note</b>",
            "Saving used the replacement row instead of the selected observation or changed the note");
    first.note = noteEdits.front().second;
    dashboard.setActivity({second, first});
    require(cell(*activity, 0, 6).isEmpty() && cell(*activity, 1, 6) == "<b>Investigation note</b>",
            "The Activity table misplaced or interpreted the note");

    activity->setCurrentCell(1, 0);
    notesOnly->setChecked(true);
    noteFilter->setText("investigation");
    require(activity->rowCount() == 1 && edit->isEnabled(), "Note filtering lost the matching selected observation");
    first.note = "Revised note";
    dashboard.setActivity({second, first});
    require(activity->rowCount() == 0 && !edit->isEnabled(), "An edited note still matched its previous text");
    noteFilter->clear();
    require(activity->rowCount() == 1 && cell(*activity, 0, 6) == "Revised note",
            "Has note did not find the edited observation");
    notesOnly->setChecked(false);
}

void exerciseActivityDetails(Dashboard& dashboard)
{
    auto* tabs = dashboard.findChild<QTabWidget*>();
    require(tabs != nullptr, "Expected dashboard tabs");
    tabs->setCurrentIndex(tabIndex(*tabs, "&Activity"));
    auto* page = tabs->currentWidget();
    auto* activity = page->findChild<QTableWidget*>();
    auto* toggle = page->findChild<QPushButton*>("showActivityDetails");
    auto* pane = page->findChild<QPlainTextEdit*>();
    auto* filter = page->findChild<QComboBox*>("activityActionFilter");
    require(activity && toggle && pane && filter && pane->isReadOnly() && pane->isHidden() && !toggle->isChecked(),
            "Expected a read-only observation details pane hidden initially");

    const std::string path = "/opt/" + std::string(512, 'x') + "/client\\u000a<displayed>";
    ActivityRow first {71, 1'776'000'000'001'234'567, path, "2001:db8::1", "<client>.example", "tcp", "allow",
                       443, 1000, "/internal/raw-executable", "<b>Local note</b>"};
    const ActivityRow second {72, 0, "", "", "", "", "deny", 0, std::numeric_limits<std::uint32_t>::max(), ""};
    dashboard.setActivity({first, second});
    toggle->click();
    require(pane->isVisible() && pane->toPlainText().isEmpty(), "Details showed an unselected observation");
    activity->setCurrentCell(0, 0);
    const auto expected = QString("Observed at: %1\nExecutable: %2\nUID: 1000\n"
                                  "Destination host: <client>.example\nDestination address: 2001:db8::1\n"
                                  "Destination port: 443\nProtocol: tcp\nReported action: allow\n"
                                  "Local note: <b>Local note</b>")
                              .arg(cell(*activity, 0, 0), QString::fromStdString(path));
    require(pane->toPlainText() == expected, "Details omitted fields, used the raw key or interpreted markup");

    dashboard.setActivity({second, first});
    require(activity->currentRow() == 1 && pane->toPlainText() == expected,
            "Details followed the old table position after a refresh");
    first.note = "Updated note";
    dashboard.setActivity({second, first});
    require(pane->toPlainText().endsWith("Local note: Updated note"), "Details retained an old note");

    filter->setCurrentText("Denied");
    require(pane->toPlainText().isEmpty() && activity->rowCount() == 1,
            "Details retained a filtered-out observation or selected its replacement");
    activity->setCurrentCell(0, 0);
    require(pane->toPlainText() == "Observed at: Unavailable\nExecutable: Unavailable\nUID: Unknown\n"
                                 "Destination host: Unavailable\nDestination address: Unavailable\n"
                                 "Destination port: Unavailable\nProtocol: Unavailable\nReported action: deny\n"
                                 "Local note: None",
            "Details did not mark missing observation fields");
    toggle->click();
    require(pane->isHidden() && pane->toPlainText().isEmpty(), "Hiding Details retained the displayed fields");
    toggle->click();
    require(pane->isVisible() && pane->toPlainText().contains("Reported action: deny"),
            "Reopening Details did not show the current selection");
    dashboard.setActivity({});
    require(pane->toPlainText().isEmpty(), "Empty activity retained observation details");
    filter->setCurrentText("All actions");
    toggle->click();
}

void exerciseRuleSearch(Dashboard& dashboard)
{
    auto* tabs = dashboard.findChild<QTabWidget*>();
    require(tabs != nullptr, "Expected dashboard tabs");
    tabs->setCurrentIndex(tabIndex(*tabs, "&Rules"));
    auto* page = tabs->currentWidget();
    auto* search = page->findChild<QLineEdit*>("ruleSearch");
    auto* lists = page->findChild<QCheckBox*>();
    auto* results = page->findChild<QLabel*>("ruleResults");
    auto* rules = page->findChild<QTableWidget*>();
    auto* details = page->findChild<QPlainTextEdit*>();
    auto* splitter = page->findChild<QSplitter*>();
    require(search && lists && results && rules && details && splitter && splitter->orientation() == Qt::Vertical,
            "Expected Rules search controls and a resizable details pane");

    const RuleRow ordinary {"shared name", "allow", "always", "process.path simple /usr/bin/example",
                            "Enabled at connection", 11, false,
                            "Priority rule setting off\nConnection logging on\n\n"
                            "Reported conditions\nprocess.path simple /usr/bin/example\n"};
    const RuleRow list {"shared name", "deny", "until restart", "lists.ips lists /synthetic/list",
                        "Disabled at connection", 12, true,
                        "Priority rule setting on\nConnection logging off\n\n"
                        "Reported conditions\n  lists.ips lists /synthetic/list\n  dest.host simple <fixture>\n"};
    const RuleRow pending {"recent request", "deny", "always", "dest.ip simple 192.0.2.1",
                           "Requested; awaiting daemon report", 13, false,
                           "Requested conditions\ndest.ip simple 192.0.2.1\n"};
    dashboard.setRules({ordinary, list});
    require(results->text() == "Showing 2 of 2 rules" && details->isReadOnly() && details->toPlainText().isEmpty(),
            "Expected the full rule report and no details before selection");

    rules->setCurrentCell(1, 0);
    require(details->toPlainText() == QString::fromStdString(list.details),
            "Expected the selected rule's full plain-text report");
    dashboard.setRules({pending, ordinary, list});
    require(rules->item(2, 0)->isSelected() &&
                details->toPlainText() == QString::fromStdString(list.details),
            "Refreshing rules selected a duplicate name instead of the original rule");

    search->setText("  SyNtHeTiC/LIST  ");
    require(rules->isRowHidden(0) && rules->isRowHidden(1) && !rules->isRowHidden(2) &&
                results->text() == "Showing 1 of 3 rules",
            "Search did not match the displayed predicate case-insensitively");
    lists->setChecked(true);
    require(results->text() == "Showing 1 of 3 rules", "The list filter removed a matching list rule");
    search->setText("awaiting daemon report");
    require(results->text() == "Showing 0 of 3 rules" && details->toPlainText().isEmpty(),
            "Intersecting filters left an ineligible rule or its details visible");
    lists->setChecked(false);
    require(!rules->isRowHidden(0) && results->text() == "Showing 1 of 3 rules",
            "Search did not match the requested state");
    rules->setCurrentCell(0, 0);
    require(details->toPlainText() == QString::fromStdString(pending.details),
            "Selecting another rule left stale details visible");

    search->clear();
    lists->setChecked(true);
    require(rules->isRowHidden(0) && rules->isRowHidden(1) && !rules->isRowHidden(2) &&
                results->text() == "Showing 1 of 3 rules",
            "The list filter did not use the reported predicate type");
    rules->setCurrentCell(2, 0);
    dashboard.setRules({});
    require(rules->rowCount() == 0 && results->text() == "Showing 0 of 0 rules" && details->toPlainText().isEmpty(),
            "Clearing the report left stale rule rows or details");
}

void exerciseListSources(Dashboard& dashboard)
{
    auto* tabs = dashboard.findChild<QTabWidget*>();
    require(tabs != nullptr, "Expected dashboard tabs");
    const auto sourcesIndex = tabIndex(*tabs, "List so&urces");
    const auto rulesIndex = tabIndex(*tabs, "&Rules");
    auto* sourcesPage = tabs->widget(sourcesIndex);
    auto* rulesPage = tabs->widget(rulesIndex);
    auto* sources = sourcesPage->findChild<QTableWidget*>();
    auto* search = sourcesPage->findChild<QLineEdit*>("listSourceSearch");
    auto* results = sourcesPage->findChild<QLabel*>("listSourceResults");
    auto* view = sourcesPage->findChild<QPushButton*>();
    auto* rules = rulesPage->findChild<QTableWidget*>();
    auto* ruleSearch = rulesPage->findChild<QLineEdit*>("ruleSearch");
    auto* listsOnly = rulesPage->findChild<QCheckBox*>();
    auto* details = rulesPage->findChild<QPlainTextEdit*>();
    QLineEdit* scope = nullptr;
    for (auto* field : rulesPage->findChildren<QLineEdit*>()) {
        if (field->accessibleName() == "Selected list source") {
            scope = field;
        }
    }
    require(sources && search && results && view && rules && ruleSearch && listsOnly && details && scope,
            "Expected the list inventory and rule controls");
    auto* clear = scope->parentWidget()->findChild<QPushButton*>();
    require(clear && clear->text() == "Clear list source", "Expected a list scope clear action");

    const RuleListSource ips {"/local/lists/alpha", "lists.ips"};
    const RuleListSource domains {ips.directory, "lists.domains"};
    const RuleListSource prefix {"/local/lists/alpha-extra", ips.predicate};
    const std::vector<RuleRow> report {
        {"Shared name", "allow", "always", "", "Enabled", 41, true, "First rule", {ips, ips}},
        {"Shared name", "deny", "always", "", "Enabled", 42, true, "Second rule", {ips}},
        {"Different predicate", "deny", "always", "", "Enabled", 43, true, "Domain rule", {domains}},
        {"Different directory", "deny", "always", "", "Enabled", 44, true, "Prefix rule", {prefix}},
        {"Plain rule", "allow", "always", ips.directory, "Enabled", 45},
    };
    dashboard.setRules(report);
    tabs->setCurrentIndex(sourcesIndex);
    require(sources->rowCount() == 3 && results->text() == "Showing 3 of 3 list sources" && !view->isEnabled(),
            "The list inventory merged predicates or counted a plain rule");
    search->setText("  LiStS.iPs ");
    require(sources->rowCount() == 2 && cell(*sources, 0, 0) == QString::fromStdString(ips.directory) &&
                cell(*sources, 0, 2) == "2" && cell(*sources, 1, 2) == "1",
            "Search or counting did not group exact sources and distinct rules");
    sources->setCurrentCell(0, 0);
    ruleSearch->setText("stale query");
    listsOnly->setChecked(true);
    view->click();
    require(tabs->currentIndex() == rulesIndex && scope->isVisible() &&
                scope->text() == "/local/lists/alpha (lists.ips)" && ruleSearch->text().isEmpty() &&
                !listsOnly->isChecked() && !rules->isRowHidden(0) && !rules->isRowHidden(1) &&
                rules->isRowHidden(2) && rules->isRowHidden(3) && rules->isRowHidden(4),
            "List source drill-down used display text or retained a previous filter");
    rules->setCurrentCell(1, 0);
    require(details->toPlainText() == "Second rule", "The scope lost the selected rule's identity");
    ruleSearch->setText("Different");
    require(rules->isRowHidden(2) && rules->isRowHidden(3) && details->toPlainText().isEmpty(),
            "Rule search escaped the list scope");
    clear->click();
    require(!scope->isVisible() && ruleSearch->text() == "Different" && !rules->isRowHidden(2) &&
                !rules->isRowHidden(3), "Clearing the list scope also changed rule search");
    tabs->setCurrentIndex(sourcesIndex);
    view->click();
    dashboard.setRules({});
    require(sources->rowCount() == 0 && !view->isEnabled() && !scope->isVisible(),
            "Clearing daemon rules left list sources or a stale scope");

    search->clear();
    std::vector<RuleRow> capped;
    for (std::uint64_t id = 1; id <= 251; ++id) {
        capped.push_back({"List rule", "allow", "always", "", "Enabled", id, true, "",
                          {{"/lists/" + std::to_string(id), "lists.ips"}}});
    }
    dashboard.setRules(capped);
    require(sources->rowCount() == 250 && results->text().endsWith("Some sources omitted"),
            "The list source cap was bypassed or went unreported");
    dashboard.setRules(report, true);
    require(sources->rowCount() == 3 && results->text().endsWith("Some sources omitted"),
            "A truncated daemon report looked like a complete source inventory");
    dashboard.setRules({});
}

void exerciseAlertFilters(Dashboard& dashboard)
{
    auto* tabs = dashboard.findChild<QTabWidget*>();
    require(tabs != nullptr, "Expected dashboard tabs");
    tabs->setCurrentIndex(tabIndex(*tabs, "A&lerts"));
    auto* page = tabs->currentWidget();
    auto* table = page->findChild<QTableWidget*>();
    auto* details = page->findChild<QPlainTextEdit*>();
    auto* search = page->findChild<QLineEdit*>("alertSearch");
    auto* severity = page->findChild<QComboBox*>("alertSeverity");
    auto* results = page->findChild<QLabel*>("alertResults");
    require(table && details && details->isReadOnly() && search && severity && results,
            "Expected alert filters and read-only details");
    require(severity->currentText() == "All severities" && results->text() == "Showing 0 of 0 alerts",
            "Expected unfiltered alerts and an empty count at launch");

    const std::string message = std::string(300, 'x') + " <b>Connection warning</b>";
    const AlertRow warning {81, "Warning", message};
    const AlertRow error {82, "Error", message};
    const AlertRow info {83, "Info", "Connection monitor started"};
    const AlertRow other {84, "Alert", "Details unavailable"};
    const AlertRow duplicate {85, "Warning", message};
    dashboard.setAlerts({warning, error, info, other});
    require(results->text() == "Showing 4 of 4 alerts", "The default filters hid an alert");

    search->setText("  cOnNeCtIoN  ");
    require(results->text() == "Showing 3 of 4 alerts" && table->isRowHidden(3),
            "Alert search did not match the full message case-insensitively");
    severity->setCurrentText("Warning");
    require(results->text() == "Showing 1 of 4 alerts" && !table->isRowHidden(0) && table->isRowHidden(1) &&
                table->isRowHidden(2),
            "The severity filter did not intersect with the message search");
    table->setCurrentCell(0, 0);
    require(details->toPlainText() == QString::fromStdString(message),
            "Alert details shortened or interpreted the selected message");

    dashboard.setAlerts({duplicate, error, warning, info, other});
    require(results->text() == "Showing 2 of 5 alerts" && table->currentRow() == 2 && table->item(2, 0)->isSelected() &&
                details->toPlainText() == QString::fromStdString(message),
            "A new report replaced the selected alert with an identical message");
    severity->setCurrentText("Error");
    require(results->text() == "Showing 1 of 5 alerts" && details->toPlainText().isEmpty(),
            "Hiding the selected alert left its details visible");
    table->setCurrentCell(1, 0);
    dashboard.setAlerts({duplicate, warning, info, other});
    require(results->text() == "Showing 0 of 4 alerts" && details->toPlainText().isEmpty(),
            "Removing the selected alert left its message or a stale result count");
    severity->setCurrentText("Alert");
    require(results->text() == "Showing 0 of 4 alerts", "Severity search ignored the message filter");
    search->clear();
    require(results->text() == "Showing 1 of 4 alerts" && !table->isRowHidden(3) && details->toPlainText().isEmpty(),
            "Clearing search changed the severity or resurrected old details");
    dashboard.setAlerts({});
    require(table->rowCount() == 0 && results->text() == "Showing 0 of 0 alerts", "An empty report retained alerts");
}

} // namespace

int main(int argc, char* argv[])
{
    QApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    QApplication app(argc, argv);
    int clearRequests = 0;
    std::vector<bool> historyRequests;
    std::vector<std::pair<std::uint64_t, std::string>> noteEdits;
    Dashboard dashboard([] {}, [] {}, [&] { ++clearRequests; },
                        [&](bool enabled) { historyRequests.push_back(enabled); },
                        [&](std::uint64_t id, std::string note) {
                            noteEdits.emplace_back(id, std::move(note));
                            return true;
                        });
    dashboard.show();
    try {
        exercise(dashboard, clearRequests);
        exerciseDestinations(dashboard);
        exerciseActivityScopeMenu(dashboard);
        exerciseSummarySorting(dashboard);
        exerciseHistoryOption(dashboard, historyRequests);
        exerciseDaemonSettings(dashboard);
        exerciseDaemonCounters(dashboard);
        exerciseSystemFirewall(dashboard);
        exerciseActivityNotes(dashboard, noteEdits);
        exerciseActivityDetails(dashboard);
        exerciseRuleSearch(dashboard);
        exerciseListSources(dashboard);
        exerciseAlertFilters(dashboard);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
    return 0;
}
