#include "appearance.h"
#include "connection_prompt.h"

#include <QAbstractItemView>
#include <QApplication>
#include <QMenu>
#include <QButtonGroup>
#include <QComboBox>
#include <QFrame>
#include <QKeyEvent>
#include <QLabel>
#include <QMouseEvent>
#include <QPalette>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScreen>
#include <QScrollArea>
#include <QShortcutEvent>
#include <QToolButton>

#include <limits>
#include <stdexcept>
#include <vector>

namespace {

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void pressKey(QWidget* target, Qt::Key key)
{
    const auto modifiers = key == Qt::Key_Enter ? Qt::KeypadModifier : Qt::NoModifier;
    for (auto type : {QEvent::KeyPress, QEvent::KeyRelease}) {
        QKeyEvent event(type, key, modifiers);
        QApplication::sendEvent(target, &event);
    }
}

void clickButton(QPushButton* target)
{
    const auto center = target->rect().center();
    for (auto type : {QEvent::MouseButtonPress, QEvent::MouseButtonRelease}) {
        const auto buttons = type == QEvent::MouseButtonPress ? Qt::LeftButton : Qt::NoButton;
        QMouseEvent event(type, center, target->mapToGlobal(center), Qt::LeftButton, buttons, Qt::NoModifier);
        QApplication::sendEvent(target, &event);
    }
}

void checkDurationPopup(QComboBox& duration)
{
    duration.showPopup();
    QApplication::processEvents();
    auto* view = duration.view();
    const auto index = view->currentIndex();
    require(index.row() == duration.currentIndex(), "Duration selection changed while opening the menu");
    // Check the rendered row. A native popup can ignore the palette and paint white on white.
    const auto row = view->viewport()->grab(view->visualRect(index)).toImage();
    duration.hidePopup();
    int background = 0;
    int text = 0;
    for (int y = 0; y < row.height(); ++y) {
        for (int x = 0; x < row.width(); ++x) {
            const auto pixel = row.pixelColor(x, y);
            if (pixel.alpha() == 255 && pixel.lightness() < 150 && pixel.blue() > pixel.red() + 50) {
                ++background;
            } else if (pixel.alpha() == 255 && pixel.lightness() > 200) {
                ++text;
            }
        }
    }
    require(background > row.width() * row.height() / 2 && text > 10,
            "Selected duration must have a solid blue background and visible light text");
}

void exerciseActions(ConnectionPrompt& dialog, const Prompt& request)
{
    QPushButton* allow = nullptr;
    QPushButton* deny = nullptr;
    QPushButton* activity = nullptr;
    for (auto* button : dialog.findChildren<QPushButton*>()) {
        if (button->property("decision") == "allow") {
            allow = button;
        } else if (button->property("decision") == "deny") {
            deny = button;
        } else if (button->text() == "Acti&vity") {
            activity = button;
        }
    }
    require(allow && deny && activity, "Missing prompt actions");
    std::vector<Decision> decisions;
    int inspections = 0;
    int pendingClicks = 0;
    QObject receiver;
    QObject::connect(&dialog, &ConnectionPrompt::decisionRequested, &receiver,
                     [&](Decision decision) { decisions.push_back(decision); });
    QObject::connect(&dialog, &ConnectionPrompt::activityRequested, &receiver, [&] { ++inspections; });
    QObject::connect(&dialog, &ConnectionPrompt::pendingRequested, &receiver, [&] { ++pendingClicks; });

    auto* initial = dialog.findChild<QToolButton*>("technicalDetails");
    require(initial && initial->isCheckable() && dialog.focusWidget() == initial, "New requests must focus Details");
    auto* pending = dialog.findChild<QPushButton*>("pendingRequests");
    dialog.setPendingCount(1);
    require(pending && !pending->isVisible(), "A single request must not show a chooser");
    dialog.setPendingCount(3);
    require(pending->isVisible() && pending->text().contains("3"), "Missing pending request count");
    pending->click();
    uint64_t chosen = 0;
    QObject::connect(&dialog, &ConnectionPrompt::pendingSelected, &receiver, [&](uint64_t id) { chosen = id; });
    auto second = request;
    second.id += 1;
    second.path = "/usr/bin/other";
    dialog.showPendingRequests({request, second}, request.id);
    auto* chooser = dialog.findChild<QMenu*>();
    require(chooser && chooser->isVisible() && chooser->actions().size() == 2 &&
                chooser->actions().first()->isChecked() && chooser->actions().last()->text().contains("other"),
            "The chooser lost the current selection or another request");
    chooser->actions().last()->trigger();
    require(chosen == second.id, "The chooser selected the wrong request ID");
    dialog.setPendingCount(1);
    require(!chooser->isVisible(), "A changed queue left old request actions visible");
    require(!pending->isVisible() && pendingClicks == 1 && decisions.empty() && inspections == 0,
            "The pending chooser must not answer the request or open activity");
    const auto releaseAfterSwitch = [&](QAbstractButton* button, const Prompt& replacement) {
        const QPoint center(8, button->height() / 2);
        const auto global = button->mapToGlobal(center);
        QMouseEvent down(QEvent::MouseButtonPress, center, global, Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
        QApplication::sendEvent(button, &down);
        require(button->isDown(), "The original request did not receive the press");
        dialog.setRequest(replacement);
        QMouseEvent move(QEvent::MouseMove, center, global, Qt::NoButton, Qt::LeftButton, Qt::NoModifier);
        QApplication::sendEvent(button, &move);
        QMouseEvent up(QEvent::MouseButtonRelease, center, global, Qt::LeftButton, Qt::NoButton, Qt::NoModifier);
        QApplication::sendEvent(button, &up);
        require(decisions.empty(), "Releasing a held button answered a different request");
        require(dialog.scope() == RuleScope::ExactConnection && !dialog.needsConfirmation(),
                "A held scope changed the replacement request's default");
        require(inspections == 0 && !initial->isChecked(), "A held action transferred to the next request");
        dialog.setRequest(request);
    };
    releaseAfterSwitch(allow, second);
    releaseAfterSwitch(deny, second);
    allow->setFocus();
    QKeyEvent spaceDown(QEvent::KeyPress, Qt::Key_Space, Qt::NoModifier);
    QApplication::sendEvent(allow, &spaceDown);
    require(allow->isDown(), "Space did not press Allow");
    dialog.setRequest(second);
    QKeyEvent spaceUp(QEvent::KeyRelease, Qt::Key_Space, Qt::NoModifier);
    QApplication::sendEvent(allow, &spaceUp);
    require(decisions.empty() && !allow->isDown(), "Releasing Space answered a different request");
    dialog.setRequest(request);
    auto* choices = dialog.findChild<QButtonGroup*>();
    auto* hostChoice = choices->button(static_cast<int>(RuleScope::ReportedHost));
    releaseAfterSwitch(hostChoice, second);
    auto withoutHost = second;
    withoutHost.host.clear();
    releaseAfterSwitch(hostChoice, withoutHost);
    dialog.findChild<QToolButton*>("broaderRules")->click();
    releaseAfterSwitch(choices->button(static_cast<int>(RuleScope::Application)), second);
    releaseAfterSwitch(activity, second);
    releaseAfterSwitch(initial, second);
    QShortcutEvent shortcut(activity->shortcut(), 1);
    QApplication::sendEvent(activity, &shortcut);
    require(inspections == 1 && !activity->isDown(), "Activity shortcut deferred until a later request");
    inspections = 0;
    auto* duration = dialog.findChild<QComboBox*>();
    duration->showPopup();
    QApplication::processEvents();
    require(duration->view()->isVisible(), "Missing open duration chooser");
    dialog.setRequest(second);
    require(!duration->view()->isVisible(), "The previous request's duration chooser is still open");
    dialog.setRequest(request);
    pressKey(initial, Qt::Key_Return);
    pressKey(initial, Qt::Key_Enter);
    activity->click();
    require(inspections == 1 && decisions.empty(), "Return and Activity must not answer the request");
    pressKey(initial, Qt::Key_Escape);
    require(!dialog.isVisible() && decisions.empty(), "Escape must hide the prompt without deciding");
    dialog.show();

    require(deny->x() < allow->x() && !deny->geometry().intersects(allow->geometry()),
            "Deny and Allow must be separate, with Deny on the left");
    clickButton(deny);
    dialog.dismiss();
    allow->click();
    deny->click();
    require(!dialog.isVisible() && decisions == std::vector{Decision::Deny},
            "Dismissed requests must ignore further decisions");
    dialog.setRequest(request);
    dialog.show();
    for (auto* button : {deny, allow}) {
        button->setFocus();
        require(dialog.focusWidget() == button, "Decision button must have keyboard focus");
        pressKey(button, Qt::Key_Return);
        pressKey(button, Qt::Key_Enter);
        require(decisions.size() == 1, "Return and keypad Enter must not submit decisions");
    }
    pressKey(allow, Qt::Key_Space);
    require(decisions == std::vector{Decision::Deny, Decision::Allow},
            "Explicit keyboard activation must allow exactly once");
    dialog.setRequest(request);
    require(dialog.focusWidget() == initial, "A new request must move focus off Allow");
    deny->setFocus();
    pressKey(deny, Qt::Key_Space);
    dialog.setRequest(request);
    clickButton(allow);
    require(decisions == std::vector{Decision::Deny, Decision::Allow, Decision::Deny, Decision::Allow},
            "Space on Deny and a click on Allow must each submit one decision");
}

void exerciseAddressNotice(ConnectionPrompt& dialog, const Prompt& request)
{
    const ActivityRow previous {1, 100, request.path, "192.0.2.12", "Api.Example.org", "tcp", "deny",
                                request.port, request.uid, request.path};
    auto* notice = dialog.findChild<QFrame*>("addressChangeNotice");
    require(notice && !notice->isVisible(), "A request without recent activity must not speculate about prior IPs");
    dialog.setRequest(request, {previous});
    require(notice->isVisible() && dialog.scope() == RuleScope::ExactConnection,
            "A changed address for the same host must be explained without widening the rule");
    bool priorShown = false;
    for (auto* label : notice->findChildren<QLabel*>()) {
        priorShown |= label->text().contains("192.0.2.12");
    }
    require(priorShown, "The previous IP must be visible");
    const auto unrelated = [&](auto change) {
        auto row = previous;
        change(row);
        dialog.setRequest(request, {row});
        require(!notice->isVisible(), "Unrelated or invalid activity produced a changed-IP notice");
    };
    unrelated([](auto& row) { row.executableKey = "/another/app"; });
    unrelated([](auto& row) { ++row.uid; });
    unrelated([](auto& row) { row.protocol = "udp"; });
    unrelated([](auto& row) { ++row.port; });
    unrelated([](auto& row) { row.host = "other.example.org"; });
    unrelated([](auto& row) { row.address = "invalid"; });
    unrelated([&](auto& row) { row.address = request.address; });
    unrelated([](auto& row) { row.address = "::ffff:192.0.2.2"; });
    auto latest = previous;
    latest.address = request.address;
    latest.unixNano = previous.unixNano + 1;
    dialog.setRequest(request, {latest, previous});
    require(!notice->isVisible(), "An older IP should not override the latest matching observation");
    dialog.setRequest(request);
}

void exerciseLargeFont(QApplication& app)
{
    auto font = app.font();
    font.setPointSize(16);
    app.setFont(font);
    applyAppearance(app, true);

    ConnectionPrompt dialog;
    const std::string label(63, 'w');
    const Prompt request {3, "/bin/client", "udp", "2001:0db8:ffff:ffff:ffff:ffff:ffff:ffff", 65535, 1000,
                          std::chrono::system_clock::now() + std::chrono::seconds(120),
                          label + "." + label + "." + label + "." + std::string(61, 'w')};
    dialog.setRequest(request);
    dialog.show();
    auto* duration = dialog.findChild<QComboBox*>();
    duration->setCurrentIndex(duration->findData(static_cast<int>(Duration::Permanent)));
    checkDurationPopup(*duration);
    dialog.setPendingCount(3);
    dialog.findChild<QToolButton*>("broaderRules")->click();
    dialog.findChild<QToolButton*>("technicalDetails")->click();
    app.processEvents();
    auto* endpoint = dialog.findChild<QLabel*>("connectionEndpoint");
    auto* details = dialog.findChild<QPlainTextEdit*>();
    require(details->isVisible() && details->viewport()->height() >= details->fontMetrics().lineSpacing(),
            "Expanded details must have room to read at least one full line");
    require(endpoint->text().endsWith("UDP port 65535") && endpoint->width() >= endpoint->sizeHint().width(),
            "Large text must leave the entire IPv6 address and port visible");
    auto* body = dialog.findChild<QScrollArea*>()->widget();
    for (auto* choice : dialog.findChild<QButtonGroup*>()->buttons()) {
        require(choice->isVisible() && choice->width() >= choice->sizeHint().width() &&
                    choice->height() >= choice->sizeHint().height() && body->rect().contains(choice->geometry()),
                "Large text must leave every rule scope visible");
    }
    for (auto* button : dialog.findChildren<QPushButton*>()) {
        const auto bounds = button->property("decision").isValid() ? dialog.rect() : body->rect();
        const auto origin = button->mapTo(button->property("decision").isValid() ? &dialog : body, QPoint());
        require(button->width() >= button->sizeHint().width() && bounds.contains(QRect(origin, button->size())),
                "Expanded details must leave the full permanent decision labels visible");
    }
    require(dialog.height() <= dialog.screen()->availableGeometry().height() &&
                dialog.width() <= dialog.screen()->availableGeometry().width(),
            "Long hostnames and expanded details must fit on screen");
}

} // namespace

int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    applyAppearance(app, false);
    ConnectionPrompt dialog;
    Prompt request {1, "/opt/<b>client", "tcp", "192.0.2.2", 443, 1000,
                    std::chrono::system_clock::now() + std::chrono::seconds(120), "api.example.org"};
    dialog.setRequest(request);
    dialog.show();
    app.processEvents();

    auto* application = dialog.findChild<QLabel*>("requestingApplication");
    auto* destination = dialog.findChild<QLabel*>("connectionDestination");
    auto* endpoint = dialog.findChild<QLabel*>("connectionEndpoint");
    auto* duration = dialog.findChild<QComboBox*>();
    auto* scopes = dialog.findChild<QButtonGroup*>();
    auto* details = dialog.findChild<QPlainTextEdit*>();
    require(application && destination && endpoint && duration && scopes && details, "Missing prompt controls");
    require(application->textFormat() == Qt::PlainText && application->text() == "<b>client",
            "Executable name must be literal");
    require(destination->text() == "api.example.org" && destination->font().bold() &&
                destination->mapTo(&dialog, QPoint()).y() > application->mapTo(&dialog, QPoint()).y() &&
                endpoint->text().contains("192.0.2.2") && endpoint->text().contains("TCP port 443"),
            "Expected a distinct destination below the app with its IP, protocol and port");
    require(dialog.duration() == Duration::UntilRestart && dialog.scope() == RuleScope::ExactConnection &&
                !dialog.needsConfirmation(), "Expected an exact rule by default");
    applyAppearance(app, true);
    app.processEvents();
    auto* scroll = dialog.findChild<QScrollArea*>();
    require(scroll && scroll->viewport()->height() >= scroll->widget()->sizeHint().height() &&
                dialog.duration() == Duration::UntilRestart && dialog.scope() == RuleScope::ExactConnection,
            "Changing themes clipped the default prompt or changed the selection");
    applyAppearance(app, false);
    app.processEvents();
    exerciseActions(dialog, request);
    exerciseAddressNotice(dialog, request);
    checkDurationPopup(*duration);
    for (auto* button : dialog.findChildren<QPushButton*>()) {
        require(!button->autoDefault(), "Enter must not submit an implicit decision");
    }
    dialog.findChild<QToolButton*>("technicalDetails")->click();
    require(details->isVisible() && details->toPlainText().contains("/opt/<b>client"),
            "Expanded details must include the full path");

    auto* host = scopes->button(static_cast<int>(RuleScope::ReportedHost));
    auto* any = scopes->button(static_cast<int>(RuleScope::AnyDestination));
    auto* port = scopes->button(static_cast<int>(RuleScope::ProtocolPort));
    auto* appScope = scopes->button(static_cast<int>(RuleScope::Application));
    auto* address = scopes->button(static_cast<int>(RuleScope::ExactConnection));
    require(host && host->isVisible() && host->text() == "api.example.org on TCP port 443, even if its IP changes" &&
                host->toolTip().contains("even when its IP address changes") && any,
            "The hostname choice must explain that it follows changing IPs");
    require(address && address->isChecked() && address->text() == "Only 192.0.2.2 on TCP port 443",
            "The default must identify the exact IP and port");
    auto* broader = dialog.findChild<QToolButton*>("broaderRules");
    require(broader && !broader->isChecked() && port && appScope && !port->isVisible() &&
                !appScope->isVisible() && !any->isVisible(), "Broader rules must start collapsed");
    broader->click();
    require(port->isVisible() && port->text().contains("TCP to any address on port 443") &&
                any->isVisible() && any->text().contains("TCP to any address and port") &&
                appScope->isVisible() && appScope->text().contains("Any protocol"),
            "The broader scopes must identify which protocol and port are matched");
    for (auto lifetime : {Duration::FiveMinutes, Duration::OneHour, Duration::UntilRestart, Duration::Permanent}) {
        duration->setCurrentIndex(duration->findData(static_cast<int>(lifetime)));
        require(dialog.duration() == lifetime, "Wrong rule duration selected");
        address->click();
        require(dialog.scope() == RuleScope::ExactConnection &&
                    dialog.needsConfirmation() == (lifetime == Duration::Permanent) &&
                    dialog.confirmationText(request).contains("Destination: 192.0.2.2\nPort: 443"),
                "Only permanent address rules require confirmation");
        host->click();
        require(dialog.scope() == RuleScope::ReportedHost && dialog.needsConfirmation() &&
                    dialog.confirmationText(request).contains("Reported host: api.example.org") &&
                    dialog.confirmationText(request).contains("even when its IP address changes"),
                "Hostname rules require confirmation");
        for (auto* choice : {port, any, appScope}) {
            choice->click();
            const auto confirmation = dialog.confirmationText(request);
            require(dialog.needsConfirmation() && dialog.scope() == static_cast<RuleScope>(scopes->id(choice)) &&
                        confirmation.contains("User ID: 1000\nExecutable: /opt/<b>client") &&
                        confirmation.contains(choice == appScope ? "Protocol: Any" : "Protocol: tcp") &&
                        confirmation.contains(choice == port ? "Any address\nPort: 443" : "Any address and port") &&
                        !confirmation.contains("192.0.2.2") && !confirmation.contains("api.example.org"),
                    "Confirm the app, user, protocol and destination scope before applying a broader rule");
        }
    }
    broader->click();
    require(appScope->isVisible() && appScope->isChecked() && !port->isVisible() && !any->isVisible() &&
                dialog.needsConfirmation(), "Collapsing broader rules must not conceal an active choice");
    duration->setCurrentIndex(duration->findData(static_cast<int>(Duration::Once)));
    require(!any->isVisible() && !port->isVisible() && !appScope->isVisible() && !host->isVisible() &&
                !address->isVisible() && !broader->isVisible() && dialog.scope() == RuleScope::ExactConnection &&
                !dialog.needsConfirmation(),
            "Once must clear and hide broad scopes");
    duration->setCurrentIndex(duration->findData(static_cast<int>(Duration::Permanent)));
    require(dialog.needsConfirmation(), "Permanent address rules require confirmation");
    host->click();

    request = {2, "/bin/client", "udp", "2001:db8::1", 53, 1000, request.deadline};
    dialog.setRequest(request);
    require(!host->isVisible() && host->toolTip().isEmpty() && !details->isVisible() &&
                !details->toPlainText().contains("api.example.org") &&
                port->text().contains("UDP to any address on port 53") && any->text().contains("UDP") &&
                destination->text() == "2001:db8::1" && endpoint->text() == "UDP port 53" &&
                dialog.scope() == RuleScope::ExactConnection && dialog.duration() == Duration::UntilRestart,
            "An IP-only request must clear the prior hostname and reset the rule");
    request.uid = std::numeric_limits<uint32_t>::max();
    dialog.setRequest(request);
    require(details->toPlainText().contains("User ID: Unknown"), "Missing attribution displayed as a real UID");
    require(!duration->isEnabled() && dialog.duration() == Duration::Once && !any->isVisible() &&
                !port->isVisible() && !appScope->isVisible(),
            "Unknown user must be limited to Once");

    const std::string label(63, 'w');
    request.host = label + "." + label + "." + label + "." + std::string(61, 'w');
    dialog.setRequest(request);
    app.processEvents();
    require(destination->text().remove('\n').toStdString() == request.host &&
                destination->height() >= destination->sizeHint().height() &&
                destination->width() >= destination->sizeHint().width(),
            "Long hostnames must wrap without clipping");
    dialog.dismiss();
    exerciseLargeFont(app);
}
