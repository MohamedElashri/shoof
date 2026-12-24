#include "appearance.h"
#include "connection_prompt.h"

#include <QApplication>
#include <QButtonGroup>
#include <QComboBox>
#include <QKeyEvent>
#include <QLabel>
#include <QMouseEvent>
#include <QPalette>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScreen>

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
    QObject receiver;
    QObject::connect(&dialog, &ConnectionPrompt::decisionRequested, &receiver,
                     [&](Decision decision) { decisions.push_back(decision); });
    QObject::connect(&dialog, &ConnectionPrompt::activityRequested, &receiver, [&] { ++inspections; });

    auto* initial = qobject_cast<QPushButton*>(dialog.focusWidget());
    require(initial && initial->isCheckable(), "New requests must focus Details");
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

void exerciseLargeFont(QApplication& app)
{
    auto font = app.font();
    font.setPointSize(16);
    app.setFont(font);
    auto palette = app.palette();
    palette.setColor(QPalette::Window, Qt::black);
    app.setPalette(palette);
    applyAppearance(app);

    ConnectionPrompt dialog;
    const std::string label(63, 'w');
    const Prompt request {3, "/bin/client", "udp", "2001:0db8:ffff:ffff:ffff:ffff:ffff:ffff", 65535, 1000,
                          std::chrono::system_clock::now() + std::chrono::seconds(120),
                          label + "." + label + "." + label + "." + std::string(61, 'w')};
    dialog.setRequest(request);
    dialog.show();
    auto* duration = dialog.findChild<QComboBox*>();
    duration->setCurrentIndex(duration->findData(static_cast<int>(Duration::Permanent)));
    for (auto* button : dialog.findChildren<QPushButton*>()) {
        if (button->isCheckable()) {
            button->click();
        }
    }
    app.processEvents();
    auto* endpoint = dialog.findChild<QLabel*>("connectionEndpoint");
    auto* details = dialog.findChild<QPlainTextEdit*>();
    require(details->isVisible() && details->viewport()->height() >= details->fontMetrics().lineSpacing(),
            "Expanded details must have room to read at least one full line");
    require(endpoint->text().endsWith("UDP port 65535") && endpoint->width() >= endpoint->sizeHint().width(),
            "Large text must leave the entire IPv6 address and port visible");
    for (auto* button : dialog.findChildren<QPushButton*>()) {
        require(button->width() >= button->sizeHint().width() && dialog.rect().contains(button->geometry()),
                "Expanded details must leave the full permanent decision labels visible");
    }
    require(dialog.height() <= dialog.screen()->availableGeometry().height(),
            "Long hostnames and expanded details must fit on screen");
}

} // namespace

int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    applyAppearance(app);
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
    exerciseActions(dialog, request);
    for (auto* button : dialog.findChildren<QPushButton*>()) {
        require(!button->autoDefault(), "Enter must not submit an implicit decision");
        if (button->isCheckable()) {
            button->click();
        }
    }
    require(details->isVisible() && details->toPlainText().contains("/opt/<b>client"),
            "Expanded details must include the full path");

    auto* host = scopes->button(static_cast<int>(RuleScope::ReportedHost));
    auto* any = scopes->button(static_cast<int>(RuleScope::AnyDestination));
    auto* address = scopes->button(static_cast<int>(RuleScope::ExactConnection));
    require(host && host->isVisible() && host->text().contains("api.example.org") && any, "Missing scope choices");
    require(address && address->text().contains("192.0.2.2"), "Missing exact IP scope");
    for (auto lifetime : {Duration::FiveMinutes, Duration::OneHour, Duration::UntilRestart, Duration::Permanent}) {
        duration->setCurrentIndex(duration->findData(static_cast<int>(lifetime)));
        require(dialog.duration() == lifetime, "Wrong rule duration selected");
        address->click();
        require(dialog.scope() == RuleScope::ExactConnection &&
                    dialog.needsConfirmation() == (lifetime == Duration::Permanent) &&
                    dialog.confirmationText(request).contains("Destination: 192.0.2.2\nPort: 443"),
                "Only permanent address rules require confirmation");
        host->click();
        require(dialog.needsConfirmation() && dialog.confirmationText(request).contains("Reported host: api.example.org"),
                "Hostname rules require confirmation");
        any->click();
        require(dialog.needsConfirmation() && dialog.confirmationText(request).contains("Any address and port"),
                "Any destination requires confirmation");
    }
    duration->setCurrentIndex(duration->findData(static_cast<int>(Duration::Once)));
    require(!any->isVisible() && dialog.scope() == RuleScope::ExactConnection && !dialog.needsConfirmation(),
            "Once must clear and hide broad scopes");
    duration->setCurrentIndex(duration->findData(static_cast<int>(Duration::Permanent)));
    require(dialog.needsConfirmation(), "Permanent address rules require confirmation");
    host->click();

    request = {2, "/bin/client", "udp", "2001:db8::1", 53, 1000, request.deadline};
    dialog.setRequest(request);
    require(!host->isVisible() && !details->isVisible() && !details->toPlainText().contains("api.example.org") &&
                destination->text() == "2001:db8::1" && endpoint->text() == "UDP port 53" &&
                dialog.scope() == RuleScope::ExactConnection && dialog.duration() == Duration::UntilRestart,
            "An IP-only request must clear the prior hostname and reset the rule");
    request.uid = std::numeric_limits<uint32_t>::max();
    dialog.setRequest(request);
    require(!duration->isEnabled() && dialog.duration() == Duration::Once && !any->isVisible(),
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
