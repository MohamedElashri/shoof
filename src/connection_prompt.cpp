#include "connection_prompt.h"
#include "ip_literal.h"

#include <QButtonGroup>
#include <QComboBox>
#include <QFrame>
#include <QHBoxLayout>
#include <QIcon>
#include <QKeyEvent>
#include <QLabel>
#include <QMenu>
#include <QMouseEvent>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRadioButton>
#include <QScreen>
#include <QScrollArea>
#include <QScrollBar>
#include <QShortcut>
#include <QShortcutEvent>
#include <QStyle>
#include <QTextLayout>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <limits>

namespace {

constexpr int descriptionWidth = 380;

// A DNS name can be one unbroken word as far as QLabel is concerned.
QString wrapTarget(const QString& target, const QFont& font, int available)
{
    QTextLayout layout(target, font);
    QTextOption option;
    option.setWrapMode(QTextOption::WrapAnywhere);
    layout.setTextOption(option);
    QStringList lines;
    // Let long names use more width at large font sizes to leave room for the rule choices.
    const int width = std::max(descriptionWidth, std::min(available, QFontMetrics(font).height() * 30));
    layout.beginLayout();
    for (auto line = layout.createLine(); line.isValid(); line = layout.createLine()) {
        line.setLineWidth(width);
        lines.append(target.mid(line.textStart(), line.textLength()));
    }
    layout.endLayout();
    return lines.join('\n');
}

QString userId(uint32_t uid)
{
    return uid == std::numeric_limits<uint32_t>::max() ? "Unknown" : QString::number(uid);
}

QString describeRuleMatch(const Prompt& connection, RuleScope scope)
{
    QString destination;
    auto protocol = QString::fromStdString(connection.protocol);
    switch (scope) {
    case RuleScope::ExactConnection:
        destination = QString("Destination: %1\nPort: %2")
            .arg(QString::fromStdString(connection.address), QString::number(connection.port));
        break;
    case RuleScope::ReportedHost:
        destination = QString("Reported host: %1 (case-insensitive)\nPort: %2\n"
                              "Matches this hostname even when its IP address changes.")
            .arg(QString::fromStdString(connection.host), QString::number(connection.port));
        break;
    case RuleScope::ProtocolPort:
        destination = QString("Destination: Any address\nPort: %1").arg(connection.port);
        break;
    case RuleScope::Application:
        protocol = "Any";
        [[fallthrough]];
    case RuleScope::AnyDestination:
        destination = "Destination: Any address and port";
        break;
    }
    return destination + QString("\nProtocol: %1\nUser ID: %2\nExecutable: %3")
        .arg(protocol, userId(connection.uid), QString::fromStdString(connection.path));
}

QString previousAddress(const Prompt& request, const std::vector<ActivityRow>& recent)
{
    if (request.host.empty() || request.uid == std::numeric_limits<uint32_t>::max()) {
        return {};
    }
    const auto current = parseIpLiteral(QString::fromStdString(request.address));
    if (!current) {
        return {};
    }
    const auto host = QString::fromStdString(request.host);
    // Activity is newest first. An observation can be a denial, so don't assume it connected.
    for (const auto& row : recent) {
        if (row.executableKey != request.path || row.uid != request.uid || row.protocol != request.protocol ||
            row.port != request.port || !validReportedHost(row.host) ||
            host.compare(QString::fromStdString(row.host), Qt::CaseInsensitive) != 0) {
            continue;
        }
        const auto address = parseIpLiteral(QString::fromStdString(row.address));
        if (address) {
            const auto prior = formatIpLiteral(*address);
            return prior == formatIpLiteral(*current) ? QString() : prior;
        }
    }
    return {};
}

} // namespace

ConnectionPrompt::ConnectionPrompt()
{
    setObjectName("connectionPrompt");
    setWindowTitle("Shoof connection request");
    setWindowFlag(Qt::WindowStaysOnTopHint);
    setMinimumWidth(std::min(496, screen()->availableSize().width()));
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    // Keep both decisions and the countdown in view when details exceed a small screen.
    content_ = new QScrollArea(this);
    content_->setFrameShape(QFrame::NoFrame);
    content_->setWidgetResizable(true);
    content_->setFocusPolicy(Qt::NoFocus);
    auto* body = new QWidget;
    body->setBackgroundRole(QPalette::Base);
    content_->setWidget(body);
    layout->addWidget(content_, 1);
    auto* sections = new QVBoxLayout(body);
    sections->setContentsMargins(0, 0, 0, 0);
    sections->setSpacing(0);
    sections->setSizeConstraint(QLayout::SetMinAndMaxSize);

    const bool compact = screen()->availableSize().height() < 720;
    const int margin = compact ? 8 : 22;
    const int vertical = compact ? 6 : 16;
    auto* summary = new QFrame(body);
    summary->setObjectName("connectionSummary");
    auto* header = new QHBoxLayout(summary);
    header->setContentsMargins(margin, vertical, margin, vertical);
    header->setSpacing(compact ? 8 : 14);
    icon_ = new QLabel(summary);
    icon_->setTextFormat(Qt::PlainText);
    const int iconSize = compact ? 40 : 50;
    icon_->setFixedSize(iconSize, iconSize);
    icon_->setAlignment(Qt::AlignCenter);
    header->addWidget(icon_, 0, Qt::AlignTop);
    auto* description = new QVBoxLayout;
    description->setSpacing(4);
    header->addLayout(description, 1);
    auto* intro = new QHBoxLayout;
    intro->setSpacing(6);
    application_ = new QLabel(summary);
    application_->setObjectName("requestingApplication");
    auto heading = application_->font();
    heading.setBold(true);
    heading.setPointSizeF(std::max(heading.pointSizeF(), 10.0) + 3);
    application_->setFont(heading);
    intro->addWidget(application_);
    auto* lead = new QLabel("wants to connect to", summary);
    lead->setProperty("muted", true);
    intro->addWidget(lead);
    intro->addStretch();
    auto* activity = new QPushButton("Acti&vity", summary);
    activity->setToolTip("View application activity");
    activity->setAutoDefault(false);
    connect(activity, &QPushButton::clicked, this, &ConnectionPrompt::activityRequested);
    intro->addWidget(activity);
    description->addLayout(intro);
    destination_ = new QLabel(summary);
    destination_->setObjectName("connectionDestination");
    heading.setPointSizeF(heading.pointSizeF() + 2);
    destination_->setFont(heading);
    description->addWidget(destination_);
    endpoint_ = new QLabel(summary);
    endpoint_->setObjectName("connectionEndpoint");
    endpoint_->setProperty("muted", true);
    description->addWidget(endpoint_);
    for (auto* label : {application_, destination_, endpoint_}) {
        label->setTextFormat(Qt::PlainText);
    }
    sections->addWidget(summary);

    auto* options = new QVBoxLayout;
    options->setContentsMargins(margin, compact ? 6 : 12, margin, vertical);
    options->setSpacing(compact ? 4 : 10);
    sections->addLayout(options);
    auto bold = body->font();
    bold.setBold(true);
    notice_ = new QFrame(body);
    notice_->setObjectName("addressChangeNotice");
    auto* noticeLayout = new QVBoxLayout(notice_);
    noticeLayout->setSpacing(3);
    auto* title = new QLabel("Same hostname, new IP", notice_);
    title->setFont(bold);
    noticeLayout->addWidget(title);
    previousAddress_ = new QLabel(notice_);
    previousAddress_->setTextFormat(Qt::PlainText);
    previousAddress_->setWordWrap(true);
    noticeLayout->addWidget(previousAddress_);
    notice_->hide();
    options->addWidget(notice_);

    auto* tools = new QHBoxLayout;
    auto* lifetime = new QLabel("Duration", body);
    lifetime->setFont(bold);
    tools->addWidget(lifetime);
    tools->addStretch();
    chooser_ = new QMenu(this);
    pending_ = new QPushButton(body);
    pending_->setObjectName("pendingRequests");
    pending_->setAutoDefault(false);
    pending_->hide();
    connect(pending_, &QPushButton::clicked, this, &ConnectionPrompt::pendingRequested);
    tools->addWidget(pending_);
    duration_ = new QComboBox(body);
    duration_->setAccessibleName("Rule duration");
    lifetime->setBuddy(duration_);
    duration_->addItem("Once", static_cast<int>(Duration::Once));
    duration_->addItem("5 minutes", static_cast<int>(Duration::FiveMinutes));
    duration_->addItem("1 hour", static_cast<int>(Duration::OneHour));
    duration_->addItem("Until OpenSnitch restarts", static_cast<int>(Duration::UntilRestart));
    duration_->addItem("Permanent", static_cast<int>(Duration::Permanent));
    new QShortcut(QKeySequence("Alt+D"), this, [this] { duration_->setFocus(); });
    tools->addWidget(duration_);
    options->addLayout(tools);

    scopeTitle_ = new QLabel(body);
    scopeTitle_->setFont(bold);
    scopeTitle_->setTextFormat(Qt::PlainText);
    options->addWidget(scopeTitle_);
    scopes_ = new QButtonGroup(this);
    const auto choice = [&](RuleScope scope) {
        auto* button = new QRadioButton(body);
        scopes_->addButton(button, static_cast<int>(scope));
        options->addWidget(button);
        return button;
    };
    address_ = choice(RuleScope::ExactConnection);
    host_ = choice(RuleScope::ReportedHost);
    const auto disclosure = [&](const char* name, const char* text) {
        auto* button = new QToolButton(body);
        button->setObjectName(name);
        button->setText(text);
        button->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
        button->setCheckable(true);
        button->setArrowType(Qt::RightArrow);
        connect(button, &QToolButton::toggled, this, [button](bool shown) {
            button->setArrowType(shown ? Qt::DownArrow : Qt::RightArrow);
        });
        options->addWidget(button, 0, Qt::AlignLeft);
        return button;
    };
    showBroader_ = disclosure("broaderRules", "&Broader rules");
    port_ = choice(RuleScope::ProtocolPort);
    any_ = choice(RuleScope::AnyDestination);
    choice(RuleScope::Application)->setText("Any protocol, address and port");
    connect(showBroader_, &QToolButton::toggled, this, &ConnectionPrompt::updateScope);
    new QShortcut(QKeySequence("Alt+S"), this, [this] {
        if (duration() != Duration::Once) {
            scopes_->checkedButton()->setFocus();
        }
    });
    showDetails_ = disclosure("technicalDetails", "Technical deta&ils");
    details_ = new QPlainTextEdit(body);
    details_->setAccessibleName("Connection details");
    details_->setReadOnly(true);
    details_->setTabChangesFocus(true);
    details_->setFixedHeight(details_->fontMetrics().lineSpacing() * 6 + 16);
    details_->hide();
    options->addWidget(details_);
    connect(showDetails_, &QToolButton::toggled, this, [this](bool shown) {
        details_->setVisible(shown);
        fitToContent();
        if (shown) {
            content_->ensureWidgetVisible(details_);
        }
    });
    sections->addStretch();

    auto* actions = new QFrame(this);
    actions->setObjectName("promptActions");
    auto* buttons = new QHBoxLayout(actions);
    buttons->setContentsMargins(margin, compact ? 6 : 12, margin, compact ? 6 : 12);
    deadline_ = new QLabel(actions);
    deadline_->setProperty("muted", true);
    buttons->addWidget(deadline_);
    buttons->addStretch();
    deny_ = new QPushButton(actions);
    allow_ = new QPushButton(actions);
    deny_->setProperty("decision", "deny");
    allow_->setProperty("decision", "allow");
    for (auto* button : {deny_, allow_}) {
        button->setAutoDefault(false);
        button->setMinimumWidth(90);
        buttons->addWidget(button);
    }
    layout->addWidget(actions);
    requestButtons_ = scopes_->buttons();
    requestButtons_ << activity << pending_ << showBroader_ << showDetails_ << allow_ << deny_;
    for (auto* button : requestButtons_) button->installEventFilter(this);
    connect(duration_, &QComboBox::currentIndexChanged, this, &ConnectionPrompt::updateScope);
    connect(scopes_, &QButtonGroup::idToggled, this, [this](int, bool checked) {
        if (checked) {
            updateScope();
        }
    });
    connect(allow_, &QPushButton::clicked, this, [this] { emit decisionRequested(Decision::Allow); });
    connect(deny_, &QPushButton::clicked, this, [this] { emit decisionRequested(Decision::Deny); });
}

void ConnectionPrompt::changeEvent(QEvent* event)
{
    QDialog::changeEvent(event);
    if (isVisible() && (event->type() == QEvent::StyleChange || event->type() == QEvent::FontChange)) {
        // Child controls receive the new style after the dialog.
        QTimer::singleShot(0, this, &ConnectionPrompt::fitToContent);
    }
}

bool ConnectionPrompt::eventFilter(QObject* watched, QEvent* event)
{
    // Qt normally animates mnemonic clicks on a timer. Finish the click while
    // the request that received the shortcut is still on screen.
    if (event->type() == QEvent::Shortcut && !static_cast<QShortcutEvent*>(event)->isAmbiguous()) {
        static_cast<QAbstractButton*>(watched)->click();
        return true;
    }
    // A queued request can replace the prompt before the mouse is released.
    // Qt can re-arm a button on mouse movement even after setDown(false).
    if (event->type() == QEvent::MouseButtonPress &&
        static_cast<QMouseEvent*>(event)->button() == Qt::LeftButton) {
        pressedButton_ = watched;
    } else if (event->type() == QEvent::MouseButtonDblClick ||
               (event->type() == QEvent::MouseMove && pressedButton_ != watched)) {
        return true;
    } else if (event->type() == QEvent::MouseButtonRelease &&
               static_cast<QMouseEvent*>(event)->button() == Qt::LeftButton) {
        if (pressedButton_ != watched) return true;
        pressedButton_ = nullptr;
    }
    // Some platforms activate a focused button with Return even with autoDefault off.
    if ((watched == allow_ || watched == deny_) &&
        (event->type() == QEvent::KeyPress || event->type() == QEvent::KeyRelease)) {
        const auto key = static_cast<QKeyEvent*>(event)->key();
        if (key == Qt::Key_Return || key == Qt::Key_Enter) {
            return true;
        }
    }
    return QDialog::eventFilter(watched, event);
}

void ConnectionPrompt::setRequest(const Prompt& request, const std::vector<ActivityRow>& recent)
{
    pressedButton_ = nullptr;
    for (auto* button : requestButtons_) button->setDown(false);
    duration_->hidePopup();
    const auto path = QString::fromStdString(request.path);
    const auto executable = path.section('/', -1);
    const auto icon = QIcon::fromTheme(executable, QIcon::fromTheme("application-x-executable"))
                          .pixmap(icon_->size());
    if (icon.isNull()) {
        icon_->setStyleSheet("background: palette(highlight); color: palette(highlighted-text);"
                             "border-radius: 11px; font-size: 18pt; font-weight: bold;");
        icon_->setText(executable.left(1).toUpper());
    } else {
        icon_->setStyleSheet({});
        icon_->setPixmap(icon);
    }
    const auto name = executable.isEmpty() ? path : executable;
    application_->setText(application_->fontMetrics().elidedText(name, Qt::ElideMiddle, 200));
    application_->setToolTip(QString("<qt>%1</qt>").arg(path.toHtmlEscaped()));
    scopeTitle_->setText(QString("Apply to %1 for UID %2")
                             .arg(scopeTitle_->fontMetrics().elidedText(name, Qt::ElideMiddle, 210), userId(request.uid)));

    const auto host = QString::fromStdString(request.host);
    const auto address = QString::fromStdString(request.address);
    const auto port = QString::number(request.port);
    const auto target = host.isEmpty() ? address : host;
    auto* header = destination_->parentWidget()->layout();
    int available = screen()->availableSize().width() - 2 * header->contentsMargins().left();
    available -= icon_->width() + header->spacing() + style()->pixelMetric(QStyle::PM_ScrollBarExtent);
    destination_->setText(wrapTarget(target, destination_->font(), available));
    const auto protocol = QString::fromStdString(request.protocol).toUpper();
    const auto transport = QString("%1 port %2").arg(protocol, port);
    endpoint_->setText(host.isEmpty() ? transport : QString("%1  |  %2").arg(address, transport));
    // Refresh the header size before the dialog adjusts to a multi-line name.
    header->activate();
    updateAddressNotice(request, recent);
    any_->setText(QString("%1 to any address and port").arg(protocol));
    port_->setText(QString("%1 to any address on port %2").arg(protocol, port));
    address_->setText(QString("Only %1 on %2").arg(address, transport));
    hasHost_ = !host.isEmpty();
    const auto shortHost = host_->fontMetrics().elidedText(host, Qt::ElideMiddle, 200);
    host_->setText(QString("%1 on %2, even if its IP changes").arg(shortHost, transport));
    host_->setToolTip(hasHost_ ? QString("Matches %1 on port %2 even when its IP address changes.").arg(host, port)
                               : QString());
    address_->setChecked(true);

    auto details = describeRuleMatch(request, RuleScope::ExactConnection);
    if (!host.isEmpty()) {
        details += "\nReported host: " + host;
    }
    details_->setPlainText(details);
    showDetails_->setChecked(false);
    showBroader_->setChecked(false);
    const bool canCreateRule = request.uid != std::numeric_limits<uint32_t>::max();
    const auto initialDuration = canCreateRule ? Duration::UntilRestart : Duration::Once;
    duration_->setEnabled(canCreateRule);
    duration_->setCurrentIndex(duration_->findData(static_cast<int>(initialDuration)));
    updateDeadline(request);
    updateScope();
    allow_->setEnabled(true);
    deny_->setEnabled(true);
    // On Wayland a closed popup can leave Qt's application focus on Details
    // while the inactive dialog still remembers a decision button.
    showDetails_->clearFocus();
    showDetails_->setFocus();
    content_->verticalScrollBar()->setValue(0);
}

void ConnectionPrompt::updateAddressNotice(const Prompt& request, const std::vector<ActivityRow>& recent)
{
    const auto previous = previousAddress(request, recent);
    const auto text = previous.isEmpty() ? QString() :
        QString("OpenSnitch previously reported %1 for this app. An IP-only rule for that address would miss this one.")
            .arg(previous);
    if (previousAddress_->text() == text) return;
    previousAddress_->setText(text);
    notice_->setVisible(!previous.isEmpty());
    fitToContent();
}

void ConnectionPrompt::showPendingRequests(const std::vector<Prompt>& requests, uint64_t current)
{
    chooser_->clear();
    for (const auto& request : requests) {
        const auto name = QString::fromStdString(request.path).section('/', -1);
        const auto host = QString::fromStdString(request.host);
        const auto endpoint = QString::fromStdString(request.address) + "  " +
                              QString::fromStdString(request.protocol).toUpper() + " " + QString::number(request.port);
        const auto title = name + " (UID " + userId(request.uid) + ")  /  " + host + "  " + endpoint;
        auto label = chooser_->fontMetrics().elidedText(title.simplified(), Qt::ElideMiddle, 560);
        auto* action = chooser_->addAction(label.replace("&", "&&"), this, [this, id = request.id] {
            emit pendingSelected(id);
        });
        action->setCheckable(true);
        action->setChecked(current == request.id);
    }
    if (!chooser_->isEmpty()) chooser_->popup(pending_->mapToGlobal(pending_->rect().bottomLeft()));
}

void ConnectionPrompt::setPendingCount(int count)
{
    chooser_->close();
    const auto label = count > 1 ? QString("%1 pending").arg(count) : QString();
    if (pending_->text() != label) {
        pending_->setText(label);
        pending_->setVisible(count > 1);
        fitToContent();
    }
}

void ConnectionPrompt::updateDeadline(const Prompt& request)
{
    const auto remaining = std::chrono::ceil<std::chrono::seconds>(
        request.deadline - std::chrono::system_clock::now());
    deadline_->setText(QString("Time left: %1 s").arg(std::max<int64_t>(0, remaining.count())));
}

void ConnectionPrompt::dismiss()
{
    allow_->setEnabled(false);
    deny_->setEnabled(false);
    hide();
    details_->clear();
}

Duration ConnectionPrompt::duration() const
{
    return static_cast<Duration>(duration_->currentData().toInt());
}

RuleScope ConnectionPrompt::scope() const
{
    return static_cast<RuleScope>(scopes_->checkedId());
}

bool ConnectionPrompt::needsConfirmation() const
{
    return duration() == Duration::Permanent ||
           (duration() != Duration::Once && scope() != RuleScope::ExactConnection);
}

QString ConnectionPrompt::confirmationText(const Prompt& request) const
{
    return QString("Rule duration: %1\n\n%2").arg(duration_->currentText(), describeRuleMatch(request, scope()));
}

void ConnectionPrompt::updateScope()
{
    const bool reusable = duration() != Duration::Once;
    if (!reusable) {
        address_->setChecked(true);
        showBroader_->setChecked(false);
    }
    scopeTitle_->setVisible(reusable);
    showBroader_->setVisible(reusable);
    for (auto* button : scopes_->buttons()) {
        // Never hide a selected broad scope when the disclosure is collapsed.
        const bool shown = button == host_ ? hasHost_ :
            button == address_ || showBroader_->isChecked() || button->isChecked();
        button->setVisible(reusable && shown);
    }
    updateButtons();
    fitToContent();
}

void ConnectionPrompt::fitToContent()
{
    // adjustSize() caps the width at two thirds of the screen and can clip the port.
    auto* body = content_->widget();
    body->layout()->activate();
    layout()->activate();
    auto available = screen()->availableSize();
    available.rheight() -= style()->pixelMetric(QStyle::PM_TitleBarHeight);
    auto* buttons = static_cast<QBoxLayout*>(deny_->parentWidget()->layout());
    buttons->setDirection(QBoxLayout::LeftToRight);
    if (buttons->totalSizeHint().width() > available.width()) {
        buttons->setDirection(QBoxLayout::TopToBottom);
    }
    const auto actions = deny_->parentWidget()->sizeHint();
    QSize preferred(std::max(body->sizeHint().width(), actions.width()), body->sizeHint().height() + actions.height());
    if (preferred.height() > available.height()) {
        preferred.rwidth() += style()->pixelMetric(QStyle::PM_ScrollBarExtent);
    }
    resize(preferred.boundedTo(available));
}

void ConnectionPrompt::updateButtons()
{
    if (duration() == Duration::Once) {
        allow_->setText("Allow once");
        deny_->setText("Deny once");
    } else if (duration() == Duration::Permanent) {
        allow_->setText("Allow permanently...");
        deny_->setText("Deny permanently...");
    } else if (needsConfirmation()) {
        allow_->setText("Allow...");
        deny_->setText("Deny...");
    } else {
        allow_->setText("Allow");
        deny_->setText("Deny");
    }
}
