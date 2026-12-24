#include "connection_prompt.h"

#include <QButtonGroup>
#include <QComboBox>
#include <QFrame>
#include <QHBoxLayout>
#include <QIcon>
#include <QKeyEvent>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRadioButton>
#include <QScreen>
#include <QShortcut>
#include <QStyle>
#include <QTextLayout>
#include <QVBoxLayout>

#include <algorithm>
#include <limits>

namespace {

constexpr int descriptionWidth = 380;

// A DNS name can be one unbroken word as far as QLabel is concerned.
QString wrapTarget(const QString& target, const QFont& font)
{
    QTextLayout layout(target, font);
    QTextOption option;
    option.setWrapMode(QTextOption::WrapAnywhere);
    layout.setTextOption(option);
    QStringList lines;
    const int width = std::max(descriptionWidth, QFontMetrics(font).height() * 22);
    layout.beginLayout();
    for (auto line = layout.createLine(); line.isValid(); line = layout.createLine()) {
        line.setLineWidth(width);
        lines.append(target.mid(line.textStart(), line.textLength()));
    }
    layout.endLayout();
    return lines.join('\n');
}

QString describeRuleMatch(const Prompt& connection, RuleScope scope)
{
    QString destination;
    switch (scope) {
    case RuleScope::ExactConnection:
        destination = QString("Destination: %1\nPort: %2")
            .arg(QString::fromStdString(connection.address), QString::number(connection.port));
        break;
    case RuleScope::ReportedHost:
        destination = QString("Reported host: %1 (case-insensitive)\nPort: %2")
            .arg(QString::fromStdString(connection.host), QString::number(connection.port));
        break;
    case RuleScope::AnyDestination:
        destination = "Destination: Any address and port";
        break;
    }
    return destination + QString("\nProtocol: %1\nUser ID: %2\nExecutable: %3")
        .arg(QString::fromStdString(connection.protocol), QString::number(connection.uid),
             QString::fromStdString(connection.path));
}

} // namespace

ConnectionPrompt::ConnectionPrompt()
{
    setObjectName("connectionPrompt");
    setWindowTitle("shoof connection request");
    setWindowFlag(Qt::WindowStaysOnTopHint);
    setMinimumWidth(508);
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    auto* summary = new QFrame(this);
    summary->setObjectName("connectionSummary");
    auto* header = new QHBoxLayout(summary);
    header->setContentsMargins(20, 16, 20, 16);
    header->setSpacing(16);
    icon_ = new QLabel(summary);
    icon_->setTextFormat(Qt::PlainText);
    icon_->setFixedSize(72, 72);
    icon_->setAlignment(Qt::AlignCenter);
    header->addWidget(icon_, 0, Qt::AlignTop);
    auto* description = new QVBoxLayout;
    description->setSpacing(3);
    header->addLayout(description, 1);
    application_ = new QLabel(summary);
    application_->setObjectName("requestingApplication");
    auto heading = application_->font();
    heading.setBold(true);
    heading.setPointSizeF(std::max(heading.pointSizeF(), 10.0) + 10);
    application_->setFont(heading);
    description->addWidget(application_);

    connection_ = new QHBoxLayout;
    connection_->setSpacing(5);
    auto* lead = new QLabel("wants to connect to", summary);
    connection_->addWidget(lead, 0, Qt::AlignTop);
    destination_ = new QLabel(summary);
    destination_->setObjectName("connectionDestination");
    auto emphasis = destination_->font();
    emphasis.setPointSizeF(std::max(emphasis.pointSizeF(), 10.0) + 1);
    lead->setFont(emphasis);
    emphasis.setBold(true);
    destination_->setFont(emphasis);
    connection_->addWidget(destination_, 1);
    description->addLayout(connection_);
    endpoint_ = new QLabel(summary);
    endpoint_->setObjectName("connectionEndpoint");
    path_ = new QLabel(summary);
    for (auto* label : {application_, destination_, endpoint_, path_}) {
        label->setTextFormat(Qt::PlainText);
    }
    for (auto* label : {endpoint_, path_}) {
        label->setProperty("muted", true);
        description->addWidget(label);
    }
    layout->addWidget(summary);

    auto* options = new QVBoxLayout;
    options->setContentsMargins(20, 14, 20, 16);
    options->setSpacing(8);
    layout->addLayout(options);
    auto* tools = new QHBoxLayout;
    duration_ = new QComboBox(this);
    duration_->setAccessibleName("Rule duration");
    duration_->addItem("Once", static_cast<int>(Duration::Once));
    duration_->addItem("5 minutes", static_cast<int>(Duration::FiveMinutes));
    duration_->addItem("1 hour", static_cast<int>(Duration::OneHour));
    duration_->addItem("Until OpenSnitch restarts", static_cast<int>(Duration::UntilRestart));
    duration_->addItem("Permanent", static_cast<int>(Duration::Permanent));
    new QShortcut(QKeySequence("Alt+D"), this, [this] { duration_->setFocus(); });
    tools->addWidget(duration_);
    tools->addStretch();
    auto* activity = new QPushButton("Acti&vity", this);
    activity->setToolTip("View application activity");
    activity->setAutoDefault(false);
    connect(activity, &QPushButton::clicked, this, &ConnectionPrompt::activityRequested);
    tools->addWidget(activity);
    showDetails_ = new QPushButton("Deta&ils", this);
    showDetails_->setToolTip("Show connection details");
    showDetails_->setCheckable(true);
    showDetails_->setAutoDefault(false);
    tools->addWidget(showDetails_);
    options->addLayout(tools);
    details_ = new QPlainTextEdit(this);
    details_->setAccessibleName("Connection details");
    details_->setReadOnly(true);
    details_->setTabChangesFocus(true);
    details_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Ignored);
    details_->hide();
    options->addWidget(details_, 1);
    connect(showDetails_, &QPushButton::toggled, this, [this](bool shown) {
        showDetails_->setToolTip(shown ? "Hide connection details" : "Show connection details");
        details_->setVisible(shown);
        fitToContent();
    });

    scopes_ = new QButtonGroup(this);
    any_ = new QRadioButton("Any destination", this);
    host_ = new QRadioButton(this);
    address_ = new QRadioButton(this);
    scopes_->addButton(any_, static_cast<int>(RuleScope::AnyDestination));
    scopes_->addButton(host_, static_cast<int>(RuleScope::ReportedHost));
    scopes_->addButton(address_, static_cast<int>(RuleScope::ExactConnection));
    auto* choices = new QVBoxLayout;
    choices->setSpacing(4);
    for (auto* button : scopes_->buttons()) {
        choices->addWidget(button);
    }
    options->addLayout(choices);
    new QShortcut(QKeySequence("Alt+S"), this, [this] {
        if (duration() != Duration::Once) {
            scopes_->checkedButton()->setFocus();
        }
    });

    auto* buttons = new QHBoxLayout;
    deadline_ = new QLabel(this);
    deadline_->setProperty("muted", true);
    buttons->addWidget(deadline_);
    buttons->addStretch();
    deny_ = new QPushButton(this);
    allow_ = new QPushButton(this);
    deny_->setProperty("decision", "deny");
    allow_->setProperty("decision", "allow");
    for (auto* button : {deny_, allow_}) {
        button->setAutoDefault(false);
        button->installEventFilter(this);
        button->setMinimumWidth(104);
        buttons->addWidget(button);
    }
    options->addLayout(buttons);
    connect(duration_, &QComboBox::currentIndexChanged, this, &ConnectionPrompt::updateScope);
    connect(scopes_, &QButtonGroup::idToggled, this, [this](int, bool checked) {
        if (checked) {
            updateButtons();
        }
    });
    connect(allow_, &QPushButton::clicked, this, [this] { emit decisionRequested(Decision::Allow); });
    connect(deny_, &QPushButton::clicked, this, [this] { emit decisionRequested(Decision::Deny); });
}

bool ConnectionPrompt::eventFilter(QObject* watched, QEvent* event)
{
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

void ConnectionPrompt::setRequest(const Prompt& request)
{
    const auto path = QString::fromStdString(request.path);
    const auto executable = path.section('/', -1);
    const auto icon = QIcon::fromTheme(executable, QIcon::fromTheme("application-x-executable"))
                          .pixmap(icon_->size());
    if (icon.isNull()) {
        icon_->setStyleSheet("background: palette(highlight); color: palette(highlighted-text);"
                             "border-radius: 14px; font-size: 26pt; font-weight: bold;");
        icon_->setText(executable.left(1).toUpper());
    } else {
        icon_->setStyleSheet({});
        icon_->setPixmap(icon);
    }
    application_->setText(application_->fontMetrics().elidedText(
        executable.isEmpty() ? path : executable, Qt::ElideMiddle, descriptionWidth));
    path_->setText(path_->fontMetrics().elidedText(path, Qt::ElideMiddle, descriptionWidth));

    const auto host = QString::fromStdString(request.host);
    const auto address = QString::fromStdString(request.address);
    const auto port = QString::number(request.port);
    const auto target = host.isEmpty() ? address : host;
    const bool inlineTarget = destination_->fontMetrics().horizontalAdvance(target) <= 240;
    connection_->setDirection(inlineTarget ? QBoxLayout::LeftToRight : QBoxLayout::TopToBottom);
    destination_->setText(inlineTarget ? target : wrapTarget(target, destination_->font()));
    const auto transport = QString("%1 port %2").arg(QString::fromStdString(request.protocol).toUpper(), port);
    endpoint_->setText(host.isEmpty() ? transport : QString("%1  |  %2").arg(address, transport));
    // Refresh the header size before the dialog adjusts to a multi-line name.
    destination_->parentWidget()->layout()->activate();
    address_->setText(QString("Only %1 on port %2").arg(address, port));
    hasHost_ = !host.isEmpty();
    const auto shortHost = host_->fontMetrics().elidedText(host, Qt::ElideMiddle, 280);
    host_->setText(QString("Only %1 on port %2").arg(shortHost, port));
    address_->setChecked(true);

    auto details = describeRuleMatch(request, RuleScope::ExactConnection);
    if (!host.isEmpty()) {
        details += "\nReported host: " + host;
    }
    details_->setPlainText(details);
    showDetails_->setChecked(false);
    const bool canCreateRule = request.uid != std::numeric_limits<uint32_t>::max();
    const auto initialDuration = canCreateRule ? Duration::UntilRestart : Duration::Once;
    duration_->setEnabled(canCreateRule);
    duration_->setCurrentIndex(duration_->findData(static_cast<int>(initialDuration)));
    updateDeadline(request);
    updateScope();
    allow_->setEnabled(true);
    deny_->setEnabled(true);
    showDetails_->setFocus();
}

void ConnectionPrompt::updateDeadline(const Prompt& request)
{
    const auto remaining = std::chrono::ceil<std::chrono::seconds>(
        request.deadline - std::chrono::system_clock::now());
    deadline_->setText(QString("Time to decide: %1 s").arg(std::max<int64_t>(0, remaining.count())));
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
    }
    any_->setVisible(reusable);
    host_->setVisible(reusable && hasHost_);
    address_->setVisible(reusable);
    updateButtons();
    fitToContent();
}

void ConnectionPrompt::fitToContent()
{
    // adjustSize() caps the width at two thirds of the screen and can clip the port.
    layout()->activate();
    auto available = screen()->availableSize();
    available.rheight() -= style()->pixelMetric(QStyle::PM_TitleBarHeight);
    auto preferred = sizeHint();
    if (!details_->isHidden()) {
        // Let the scrollable details take the remaining space before shrinking buttons.
        preferred.rheight() += details_->fontMetrics().lineSpacing() * 7 + 16;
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
