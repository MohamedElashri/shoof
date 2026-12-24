#include "activity_history.h"
#include "appearance.h"
#include "dashboard.h"
#include "local_socket.h"
#include "legacy_ui_service.h"
#include "prompt_notification.h"
#include "ui_service.h"

#include <QApplication>
#include <QComboBox>
#include <QDialog>
#include <QFrame>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QMenu>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSocketNotifier>
#include <QStandardPaths>
#include <QSystemTrayIcon>
#include <QTimer>
#include <QVBoxLayout>
#include <QWindow>
#include <grpcpp/resource_quota.h>
#include <grpcpp/server_builder.h>
#include <grpcpp/server_posix.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

struct LaunchOptions {
    std::optional<int> installerStatusFd;
    std::optional<uid_t> autostartUid;
};

template <typename Number>
Number parseNumber(std::string_view text, const char* error)
{
    Number value;
    const auto end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, value);
    if (result.ec != std::errc {} || result.ptr != end) {
        throw std::runtime_error(error);
    }
    return value;
}

LaunchOptions parseLaunchOptions(int& argc, char* argv[])
{
    LaunchOptions options;
    int kept = 1;
    for (int i = 1; i < argc; ++i) {
        const std::string_view argument(argv[i]);
        if (argument == "--") {
            if (kept != i) {
                std::copy(argv + i, argv + argc, argv + kept);
            }
            kept += argc - i;
            break;
        }
        if (argument == "--installer-status-fd") {
            constexpr auto error = "Expected one installer status descriptor of 3 or higher";
            if (options.installerStatusFd || ++i == argc) {
                throw std::runtime_error(error);
            }
            const auto fd = parseNumber<int>(argv[i], error);
            if (fd < 3) {
                throw std::runtime_error(error);
            }
            options.installerStatusFd = fd;
        } else if (argument == "--autostart-for-uid") {
            constexpr auto error = "Expected one numeric autostart user ID";
            if (options.autostartUid || ++i == argc) {
                throw std::runtime_error(error);
            }
            options.autostartUid = parseNumber<uid_t>(argv[i], error);
        } else {
            argv[kept++] = argv[i];
        }
    }
    argv[kept] = nullptr;
    argc = kept;
    return options;
}

FileDescriptor openInstallerStatus(std::optional<int> requested)
{
    if (!requested) {
        return FileDescriptor();
    }
    FileDescriptor status(*requested);
    const auto flags = fcntl(status.get(), F_GETFL);
    const auto access = flags & O_ACCMODE;
    struct stat info {};
    if (flags == -1 || (access != O_WRONLY && access != O_RDWR) ||
        fstat(status.get(), &info) == -1 || !S_ISFIFO(info.st_mode)) {
        throw std::runtime_error("Installer status requires an open writable pipe");
    }
    if (fcntl(status.get(), F_SETFD, FD_CLOEXEC) == -1 ||
        fcntl(status.get(), F_SETFL, flags | O_NONBLOCK) == -1) {
        throw std::runtime_error("Could not configure the installer status pipe");
    }
    return status;
}

void reportInstallerStatus(FileDescriptor& status, char byte)
{
    if (!status) {
        return;
    }
    sigset_t pipeSignal;
    sigset_t oldMask;
    sigemptyset(&pipeSignal);
    sigaddset(&pipeSignal, SIGPIPE);
    if (pthread_sigmask(SIG_BLOCK, &pipeSignal, &oldMask) != 0) {
        status = FileDescriptor();
        return;
    }
    sigset_t pending;
    if (sigpending(&pending) == -1) {
        pthread_sigmask(SIG_SETMASK, &oldMask, nullptr);
        status = FileDescriptor();
        return;
    }
    const bool consumePipeSignal = !sigismember(&pending, SIGPIPE);
    ssize_t written;
    do {
        written = write(status.get(), &byte, 1);
    } while (written == -1 && errno == EINTR);
    if (written == -1 && errno == EPIPE && consumePipeSignal) {
        // Consume only the SIGPIPE raised by this write.
        const timespec noWait {};
        while (sigtimedwait(&pipeSignal, nullptr, &noWait) == -1 && errno == EINTR) {
        }
    }
    pthread_sigmask(SIG_SETMASK, &oldMask, nullptr);
    if (written != 1 || byte == 'C') {
        status = FileDescriptor();
    }
}

class DaemonSession {
public:
    DaemonSession(DaemonPeer peer, UiService::RuleRequests& ruleRequests)
        : service(ruleRequests, peer.verifiedVersion.has_value(), true,
                  peer.verifiedVersion.value_or(DaemonVersion::Upstream18)),
          version_(peer.verifiedVersion.value_or(DaemonVersion::Upstream18)), peerPid_(peer.pid),
          monitor_(fcntl(peer.socket.get(), F_DUPFD_CLOEXEC, 0))
    {
        if (!monitor_) {
            throw std::runtime_error("Could not monitor the daemon connection");
        }
        grpc::ResourceQuota quota("opensnitch");
        quota.Resize(32 * 1024 * 1024).SetMaxThreads(8);
        grpc::ServerBuilder builder;
        builder.SetResourceQuota(quota);
        builder.SetMaxReceiveMessageSize(4 * 1024 * 1024);
        builder.SetSyncServerOption(grpc::ServerBuilder::SyncServerOption::MIN_POLLERS, 2);
        builder.SetSyncServerOption(grpc::ServerBuilder::SyncServerOption::MAX_POLLERS, 4);
        if (version_ == DaemonVersion::Ubuntu15) {
            legacy_.emplace(service);
            builder.RegisterService(&*legacy_);
        } else {
            builder.RegisterService(&service);
        }
        server_ = builder.BuildAndStart();
        if (!server_) {
            throw std::runtime_error("Could not start the RPC server");
        }
        grpc::AddInsecureChannelFromFd(server_.get(), peer.socket.release());
    }

    ~DaemonSession()
    {
        service.stop();
        shutdown(monitor_.get(), SHUT_RDWR);
        server_->Shutdown(std::chrono::system_clock::now());
        server_->Wait();
    }

    bool disconnected() const
    {
        pollfd socket {monitor_.get(), POLLRDHUP, 0};
        return poll(&socket, 1, 0) > 0;
    }

    void checkStartupVersion()
    {
        if (verifiedDaemonVersion(peerPid_) == version_) {
            service.acceptVerifiedVersion();
        }
    }

    DaemonVersion version() const { return version_; }

    UiService service;

private:
    DaemonVersion version_;
    pid_t peerPid_;
    FileDescriptor monitor_;
    std::optional<LegacyUiService> legacy_;
    std::unique_ptr<grpc::Server> server_;
};

template <class Row, class Update>
void showRows(std::shared_ptr<const std::vector<Row>>& shown,
              std::shared_ptr<const std::vector<Row>> current, Update update)
{
    if (shown != current) {
        const std::vector<Row> empty;
        update(current ? *current : empty);
        shown = std::move(current);
    }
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

int showWindows(QApplication& app, LocalSocket& listener, FileDescriptor& installerStatus, bool startInTray)
{
    app.setQuitOnLastWindowClosed(false);
    QDialog prompt;
    prompt.setObjectName("connectionPrompt");
    prompt.setWindowTitle("shoof connection request");
    prompt.setWindowFlag(Qt::WindowStaysOnTopHint);
    prompt.setMinimumWidth(508);
    auto* layout = new QVBoxLayout(&prompt);
    layout->setContentsMargins(20, 20, 20, 20);
    layout->setSpacing(13);
    auto* summary = new QFrame(&prompt);
    summary->setObjectName("connectionSummary");
    auto* summaryLayout = new QVBoxLayout(summary);
    summaryLayout->setContentsMargins(16, 13, 16, 13);
    summaryLayout->setSpacing(4);
    auto* application = new QLabel(summary);
    application->setTextFormat(Qt::PlainText);
    auto heading = application->font();
    heading.setBold(true);
    heading.setPointSizeF(std::max(heading.pointSizeF(), 10.0) + 10);
    application->setFont(heading);
    auto* executablePath = new QLabel(summary);
    executablePath->setTextFormat(Qt::PlainText);
    executablePath->setProperty("muted", true);
    auto* destination = new QLabel(summary);
    destination->setTextFormat(Qt::PlainText);
    destination->setWordWrap(true);
    auto* deadline = new QLabel(summary);
    deadline->setProperty("muted", true);
    summaryLayout->addWidget(application);
    summaryLayout->addWidget(destination);
    summaryLayout->addWidget(executablePath);
    summaryLayout->addSpacing(4);
    summaryLayout->addWidget(deadline);
    auto* showDetails = new QPushButton("Show connection deta&ils", &prompt);
    showDetails->setCheckable(true);
    showDetails->setAutoDefault(false);
    auto* viewActivity = new QPushButton("View application acti&vity", &prompt);
    viewActivity->setAutoDefault(false);
    auto* details = new QPlainTextEdit(&prompt);
    details->setAccessibleName("Connection details");
    details->setReadOnly(true);
    details->setTabChangesFocus(true);
    details->setFixedHeight(details->fontMetrics().lineSpacing() * 7 + 16);
    details->hide();
    QObject::connect(showDetails, &QPushButton::toggled, &prompt, [=, &prompt](bool shown) {
        showDetails->setText(shown ? "Hide connection deta&ils" : "Show connection deta&ils");
        details->setVisible(shown);
        prompt.adjustSize();
    });
    auto* duration = new QComboBox(&prompt);
    duration->addItem("Once", static_cast<int>(Duration::Once));
    duration->addItem("5 minutes", static_cast<int>(Duration::FiveMinutes));
    duration->addItem("1 hour", static_cast<int>(Duration::OneHour));
    duration->addItem("Until OpenSnitch restarts", static_cast<int>(Duration::UntilRestart));
    duration->addItem("Permanent", static_cast<int>(Duration::Permanent));
    auto* scope = new QComboBox(&prompt);
    auto* ruleOptions = new QFormLayout;
    ruleOptions->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    ruleOptions->setVerticalSpacing(8);
    ruleOptions->addRow("Rule &duration", duration);
    ruleOptions->addRow("Rule &scope", scope);
    auto* buttons = new QHBoxLayout;
    auto* deny = new QPushButton("Deny once", &prompt);
    auto* allow = new QPushButton("Allow once", &prompt);
    deny->setProperty("decision", "deny");
    allow->setProperty("decision", "allow");
    deny->setAutoDefault(false);
    allow->setAutoDefault(false);
    buttons->addWidget(deny, 1);
    buttons->addWidget(allow, 1);
    layout->addWidget(summary);
    layout->addLayout(ruleOptions);
    auto* inspection = new QHBoxLayout;
    inspection->addWidget(showDetails);
    inspection->addWidget(viewActivity);
    inspection->addStretch();
    layout->addLayout(inspection);
    layout->addWidget(details);
    layout->addLayout(buttons);

    ActivityHistory history(QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation));
    UiService::RuleRequests ruleRequests;
    std::unique_ptr<DaemonSession> session;
    std::optional<DaemonPeer> pendingPeer;
    std::chrono::steady_clock::time_point verificationDeadline;
    const auto showPrompt = [&] {
        prompt.showNormal();
        prompt.raise();
        prompt.activateWindow();
    };
    std::optional<Prompt> displayed;
    const bool wayland = app.platformName().startsWith("wayland");
    PromptNotification notification([&](const QString& token) {
        if (!displayed) {
            return;
        }
        showPrompt();
        if (wayland && !token.isEmpty() && prompt.windowHandle()) {
            const auto previous = qgetenv("XDG_ACTIVATION_TOKEN");
            qputenv("XDG_ACTIVATION_TOKEN", token.toUtf8());
            prompt.windowHandle()->requestActivate();
            if (previous.isNull()) {
                qunsetenv("XDG_ACTIVATION_TOKEN");
            } else {
                qputenv("XDG_ACTIVATION_TOKEN", previous);
            }
        }
    });
    const auto openPendingRequest = [&] {
        if (displayed) {
            notification.clear();
            showPrompt();
        }
    };
    const auto quit = [&] { app.exit(EXIT_SUCCESS); };
    Dashboard dashboard(openPendingRequest, quit, [&] {
        if (session) {
            session->service.clearActivity();
        }
        history.clear();
    }, [&](bool enabled) {
        history.setEnabled(enabled);
    }, [&](std::uint64_t id, std::string note) {
        return history.setNote(id, std::move(note));
    }, [&] {
        if (!QSystemTrayIcon::isSystemTrayAvailable()) {
            quit();
        }
    });

    QMenu trayMenu;
    auto* trayStatus = trayMenu.addAction("Waiting for OpenSnitch");
    trayStatus->setEnabled(false);
    auto* openDashboard = trayMenu.addAction("Open Shoof", &dashboard, &Dashboard::present);
    trayMenu.setDefaultAction(openDashboard);
    auto* openRequest = trayMenu.addAction("Show pending request", &dashboard, openPendingRequest);
    openRequest->setEnabled(false);
    trayMenu.addSeparator();
    trayMenu.addAction("About Shoof", &dashboard, &Dashboard::showAbout);
    trayMenu.addAction("Quit Shoof", &app, quit);
    const auto idleIcon = app.windowIcon();
    const auto pendingIcon = shoofIcon(true);
    QSystemTrayIcon tray(idleIcon);
    tray.setContextMenu(&trayMenu);
    tray.setToolTip("Shoof");
    tray.show();
    QObject::connect(&tray, &QSystemTrayIcon::activated, &dashboard, [&](auto reason) {
        if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick) {
            dashboard.present();
        }
    });
    QTimer trayCheck;
    trayCheck.setInterval(1500);
    QObject::connect(&trayCheck, &QTimer::timeout, &dashboard, [&] {
        if (dashboard.isHidden() && !QSystemTrayIcon::isSystemTrayAvailable()) {
            dashboard.show();
        }
    });
    trayCheck.start();

    QPointer<QMessageBox> confirmation;
    QObject::connect(viewActivity, &QPushButton::clicked, &prompt, [&] {
        if (displayed && !confirmation) {
            notification.clear();
            prompt.hide();
            dashboard.inspectApplication(displayed->path, displayed->uid);
        }
    });
    std::shared_ptr<const std::vector<ActivityRow>> shownActivity;
    std::shared_ptr<const std::vector<AlertRow>> shownAlerts;
    std::shared_ptr<const std::vector<RuleRow>> shownRules;
    std::shared_ptr<const DaemonSettings> shownSettings;
    QSocketNotifier accepts(listener.fd(), QSocketNotifier::Read);
    QTimer updates;
    updates.setInterval(50);

    const auto selectedDuration = [duration] {
        return static_cast<Duration>(duration->currentData().toInt());
    };
    const auto selectedScope = [scope] {
        return static_cast<RuleScope>(scope->currentData().toInt());
    };
    const auto needsConfirmation = [](Duration selected, RuleScope matchScope) {
        return selected == Duration::Permanent ||
               (selected != Duration::Once && matchScope != RuleScope::ExactConnection);
    };
    const auto submit = [&](uint64_t id, Decision decision, Duration selected, RuleScope matchScope) {
        if (session && displayed && displayed->id == id && !session->disconnected()) {
            session->service.decide(id, decision, selected, matchScope);
            notification.clear();
            allow->setEnabled(false);
            deny->setEnabled(false);
            prompt.hide();
        }
    };
    const auto decide = [&](Decision decision) {
        if (!displayed || confirmation) {
            return;
        }
        const auto id = displayed->id;
        const auto selected = selectedDuration();
        const auto matchScope = selected == Duration::Once ? RuleScope::ExactConnection : selectedScope();
        if (!needsConfirmation(selected, matchScope)) {
            submit(id, decision, selected, matchScope);
            return;
        }
        const auto action = decision == Decision::Allow ? "allow" : "deny";
        const auto lifetime = selected == Duration::Permanent ? "permanent" : "broader";
        auto* box = new QMessageBox(QMessageBox::Question,
                                    QString("Create %1 %2 rule").arg(lifetime, action), {},
                                    QMessageBox::Save | QMessageBox::Cancel, &prompt);
        box->setTextFormat(Qt::PlainText);
        box->setText(QString("Rule duration: %1\n\n%2")
                         .arg(duration->currentText(), describeRuleMatch(*displayed, matchScope)));
        box->setDefaultButton(QMessageBox::Cancel);
        box->setAttribute(Qt::WA_DeleteOnClose);
        confirmation = box;
        QObject::connect(box, &QMessageBox::finished, &prompt, [&, id, decision, selected, matchScope](int result) {
            if (result == QMessageBox::Save) {
                submit(id, decision, selected, matchScope);
            }
        });
        box->open();
    };
    const auto updateButtons = [=] {
        const auto selected = selectedDuration();
        if (selected == Duration::Once) {
            allow->setText("Allow once");
            deny->setText("Deny once");
        } else if (selected == Duration::Permanent) {
            allow->setText("Allow permanently...");
            deny->setText("Deny permanently...");
        } else if (needsConfirmation(selected, selectedScope())) {
            allow->setText("Allow...");
            deny->setText("Deny...");
        } else {
            allow->setText("Allow");
            deny->setText("Deny");
        }
    };
    QObject::connect(scope, &QComboBox::currentIndexChanged, &prompt, updateButtons);
    const auto updateScope = [=, &prompt] {
        const bool canSetScope = duration->isEnabled() && selectedDuration() != Duration::Once;
        if (!canSetScope) {
            scope->setCurrentIndex(0);
        }
        ruleOptions->setRowVisible(scope, canSetScope);
        updateButtons();
        prompt.adjustSize();
    };
    QObject::connect(duration, &QComboBox::currentIndexChanged, &prompt, updateScope);
    QObject::connect(allow, &QPushButton::clicked, &prompt, [&] { decide(Decision::Allow); });
    QObject::connect(deny, &QPushButton::clicked, &prompt, [&] { decide(Decision::Deny); });
    const auto startSession = [&](DaemonPeer peer) {
        session.reset();
        try {
            session = std::make_unique<DaemonSession>(std::move(peer), ruleRequests);
        } catch (const std::exception& error) {
            std::fprintf(stderr, "shoof: %s\n", error.what());
            app.exit(EXIT_FAILURE);
        }
    };
    QObject::connect(&accepts, &QSocketNotifier::activated, &dashboard, [&] {
        auto peer = listener.acceptDaemon();
        if (!peer.socket || pendingPeer || (session && !session->disconnected())) {
            return;
        }
        if (!peer.verifiedVersion && managedDaemonVerificationConfigured()) {
            // Select the wire schema only after the root-owned start hook identifies this process.
            pendingPeer = std::move(peer);
            verificationDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        } else {
            startSession(std::move(peer));
        }
    });
    QObject::connect(&updates, &QTimer::timeout, &dashboard, [&] {
        if (session && session->disconnected()) {
            session.reset();
        }
        if (pendingPeer) {
            const auto version = verifiedDaemonVersion(pendingPeer->pid);
            if (version || std::chrono::steady_clock::now() >= verificationDeadline) {
                pendingPeer->verifiedVersion = version;
                startSession(std::move(*pendingPeer));
                pendingPeer.reset();
            }
        }

        auto state = session ? session->service.state() : UiService::State {};
        if (state.waitingForVersion) {
            session->checkStartupVersion();
            state = session->service.state();
        }
        if (installerStatus && state.ready) {
            reportInstallerStatus(installerStatus, 'C');
        }
        history.update(state.activity);
        const auto saved = history.rows();
        dashboard.setHistoryOptions(static_cast<bool>(saved), history.canChange(), history.failed());
        const auto notice = history.takeMessage();
        if (!notice.isEmpty()) {
            dashboard.showNotice(notice);
        }
        QString status;
        if (state.ready) {
            status = QString("OpenSnitch %1 connected | Firewall %2 at connection")
                         .arg(displayVersion(session->version()), state.firewallRunning ? "active" : "inactive");
            if (state.rulesTruncated) {
                status += " | Rule list limited to 1000";
            }
        } else if (state.incompatible) {
            status = "This OpenSnitch version did not match the selected protocol";
        } else if (pendingPeer || state.waitingForVersion) {
            status = "Waiting to verify the OpenSnitch version | OpenSnitch handles connection decisions";
        } else {
            status = state.subscribed ? "Waiting for OpenSnitch daemon status"
                                      : "Waiting for OpenSnitch";
        }
        if (history.failed()) {
            status += " | Saved activity error";
        }
        dashboard.setStatus(status);
        if (trayStatus->text() != status) {
            trayStatus->setText(status);
            tray.setToolTip(QString("Shoof\n%1").arg(status));
        }

        const auto next = state.ready ? state.prompt : std::nullopt;
        if (next.has_value() != displayed.has_value() || (next && next->id != displayed->id)) {
            notification.clear();
            if (confirmation) {
                confirmation->reject();
            }
            allow->setEnabled(false);
            deny->setEnabled(false);
            displayed = next;
            if (displayed) {
                const auto path = QString::fromStdString(displayed->path);
                const auto executable = path.section('/', -1);
                application->setText(application->fontMetrics().elidedText(
                    executable.isEmpty() ? path : executable, Qt::ElideMiddle, 400));
                executablePath->setText(executablePath->fontMetrics().elidedText(path, Qt::ElideMiddle, 400));
                const auto target = displayed->host.empty() ? displayed->address : displayed->host;
                destination->setText(QString("Connecting to %1 on port %2")
                                         .arg(QString::fromStdString(target), QString::number(displayed->port)));
                auto connectionDetails = describeRuleMatch(*displayed, RuleScope::ExactConnection);
                scope->clear();
                scope->addItem("This address and port", static_cast<int>(RuleScope::ExactConnection));
                if (!displayed->host.empty()) {
                    connectionDetails += "\nReported host: " + QString::fromStdString(displayed->host);
                    scope->addItem("This host and port", static_cast<int>(RuleScope::ReportedHost));
                }
                scope->addItem("Any destination", static_cast<int>(RuleScope::AnyDestination));
                scope->setCurrentIndex(0);
                details->setPlainText(connectionDetails);
                showDetails->setChecked(false);
                const bool canCreateRule = displayed->uid != std::numeric_limits<uint32_t>::max();
                const auto initialDuration = canCreateRule ? Duration::UntilRestart : Duration::Once;
                duration->setCurrentIndex(duration->findData(static_cast<int>(initialDuration)));
                duration->setEnabled(canCreateRule);
                updateScope();
                allow->setEnabled(true);
                deny->setEnabled(true);
                prompt.adjustSize();
                showDetails->setFocus();
                showPrompt();
                if (wayland) {
                    QTimer::singleShot(300, &prompt, [&, id = displayed->id] {
                        if (!displayed || displayed->id != id || !prompt.isVisible() || prompt.isActiveWindow()) {
                            return;
                        }
                        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
                            displayed->deadline - std::chrono::system_clock::now());
                        if (remaining.count() > 0) {
                            notification.show(static_cast<int>(std::min<int64_t>(remaining.count(), 120'000)));
                        }
                    });
                }
            } else {
                prompt.hide();
                details->clear();
            }
            dashboard.setPromptAvailable(displayed.has_value());
            openRequest->setEnabled(displayed.has_value());
            tray.setIcon(displayed ? pendingIcon : idleIcon);
        }
        if (displayed) {
            const auto remaining = std::chrono::ceil<std::chrono::seconds>(
                displayed->deadline - std::chrono::system_clock::now());
            deadline->setText(QString("Time to decide: %1 s")
                                  .arg(std::max<int64_t>(0, remaining.count())));
        }

        showRows(shownActivity, history.displayedRows(), [&](const auto& rows) { dashboard.setActivity(rows); });
        showRows(shownAlerts, state.alerts, [&](const auto& rows) { dashboard.setAlerts(rows); });
        showRows(shownRules, state.rules, [&](const auto& rows) {
            dashboard.setRules(rows, state.rules && state.rulesTruncated);
        });
        if (shownSettings != state.settings) {
            dashboard.setDaemonSettings(state.settings.get());
            shownSettings = state.settings;
        }
        dashboard.setDaemonCounters(state.counters, std::chrono::steady_clock::now());
        dashboard.setSystemFirewall(state.ready, state.systemFirewall);
    });

    updates.start();
    if (!startInTray || !QSystemTrayIcon::isSystemTrayAvailable()) {
        dashboard.show();
    }
    reportInstallerStatus(installerStatus, 'L');
    const auto result = app.exec();
    if (confirmation) {
        confirmation->reject();
    }
    session.reset();
    return result;
}

FileDescriptor shutdownSignals()
{
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    if (sigprocmask(SIG_BLOCK, &mask, nullptr) == -1) {
        throw std::runtime_error("Could not block shutdown signals");
    }
    FileDescriptor events(signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC));
    if (!events) {
        throw std::runtime_error("Could not monitor shutdown signals");
    }
    return events;
}

} // namespace

int main(int argc, char** argv)
{
    try {
        const auto options = parseLaunchOptions(argc, argv);
        const auto uid = geteuid();
        if (options.autostartUid && *options.autostartUid != uid) {
            return EXIT_SUCCESS;
        }
        if (uid == 0 || getuid() != uid) {
            std::fputs("shoof requires an unprivileged desktop account\n", stderr);
            return EXIT_FAILURE;
        }
        umask(0077);
        auto installerStatus = openInstallerStatus(options.installerStatusFd);
        // Qt and gRPC threads inherit the mask and let the GUI loop handle termination.
        auto shutdown = shutdownSignals();
        const auto* runtimeDirectory = std::getenv("XDG_RUNTIME_DIR");
        LocalSocket listener(runtimeDirectory ? runtimeDirectory : "");
        QApplication app(argc, argv);
        app.setApplicationVersion(SHOOF_VERSION);
        app.setDesktopFileName("shoof");
        applyAppearance(app);
        app.setWindowIcon(shoofIcon());
        QSocketNotifier terminate(shutdown.get(), QSocketNotifier::Read);
        QObject::connect(&terminate, &QSocketNotifier::activated, &app, [&] { app.exit(EXIT_SUCCESS); });
        const bool startInTray = options.autostartUid.has_value() && !installerStatus;
        return showWindows(app, listener, installerStatus, startInTray);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "shoof: %s\n", error.what());
        return EXIT_FAILURE;
    }
}
