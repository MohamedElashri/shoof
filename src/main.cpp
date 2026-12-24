#include "activity_history.h"
#include "appearance.h"
#include "connection_prompt.h"
#include "dashboard.h"
#include "theme_preferences.h"
#include "local_socket.h"
#include "legacy_ui_service.h"
#include "prompt_notification.h"
#include "rule_confirmation.h"
#include "ui_service.h"

#include <QApplication>
#include <QMenu>
#include <QPointer>
#include <QSocketNotifier>
#include <QStandardPaths>
#include <QSystemTrayIcon>
#include <QTimer>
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

int showWindows(QApplication& app, LocalSocket& listener, FileDescriptor& installerStatus, bool startInTray)
{
    app.setQuitOnLastWindowClosed(false);
    ConnectionPrompt prompt;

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

    QObject::connect(&dashboard, &Dashboard::controlRequested, &dashboard,
                     [&](std::uint64_t id, std::optional<std::uint64_t> ruleId, bool enable) {
        if (!session || !session->service.requestControl(id, ruleId, enable)) {
            dashboard.showNotice("Change not sent. Check the connection, selection and pending requests.");
            return;
        }
        dashboard.setControls(session->service.state().controls);
    });

    QMenu trayMenu;
    auto* trayStatus = trayMenu.addAction("Waiting for OpenSnitch");
    trayStatus->setEnabled(false);
    auto* openDashboard = trayMenu.addAction("Open Monitor", &dashboard, [&] {
        dashboard.openMonitor();
        dashboard.present();
    });
    trayMenu.setDefaultAction(openDashboard);
    trayMenu.addAction("Open Rules", &dashboard, [&] {
        dashboard.openRules();
        dashboard.present();
    });
    auto* openRequest = trayMenu.addAction("Show pending request", &dashboard, openPendingRequest);
    openRequest->setVisible(false);
    auto* recent = trayMenu.addMenu("Recent decisions");
    const auto menuText = [](QString text) {
        return text.simplified().replace("&", "&&");
    };
    QObject::connect(recent, &QMenu::aboutToShow, &dashboard, [&, recent] {
        recent->clear();
        if (const auto rows = history.displayedRows()) {
            for (const auto& row : *rows) {
                if (row.action != "allow" && !deniedAction(row.action)) continue;
                const auto name = QString::fromStdString(row.executable).section('/', -1);
                const auto target = QString::fromStdString(row.host.empty() ? row.address : row.host);
                const auto title = QString(row.action == "allow" ? "Allowed  " : "Denied  ") + name + "  /  " + target;
                recent->addAction(menuText(recent->fontMetrics().elidedText(title, Qt::ElideMiddle, 430)),
                                  &dashboard, [&, id = row.id] { dashboard.revealEvent(id); });
                if (recent->actions().size() == 5) break;
            }
        }
        if (recent->isEmpty()) recent->addAction("No recent decisions")->setEnabled(false);
    });
    trayMenu.addSeparator();
    trayMenu.addAction(dashboard.pauseAction());
    trayMenu.addAction(dashboard.resumeAction());
    trayMenu.addMenu(dashboard.findChild<ThemePreferences*>());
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

    QPointer<QDialog> confirmation;
    std::vector<uint64_t> queued;
    uint64_t preferred = 0;
    QObject::connect(&prompt, &ConnectionPrompt::pendingRequested, &prompt, [&] {
        if (!session || confirmation || !displayed) return;
        prompt.showPendingRequests(session->service.state().prompts, displayed->id);
    });
    QObject::connect(&prompt, &ConnectionPrompt::pendingSelected, &prompt, [&](uint64_t id) {
        if (displayed && displayed->id != id && !confirmation) {
            preferred = id;
            prompt.hide();
        }
    });
    QObject::connect(&prompt, &ConnectionPrompt::activityRequested, &prompt, [&] {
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

    const auto submit = [&](uint64_t id, Decision decision, Duration selected, RuleScope matchScope) {
        if (session && displayed && displayed->id == id && !session->disconnected() &&
            session->service.decide(id, decision, selected, matchScope)) {
            notification.clear();
            prompt.dismiss();
        }
    };
    const auto decide = [&](Decision decision) {
        if (!displayed || confirmation) {
            return;
        }
        const auto id = displayed->id;
        const auto selected = prompt.duration();
        const auto matchScope = prompt.scope();
        if (!prompt.needsConfirmation()) {
            submit(id, decision, selected, matchScope);
            return;
        }
        const auto action = decision == Decision::Allow ? "allow" : "deny";
        const auto lifetime = selected == Duration::Permanent ? "permanent" : "broader";
        auto* box = ruleConfirmation(&prompt, QString("Create %1 %2 rule").arg(lifetime, action),
                                     prompt.confirmationText(*displayed), "Save");
        confirmation = box;
        QObject::connect(box, &QDialog::accepted, &prompt, [&, id, decision, selected, matchScope] {
            submit(id, decision, selected, matchScope);
        });
        box->open();
    };
    QObject::connect(&prompt, &ConnectionPrompt::decisionRequested, &prompt, decide);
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
        dashboard.setControls(state.controls);
        if (state.ready) {
            status = QString("OpenSnitch %1 connected | ").arg(displayVersion(session->version()));
            switch (state.controls.interception) {
            case Interception::Paused: status += "Application filtering paused"; break;
            case Interception::Resumed: status += "Application filtering resumed"; break;
            case Interception::Unknown: status += "Application filtering status unknown"; break;
            case Interception::Unavailable:
                status += state.firewallRunning ? "Firewall active at connection" : "Firewall inactive at connection";
                break;
            }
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

        std::vector<uint64_t> ids;
        for (const auto& request : state.prompts) ids.push_back(request.id);
        if (queued != ids) {
            // Escape and Activity hide only the current request. Never interrupt
            // a visible decision, confirmation or explicit queue switch.
            if (displayed && prompt.isHidden() && !confirmation && !preferred &&
                std::ranges::find(ids, displayed->id) != ids.end()) {
                for (const auto id : ids) {
                    if (std::ranges::find(queued, id) == queued.end()) {
                        preferred = id;
                        break;
                    }
                }
            }
            queued = std::move(ids);
            const auto count = static_cast<int>(queued.size());
            dashboard.setPendingCount(count);
            prompt.setPendingCount(count);
            openRequest->setVisible(count > 0);
            openRequest->setText(count == 1 ? "Show pending request" : QString("Show pending requests (%1)").arg(count));
        }
        auto next = state.ready ? state.prompt : std::nullopt;
        if (next && (preferred || displayed)) {
            const auto id = preferred ? preferred : displayed->id;
            const auto choice = std::ranges::find(state.prompts, id, &Prompt::id);
            if (choice != state.prompts.end()) next = *choice;
            else if (preferred && displayed && next->id == displayed->id) showPrompt();
        }
        preferred = 0;
        if (next.has_value() != displayed.has_value() || (next && next->id != displayed->id)) {
            notification.clear();
            if (confirmation) {
                confirmation->reject();
            }
            displayed = next;
            if (displayed) {
                static const std::vector<ActivityRow> empty;
                const auto rows = history.displayedRows();
                prompt.setRequest(*displayed, rows ? *rows : empty);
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
                prompt.dismiss();
            }
            tray.setIcon(displayed ? pendingIcon : idleIcon);
        }
        if (displayed) {
            prompt.updateDeadline(*displayed);
        }

        showRows(shownActivity, history.displayedRows(), [&](const auto& rows) {
            dashboard.setActivity(rows);
            if (displayed) prompt.updateAddressNotice(*displayed, rows);
        });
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
