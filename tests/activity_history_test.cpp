#include "activity_history.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QFile>
#include <QTemporaryDir>

#include <sqlite3.h>

#include <cstdio>
#include <stdexcept>

namespace {

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

ActivityRow observation(std::uint64_t id)
{
    return {id, static_cast<std::int64_t>(id), "/usr/bin/example", "192.0.2.1",
            "example.test", "tcp", "allow", 443, 1000, "/usr/bin/example"};
}

template <typename Ready>
void waitFor(ActivityHistory& history, const ActivityHistory::Snapshot& live, Ready ready)
{
    QElapsedTimer timeout;
    timeout.start();
    do {
        history.update(live);
        if (ready()) {
            return;
        }
        QThread::msleep(1);
    } while (timeout.elapsed() < 2000);
    throw std::runtime_error("Timed out waiting for the saved activity worker");
}

void exercise()
{
    const QTemporaryDir directory;
    require(directory.isValid(), "Could not make a test data directory");
    const auto path = directory.filePath("shoof/activity.sqlite3");
    const auto early = std::make_shared<const std::vector<ActivityRow>>(1, observation(1));
    {
        ActivityHistory history(directory.path());
        waitFor(history, early, [&] { return history.canChange(); });
        require(!history.rows() && !history.failed() && !QFile::exists(directory.filePath("shoof")),
                "Startup created a history store without consent");
        history.setEnabled(true);
        waitFor(history, early, [&] { return history.canChange(); });
        require(history.rows() && history.rows()->empty() && QFile::exists(path),
                "Opt-in did not start with an empty saved history");

        auto recent = std::make_shared<std::vector<ActivityRow>>();
        for (std::uint64_t id = 251; id >= 2; --id) {
            recent->push_back(observation(id));
        }
        history.update(recent);
        history.update(std::make_shared<const std::vector<ActivityRow>>(1, observation(252)));
        require(history.setNote(252, "Saved observation note"), "Could not annotate the newest saved observation");
    }
    {
        ActivityHistory history(directory.path());
        waitFor(history, {}, [&] { return history.canChange(); });
        const auto restored = history.rows();
        require(restored && restored->size() == activityLimit && restored->front().unixNano == 252 &&
                    restored->back().unixNano == 3 && restored->front().executableKey == "/usr/bin/example" &&
                    restored->front().note == "Saved observation note",
                "Restart lost a pending write, saved old rows, or exceeded the retention limit");
        history.clear();
        require(history.rows()->empty(), "Clearing saved activity left observations visible");
        const auto fresh = std::make_shared<const std::vector<ActivityRow>>(1, observation(7));
        history.update(fresh);
        require(history.rows()->size() == 1 && history.rows()->front().id == 7,
                "A new activity report restored old observations after clear");
    }
    {
        ActivityHistory history(directory.path());
        waitFor(history, {}, [&] { return history.canChange(); });
        const auto restored = history.rows();
        require(restored && restored->size() == 1 && restored->front().unixNano == 7,
                "Cleared observations survived restart");
        history.setEnabled(false);
        waitFor(history, {}, [&] { return history.canChange(); });
        require(!history.rows() && !history.failed() && !QFile::exists(path),
                "Turning off saved activity kept the database");
    }
    {
        ActivityHistory history(directory.path());
        waitFor(history, {}, [&] { return history.canChange(); });
        require(!history.rows() && !QFile::exists(path), "Restart re-enabled saved activity");
    }
}

void exerciseSessionNotes()
{
    const QTemporaryDir directory;
    require(directory.isValid(), "Could not make a test data directory");
    ActivityHistory history(directory.path());
    const auto live = std::make_shared<const std::vector<ActivityRow>>(
        std::vector<ActivityRow> {observation(1), observation(2)});
    waitFor(history, live, [&] { return history.canChange(); });
    require(history.displayedRows() == live && !history.rows(), "Session activity unexpectedly used saved history");

    require(history.setNote(1, "Local observation note"), "Could not annotate a session observation");
    require(!history.setNote(1, "invalid\nline") && !history.setNote(1, std::string(257, 'x')) &&
                !history.setNote(1, std::string("\xc0\xaf", 2)),
            "A session note accepted an invalid or oversized value");
    auto newest = observation(3);
    const auto revised = std::make_shared<const std::vector<ActivityRow>>(
        std::vector<ActivityRow> {newest, observation(1), observation(2)});
    history.update(revised);
    const auto displayed = history.displayedRows();
    require(displayed && displayed->size() == 3 && displayed->at(1).id == 1 &&
                displayed->at(1).note == "Local observation note" && displayed->front().note.empty() &&
                displayed->back().note.empty(),
            "A refresh misplaced or lost a session annotation");

    require(history.setNote(1, "") && history.displayedRows()->at(1).note.empty(),
            "Saving an empty note did not clear it");
    history.update({});
    require(!history.displayedRows() && !history.setNote(1, "Stale edit") &&
                !QFile::exists(directory.filePath("shoof")), "A disconnected session retained activity or wrote notes");
}

void exerciseClearDuringRestore()
{
    const QTemporaryDir directory;
    require(directory.isValid(), "Could not make a test data directory");
    {
        ActivityHistory history(directory.path());
        waitFor(history, {}, [&] { return history.canChange(); });
        history.setEnabled(true);
        waitFor(history, {}, [&] { return history.canChange(); });
        history.update(std::make_shared<const std::vector<ActivityRow>>(1, observation(1)));
        require(history.setNote(1, "Saved observation note"), "Could not seed the saved observation");
    }
    {
        ActivityHistory history(directory.path());
        history.clear();
        waitFor(history, {}, [&] {
            require(!history.failed(), "Clearing activity during restore failed");
            require(!history.displayedRows() || history.displayedRows()->empty(),
                    "Clearing activity during restore exposed old observations");
            return history.takeMessage() == "Recent and saved activity cleared";
        });
    }
    {
        ActivityHistory history(directory.path());
        waitFor(history, {}, [&] { return history.canChange(); });
        require(history.rows() && history.rows()->empty(), "Activity cleared during restore survived restart");
    }
}

void exerciseNotesAfterOptOut()
{
    const QTemporaryDir directory;
    require(directory.isValid(), "Could not make a test data directory");
    const auto path = directory.filePath("shoof/activity.sqlite3");
    ActivityHistory history(directory.path());
    waitFor(history, {}, [&] { return history.canChange(); });
    history.setEnabled(true);
    waitFor(history, {}, [&] { return history.canChange(); });
    const auto live = std::make_shared<const std::vector<ActivityRow>>(
        std::vector<ActivityRow> {observation(2), observation(1)});
    history.update(live);
    require(history.setNote(2, "Keep this session note") && history.setNote(1, "Remove this note") &&
                history.setNote(1, ""), "Could not edit notes on saved observations");

    history.setEnabled(false);
    waitFor(history, live, [&] { return history.canChange(); });
    const auto session = history.displayedRows();
    require(!history.rows() && !history.failed() && !QFile::exists(path),
            "Turning off saved activity kept the database");
    require(session && session->size() == 2 && session->front().note == "Keep this session note" &&
                session->back().note.empty(),
            "Opt-out discarded a current session note or brought back a removed note");
    history.update({});
    require(!history.displayedRows(), "Opt-out kept a note after the session disconnected");
}

void exerciseActivityWhileOpening()
{
    const QTemporaryDir directory;
    require(directory.isValid(), "Could not make a test data directory");
    const auto beforeConsent = std::make_shared<const std::vector<ActivityRow>>(1, observation(1));
    const auto duringEnable = std::make_shared<const std::vector<ActivityRow>>(
        std::vector<ActivityRow> {observation(2), observation(1)});
    const auto duringRestore = std::make_shared<const std::vector<ActivityRow>>(1, observation(3));
    {
        ActivityHistory history(directory.path());
        waitFor(history, beforeConsent, [&] { return history.canChange(); });
        history.setEnabled(true);
        waitFor(history, duringEnable, [&] { return history.canChange(); });
        const auto saved = history.rows();
        require(saved && saved->size() == 1 && saved->front().id == 2,
                "Opt-in lost new activity or saved an observation received before consent");
    }
    {
        ActivityHistory history(directory.path());
        history.update(duringRestore);
        waitFor(history, duringRestore, [&] { return history.canChange(); });
        const auto saved = history.rows();
        require(saved && saved->size() == 2 && saved->front().id == 3 && saved->back().unixNano == 2,
                "Restoring the archive lost a live observation received during startup");
    }
    {
        ActivityHistory history(directory.path());
        waitFor(history, {}, [&] { return history.canChange(); });
        const auto restored = history.rows();
        require(restored && restored->size() == 2 && restored->front().unixNano == 3,
                "Activity received during startup did not survive restart");
    }
}

void exerciseUnavailableLocation()
{
    const QTemporaryDir directory;
    require(directory.isValid(), "Could not make a test data directory");
    QFile occupied(directory.filePath("shoof"));
    require(occupied.open(QIODevice::WriteOnly), "Could not set up an occupied history location");
    occupied.close();
    ActivityHistory history(directory.path());
    waitFor(history, {}, [&] { return history.canChange(); });
    require(history.failed() && !history.rows() && !history.takeMessage().isEmpty(),
            "Unavailable storage did not report a startup error");

    history.setEnabled(true);
    const auto live = std::make_shared<const std::vector<ActivityRow>>(1, observation(1));
    waitFor(history, live, [&] { return history.canChange(); });
    require(history.failed() && !history.rows() && !history.takeMessage().isEmpty() && occupied.exists(),
            "Failed opt-in altered an occupied path or presented a saved view");
    history.clear();
    waitFor(history, live, [&] { return history.canChange(); });
    require(history.failed() && !history.rows() && !history.displayedRows() && occupied.exists() &&
                history.takeMessage().startsWith("Could not clear saved activity."),
            "Clear reported success or changed an unavailable archive");
}

void exerciseClearAfterRestoreFailure()
{
    const QTemporaryDir directory;
    require(directory.isValid(), "Could not make a test data directory");
    const auto live = std::make_shared<const std::vector<ActivityRow>>(1, observation(1));
    {
        ActivityHistory history(directory.path());
        waitFor(history, {}, [&] { return history.canChange(); });
        history.setEnabled(true);
        waitFor(history, live, [&] { return history.canChange(); });
        require(history.rows() && history.rows()->size() == 1, "Could not seed the saved activity");
    }

    sqlite3* connection = nullptr;
    const auto path = QFile::encodeName(directory.filePath("shoof/activity.sqlite3"));
    const auto opened = sqlite3_open_v2(path.constData(), &connection, SQLITE_OPEN_READWRITE, nullptr);
    const std::unique_ptr<sqlite3, decltype(&sqlite3_close)> locked(connection, sqlite3_close);
    require(opened == SQLITE_OK && sqlite3_exec(locked.get(), "BEGIN EXCLUSIVE", nullptr, nullptr, nullptr) == SQLITE_OK,
            "Could not lock the database fixture before restore");
    {
        ActivityHistory history(directory.path());
        waitFor(history, {}, [&] { return history.canChange(); });
        require(history.failed() && !history.rows(), "The fixture restored a locked archive");
        require(sqlite3_exec(locked.get(), "ROLLBACK", nullptr, nullptr, nullptr) == SQLITE_OK,
                "Could not release the database fixture lock");
        history.clear();
        waitFor(history, {}, [&] {
            require(!history.displayedRows() || history.displayedRows()->empty(),
                    "Clearing after failed restore exposed old observations");
            return history.takeMessage() == "Recent and saved activity cleared";
        });
        require(!history.failed(), "Clearing did not recover from the failed restore");
    }
    {
        ActivityHistory history(directory.path());
        waitFor(history, {}, [&] { return history.canChange(); });
        require(history.rows() && history.rows()->empty(),
                "Clearing after a failed restore left activity on disk");
    }
}

void exerciseWriteFailure()
{
    const QTemporaryDir directory;
    require(directory.isValid(), "Could not make a test data directory");
    ActivityHistory history(directory.path());
    waitFor(history, {}, [&] { return history.canChange(); });
    history.setEnabled(true);
    waitFor(history, {}, [&] { return history.canChange(); });
    require(static_cast<bool>(history.rows()), "Could not enable history for the failed write test");

    sqlite3* connection = nullptr;
    const auto path = QFile::encodeName(directory.filePath("shoof/activity.sqlite3"));
    const auto opened = sqlite3_open_v2(path.constData(), &connection, SQLITE_OPEN_READWRITE, nullptr);
    const std::unique_ptr<sqlite3, decltype(&sqlite3_close)> locked(connection, sqlite3_close);
    require(opened == SQLITE_OK && sqlite3_exec(locked.get(), "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) == SQLITE_OK,
            "Could not lock the database fixture");

    const auto live = std::make_shared<const std::vector<ActivityRow>>(1, observation(1));
    waitFor(history, live, [&] { return history.failed(); });
    require(history.rows() && history.rows()->size() == 1 && history.rows()->front().id == 1 &&
                !history.takeMessage().isEmpty(),
            "A failed disk write discarded or hid the in-memory activity");

    require(sqlite3_exec(locked.get(), "ROLLBACK", nullptr, nullptr, nullptr) == SQLITE_OK,
            "Could not release the database fixture lock");
    history.clear();
    waitFor(history, live, [&] { return !history.failed(); });
    require(history.rows() && history.rows()->empty(), "Clearing activity did not recover from a write failure");
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);
    try {
        exercise();
        exerciseSessionNotes();
        exerciseClearDuringRestore();
        exerciseNotesAfterOptOut();
        exerciseActivityWhileOpening();
        exerciseUnavailableLocation();
        exerciseClearAfterRestoreFailure();
        exerciseWriteFailure();
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
    return 0;
}
