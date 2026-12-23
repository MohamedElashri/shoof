#include "activity_history_store.h"
#include "activity_note.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QScopeGuard>
#include <QTemporaryDir>

#include <sqlite3.h>

#include <cerrno>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void requireSuccess(const QString& error)
{
    if (!error.isEmpty()) {
        throw std::runtime_error(error.toStdString());
    }
}

void privateEntry(const QString& path, mode_t mode, bool directory)
{
    struct stat status {};
    require(lstat(QFile::encodeName(path).constData(), &status) == 0 &&
                (directory ? S_ISDIR(status.st_mode) : S_ISREG(status.st_mode)) &&
                status.st_uid == geteuid() && (status.st_mode & 0777) == mode,
            "Saved activity permissions are not private");
}

void requireNoSidecars(const QString& dataRoot)
{
    const QDir directory(dataRoot + "/shoof");
    require(directory.entryList(QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot) ==
                QStringList {"activity.sqlite3"}, "A SQLite sidecar was left after saving");
}

ActivityRow observation(int number)
{
    return {static_cast<std::uint64_t>(number + 1), number % 2, "/usr/bin/example", "192.0.2.1",
            "example.test", "tcp", "deny", 443, 1000, std::string("/usr/bin/example\0\xff", 18)};
}

void exerciseSnapshot(const QTemporaryDir& workspace)
{
    const auto dataRoot = workspace.filePath("new-data/inner");
    const auto databasePath = dataRoot + "/shoof/activity.sqlite3";
    std::vector<ActivityRow> restored {observation(0)};
    {
        ActivityHistoryStore store(dataRoot);
        requireSuccess(store.restore(restored));
        require(!store.isOpen() && restored.empty() && !QFileInfo::exists(workspace.filePath("new-data")),
                "Restoring without saved activity created files or retained old rows");
        requireSuccess(store.enable());
        require(store.isOpen(), "Explicit enable did not open the database");
        require(!store.enable().isEmpty(), "Enable accepted an already open database");
        privateEntry(dataRoot + "/shoof", 0700, true);
        privateEntry(databasePath, 0600, false);

        auto rows = std::vector<ActivityRow>();
        for (int index = 0; index < activityLimit + 3; ++index) {
            auto row = observation(index);
            row.host = std::to_string(index) + ".example.test";
            rows.push_back(std::move(row));
        }
        requireSuccess(store.save(rows));
        rows.front().executableKey.resize(5000, 'x');
        require(!store.save(rows).isEmpty(), "Save accepted an oversized raw key");
        requireNoSidecars(dataRoot);
    }
    {
        ActivityHistoryStore store(dataRoot);
        require(!store.enable().isEmpty(), "Enable replaced an existing closed database");
        requireSuccess(store.restore(restored));
        require(store.isOpen() && restored.size() == activityLimit, "Restore did not use the bounded snapshot");
        for (int index = 0; index < activityLimit; ++index) {
            const auto& row = restored[index];
            const auto expected = observation(index);
            require(row.id == 0 && row.unixNano == expected.unixNano && row.executable == expected.executable &&
                        row.address == expected.address && row.host == std::to_string(index) + ".example.test" &&
                        row.protocol == expected.protocol && row.action == expected.action && row.port == expected.port &&
                        row.uid == expected.uid && row.executableKey == expected.executableKey,
                    "Restoring lost display data, exact executable identity, or newest-first input order");
        }
        requireSuccess(store.save({observation(0), observation(1)}));
        requireSuccess(store.restore(restored));
        require(restored.size() == 2, "Snapshot replacement kept old rows");
        requireSuccess(store.save({}));
        requireSuccess(store.restore(restored));
        require(restored.empty(), "Clearing did not persist");

        const auto sidecarPath = databasePath + "-journal";
        require(symlink("elsewhere", QFile::encodeName(sidecarPath).constData()) == 0,
                "Could not make a conflicting sidecar fixture");
        require(!store.save({observation(2)}).isEmpty(), "Save accepted a conflicting SQLite sidecar");
        require(!store.disable().isEmpty() && store.isOpen() && QFileInfo(sidecarPath).isSymLink() &&
                    QFileInfo::exists(databasePath), "Disable changed files with a sidecar conflict");
        require(QFile::remove(sidecarPath), "Could not remove the synthetic sidecar fixture");
        requireSuccess(store.disable());
        require(!store.isOpen() && !QFileInfo::exists(databasePath), "Disable did not remove the verified database");
        requireSuccess(store.restore(restored));
        require(!store.isOpen() && restored.empty() && !QFileInfo::exists(databasePath),
                "Restoring previously cleared history recreated the database");
    }
}

void exerciseConflicts(const QTemporaryDir& workspace)
{
    const auto dataRoot = workspace.filePath("conflicts");
    const auto path = dataRoot + "/shoof/activity.sqlite3";
    const auto nativePath = QFile::encodeName(path);
    require(QDir().mkpath(dataRoot + "/shoof"), "Could not create a conflict fixture directory");
    require(chmod(QFile::encodeName(dataRoot + "/shoof").constData(), 0700) == 0,
            "Could not protect conflict fixture directory");
    require(symlink("absent", nativePath.constData()) == 0, "Could not create a database symlink fixture");
    ActivityHistoryStore store(dataRoot);
    std::vector<ActivityRow> rows;
    require(!store.restore(rows).isEmpty() && !store.enable().isEmpty() && !store.disable().isEmpty() &&
                QFileInfo(path).isSymLink(), "The store accepted or removed an unrelated symlink");
    require(QFile::remove(path), "Could not remove the synthetic symlink fixture");

    QFile invalid(path);
    require(invalid.open(QIODevice::WriteOnly) && invalid.write("unrelated") == 9,
            "Could not create an invalid database fixture");
    invalid.close();
    require(chmod(nativePath.constData(), 0600) == 0, "Could not restrict the invalid database fixture");
    require(!store.restore(rows).isEmpty() && !store.disable().isEmpty() && !store.isOpen(),
            "The store treated a corrupt or unsupported file as activity history");
    require(invalid.open(QIODevice::ReadOnly) && invalid.readAll() == "unrelated",
            "The store changed an unrelated private file");
}

void exerciseInterruptedWrite(const QTemporaryDir& workspace, bool spill)
{
    const auto dataRoot = workspace.filePath(spill ? "interrupted-hot" : "interrupted-cold");
    const auto path = dataRoot + "/shoof/activity.sqlite3";
    const auto nativePath = QFile::encodeName(path);
    auto observationBefore = observation(0);
    observationBefore.executable = "/usr/bin/" + std::string(12000, 'a');
    {
        ActivityHistoryStore store(dataRoot);
        requireSuccess(store.enable());
        requireSuccess(store.save(std::vector<ActivityRow>(48, observationBefore)));
    }
    QFile databaseFile(path);
    require(databaseFile.open(QIODevice::ReadOnly), "Could not read the initial database fixture");
    const auto committed = databaseFile.readAll();
    databaseFile.close();

    const pid_t writer = fork();
    require(writer >= 0, "Could not start the interrupted writer fixture");
    if (writer == 0) {
        sqlite3* database = nullptr;
        const auto settings = spill ? "PRAGMA synchronous=FULL; PRAGMA cache_size=4; PRAGMA cache_spill=ON"
                                    : "PRAGMA synchronous=EXTRA; PRAGMA cache_spill=OFF";
        const bool ok = sqlite3_open_v2(nativePath.constData(), &database, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK &&
                        sqlite3_exec(database, settings, nullptr, nullptr, nullptr) == SQLITE_OK &&
                        sqlite3_exec(database, "BEGIN IMMEDIATE; UPDATE activity SET executable='interrupted'",
                                     nullptr, nullptr, nullptr) == SQLITE_OK;
        _exit(ok ? 0 : 1);
    }
    int status;
    pid_t waited;
    do {
        waited = waitpid(writer, &status, 0);
    } while (waited < 0 && errno == EINTR);
    require(waited == writer && WIFEXITED(status) && WEXITSTATUS(status) == 0,
            "Could not leave an interrupted transaction");
    const auto journalPath = path + "-journal";
    privateEntry(journalPath, 0600, false);
    QFile journal(journalPath);
    require(journal.open(QIODevice::ReadOnly), "Could not read the rollback journal fixture");
    const auto journalBytes = journal.readAll();
    journal.close();
    require(journalBytes.size() > 4096 &&
                journalBytes.startsWith(spill ? QByteArray::fromHex("d9d505f920a163d7") : QByteArray(12, '\0')),
            "SQLite did not leave the expected hot or cold rollback journal");

    ActivityHistoryStore store(dataRoot);
    std::vector<ActivityRow> restored;
    if (!spill) {
        auto unexpected = journalBytes;
        unexpected.replace(20, 4, QByteArray(4, '\0'));
        require(journal.open(QIODevice::WriteOnly) && journal.write(unexpected) == unexpected.size(),
                "Could not create an unexpected private journal fixture");
        journal.close();
        require(!store.restore(restored).isEmpty() && !store.disable().isEmpty() && !store.isOpen(),
                "The store accepted an unexpected private sidecar");
        require(journal.open(QIODevice::ReadOnly) && journal.readAll() == unexpected,
                "The store changed an unexpected private sidecar");
        journal.close();
        require(journal.open(QIODevice::WriteOnly) && journal.write(journalBytes) == journalBytes.size(),
                "Could not restore the cold journal fixture");
        journal.close();
    }
    requireSuccess(store.restore(restored));
    require(restored.size() == 48, "Rollback recovery did not restore the full snapshot");
    for (const auto& row : restored) {
        require(row.executable == observationBefore.executable, "Restore exposed a partially written snapshot");
    }
    requireNoSidecars(dataRoot);
    if (!spill) {
        require(databaseFile.open(QIODevice::ReadOnly) && databaseFile.readAll() == committed,
                "Cold journal recovery changed the committed database");
    }
    requireSuccess(store.save({observation(0)}));
}

void exerciseUnsafeDisplayText(const QTemporaryDir& workspace)
{
    const auto dataRoot = workspace.filePath("text");
    {
        ActivityHistoryStore store(dataRoot);
        requireSuccess(store.enable());
        auto row = observation(0);
        row.host = "before\nafter";
        require(!store.save({row}).isEmpty(), "Save accepted an unescaped control character");
        requireSuccess(store.save({observation(0)}));
    }
    sqlite3* database = nullptr;
    const auto path = QFile::encodeName(dataRoot + "/shoof/activity.sqlite3");
    const bool corrupted = sqlite3_open_v2(path.constData(), &database, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK &&
                           sqlite3_exec(database, "UPDATE activity SET executable='x' || char(8238)",
                                        nullptr, nullptr, nullptr) == SQLITE_OK;
    sqlite3_close(database);
    require(corrupted, "Could not create an unsafe display text fixture");

    ActivityHistoryStore store(dataRoot);
    std::vector<ActivityRow> restored;
    require(!store.restore(restored).isEmpty() && restored.empty() && !store.isOpen(),
            "Restore exposed text containing an unescaped direction-changing character");
}

int sqliteInteger(sqlite3* database, const char* sql)
{
    sqlite3_stmt* statement = nullptr;
    require(sqlite3_prepare_v2(database, sql, -1, &statement, nullptr) == SQLITE_OK,
            "Could not prepare the synthetic version check");
    const auto finalize = qScopeGuard([statement] { sqlite3_finalize(statement); });
    require(sqlite3_step(statement) == SQLITE_ROW && sqlite3_column_type(statement, 0) == SQLITE_INTEGER,
            "Synthetic version query did not yield an integer");
    return sqlite3_column_int(statement, 0);
}

void exerciseNotes(const QTemporaryDir& workspace)
{
    const auto dataRoot = workspace.filePath("notes");
    const auto path = QFile::encodeName(dataRoot + "/shoof/activity.sqlite3");
    ActivityHistoryStore store(dataRoot);
    requireSuccess(store.enable());

    std::vector<ActivityRow> capped(activityLimit + 1, observation(0));
    capped.back().note = "Outside saved snapshot";
    requireSuccess(store.save(capped));
    requireSuccess(store.save({observation(0), observation(1)}));
    std::vector<ActivityRow> rows;
    requireSuccess(store.restore(rows));
    require(rows.size() == 2 && rows[0].note.empty() && rows[1].note.empty(),
            "V1 rows did not restore with empty notes");

    rows.front().note = std::string(activityNoteLimit + 1, 'a');
    require(!store.save(rows).isEmpty(), "The store accepted an overlength note");
    rows.front().note = "before\nafter";
    require(!store.save(rows).isEmpty(), "The store accepted an unescaped line break in a note");
    rows.front().note = "\xc0\xaf";
    require(!store.save(rows).isEmpty(), "The store accepted an invalid UTF-8 note");
    rows.front().note = "First saved note";

    sqlite3* reader = nullptr;
    const auto closeReader = qScopeGuard([&reader] { sqlite3_close(reader); });
    require(sqlite3_open_v2(path.constData(), &reader, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK &&
                sqlite3_exec(reader, "BEGIN", nullptr, nullptr, nullptr) == SQLITE_OK,
            "Could not hold the synthetic SQLite reader lock");
    require(sqliteInteger(reader, "PRAGMA user_version") == 1 &&
                sqliteInteger(reader, "SELECT count(*) FROM pragma_table_info('activity')") == 10 &&
                sqliteInteger(reader, "SELECT count(*) FROM activity") == 2,
            "Saving without a retained note changed the original V1 database");
    require(store.save(rows) == "Could not commit the saved activity snapshot.",
            "The reader did not block the migration transaction at commit");
    require(sqlite3_exec(reader, "ROLLBACK", nullptr, nullptr, nullptr) == SQLITE_OK &&
                sqliteInteger(reader, "PRAGMA user_version") == 1 &&
                sqliteInteger(reader, "SELECT count(*) FROM pragma_table_info('activity')") == 10 &&
                sqliteInteger(reader, "SELECT count(*) FROM activity") == 2 &&
                sqliteInteger(reader, "SELECT unix_nano FROM activity WHERE position=1") == 1,
            "A failed migration changed the V1 schema or stored rows");

    rows[0].ruleName = "live rule";
    rows[0].sourceAddress = "192.0.2.4";
    rows[0].sourcePort = 12234;
    rows[0].processId = 9876;
    requireSuccess(store.save(rows));
    require(sqliteInteger(reader, "PRAGMA user_version") == 2 &&
                sqliteInteger(reader, "SELECT count(*) FROM pragma_table_info('activity')") == 11,
            "Saving a note did not upgrade the schema");
    requireSuccess(store.restore(rows));
    require(rows.size() == 2 && rows[0].note == "First saved note" && rows[1].note.empty() &&
                rows[1].unixNano == 1 && rows[1].executableKey == observation(1).executableKey,
            "Restore lost notes or associated existing data after migration");
    require(rows[0].ruleName.empty() && rows[0].sourceAddress.empty() &&
                rows[0].sourcePort == 0 && rows[0].processId == 0,
            "Live rule or process metadata was stored");

    std::string fullNote;
    for (int unit = 0; unit < activityNoteLimit; unit += 2) {
        fullNote += "\xf0\xa0\x80\x80";
    }
    rows[0].note = fullNote + "x";
    require(!store.save(rows).isEmpty(), "UTF-16 note length was not enforced");
    rows[0].note = fullNote;
    requireSuccess(store.save(rows));
    requireSuccess(store.restore(rows));
    require(rows.size() == 2 && rows[0].note == fullNote && rows[1].note.empty(),
            "An edited Unicode note did not round-trip");
    rows[0].note.clear();
    requireSuccess(store.save(rows));
    requireSuccess(store.restore(rows));
    require(rows.size() == 2 && rows[0].note.empty() && rows[1].note.empty() &&
                sqliteInteger(reader, "PRAGMA user_version") == 2,
            "Removing a note changed other observations or failed to persist");
    requireNoSidecars(dataRoot);
}

void exerciseInvalidStoredNotes(const QTemporaryDir& workspace)
{
    const auto dataRoot = workspace.filePath("invalid-notes");
    const auto path = QFile::encodeName(dataRoot + "/shoof/activity.sqlite3");
    {
        ActivityHistoryStore store(dataRoot);
        requireSuccess(store.enable());
        auto row = observation(0);
        row.note = "Original note";
        requireSuccess(store.save({row}));
    }

    sqlite3* database = nullptr;
    const auto close = qScopeGuard([&database] { sqlite3_close(database); });
    require(sqlite3_open_v2(path.constData(), &database, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK,
            "Could not open the synthetic database with notes");
    ActivityHistoryStore store(dataRoot);
    std::vector<ActivityRow> rows;
    for (const auto* update : {"UPDATE activity SET note=CAST(X'C0AF' AS TEXT)",
                               "UPDATE activity SET note=char(8238)",
                               "UPDATE activity SET note=printf('%0257d', 0)",
                               "UPDATE activity SET note=X'6162'"}) {
        require(sqlite3_exec(database, update, nullptr, nullptr, nullptr) == SQLITE_OK,
                "Could not create an invalid stored note fixture");
        require(!store.restore(rows).isEmpty() && rows.empty() && !store.isOpen(),
                "Restore exposed an invalid stored note");
    }
    require(sqlite3_exec(database, "UPDATE activity SET note='valid'; PRAGMA user_version=1",
                        nullptr, nullptr, nullptr) == SQLITE_OK,
            "Could not create a mismatched schema version fixture");
    require(!store.restore(rows).isEmpty() && rows.empty() && !store.isOpen(),
            "Restore accepted a V2 schema declared as V1");
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);
    try {
        const QTemporaryDir workspace;
        require(workspace.isValid(), "Could not create a saved activity test directory");
        exerciseSnapshot(workspace);
        exerciseConflicts(workspace);
        exerciseInterruptedWrite(workspace, true);
        exerciseInterruptedWrite(workspace, false);
        exerciseUnsafeDisplayText(workspace);
        exerciseNotes(workspace);
        exerciseInvalidStoredNotes(workspace);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
    return 0;
}
