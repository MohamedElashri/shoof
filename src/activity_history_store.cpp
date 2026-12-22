#include "activity_history_store.h"
#include "activity_note.h"

#include <QFile>
#include <QScopeGuard>
#include <QStringList>
#include <QtEndian>

#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <memory>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace {

constexpr char databaseName[] = "activity.sqlite3";
constexpr int baseSchemaVersion = 1;
constexpr int noteSchemaVersion = 2;
constexpr int applicationId = 0x53484f4f;
constexpr int pageSize = 4096;
constexpr int maxPages = 3072;
constexpr int maxDatabaseSize = pageSize * maxPages;
constexpr int maxJournalSize = maxPages * (pageSize + 8) + 128 * 1024;
constexpr int maxRawKeySize = 4096;
constexpr std::array textFields {
    &ActivityRow::executable, &ActivityRow::address, &ActivityRow::host,
    &ActivityRow::protocol, &ActivityRow::action,
};
// Match the maximum byte lengths after the display fields escape control characters.
constexpr std::array textLimits {4096 * 6 + 3, 64 * 6 + 3, 255 * 6 + 3, 16 * 6 + 3, 32 * 6 + 3};
constexpr char createSchema[] =
    "CREATE TABLE activity (position INTEGER PRIMARY KEY, unix_nano INTEGER NOT NULL, "
    "executable TEXT NOT NULL, address TEXT NOT NULL, host TEXT NOT NULL, protocol TEXT NOT NULL, "
    "action TEXT NOT NULL, port INTEGER NOT NULL, uid INTEGER NOT NULL, executable_key BLOB NOT NULL)";
constexpr char noteColumn[] = "note TEXT NOT NULL DEFAULT ''";

using Statement = std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>;

Statement prepare(sqlite3* database, const char* sql)
{
    sqlite3_stmt* statement = nullptr;
    sqlite3_prepare_v2(database, sql, -1, &statement, nullptr);
    return {statement, sqlite3_finalize};
}

bool execute(sqlite3* database, const char* sql)
{
    return sqlite3_exec(database, sql, nullptr, nullptr, nullptr) == SQLITE_OK;
}

bool hasInteger(sqlite3* database, const char* sql, int value)
{
    const auto statement = prepare(database, sql);
    return statement && sqlite3_step(statement.get()) == SQLITE_ROW &&
           sqlite3_column_type(statement.get(), 0) == SQLITE_INTEGER &&
           sqlite3_column_int(statement.get(), 0) == value;
}

bool columnMatches(sqlite3_stmt* statement, int column, std::string_view expected)
{
    const auto* text = reinterpret_cast<const char*>(sqlite3_column_text(statement, column));
    return text && std::string_view(text, sqlite3_column_bytes(statement, column)) == expected;
}

bool hasExpectedSchema(sqlite3* database, int version)
{
    std::string expected = createSchema;
    if (version == noteSchemaVersion) {
        expected.insert(expected.size() - 1, std::string(", ") + noteColumn);
    }
    const auto statement = prepare(database, "SELECT type, name, tbl_name, sql FROM sqlite_master");
    return statement && sqlite3_step(statement.get()) == SQLITE_ROW &&
           columnMatches(statement.get(), 0, "table") && columnMatches(statement.get(), 1, "activity") &&
           columnMatches(statement.get(), 2, "activity") && columnMatches(statement.get(), 3, expected) &&
           sqlite3_step(statement.get()) == SQLITE_DONE;
}

bool isPrivateDatabase(const struct stat& info)
{
    return S_ISREG(info.st_mode) && info.st_uid == geteuid() && info.st_nlink == 1 &&
           (info.st_mode & 0777) == 0600 && info.st_size <= maxDatabaseSize;
}

enum class Sidecar { Absent, Hot, Cold, Unexpected };

Sidecar inspectJournal(int directory, const struct stat& expected, off_t databaseSize)
{
    constexpr char journalName[] = "activity.sqlite3-journal";
    constexpr unsigned char journalMagic[] = {0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7};
    const int file = openat(directory, journalName, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (file < 0) {
        return Sidecar::Unexpected;
    }
    const auto closeFile = qScopeGuard([file] { ::close(file); });
    struct stat actual {};
    std::array<unsigned char, 28> header {};
    if (fstat(file, &actual) != 0 || !S_ISREG(actual.st_mode) || actual.st_uid != geteuid() ||
        actual.st_nlink != 1 || (actual.st_mode & 0777) != 0600 ||
        expected.st_dev != actual.st_dev || expected.st_ino != actual.st_ino ||
        actual.st_size < 512 || actual.st_size > maxJournalSize ||
        pread(file, header.data(), header.size(), 0) != static_cast<ssize_t>(header.size()) ||
        qFromBigEndian<quint32>(header.data() + 24) != pageSize) {
        return Sidecar::Unexpected;
    }

    const auto pages = qFromBigEndian<quint32>(header.data() + 16);
    if (std::memcmp(header.data(), journalMagic, sizeof journalMagic) == 0 && pages <= maxPages) {
        return Sidecar::Hot;
    }

    // Before the first journal sync, SQLite leaves both the magic and record count zero.
    const auto sector = qFromBigEndian<quint32>(header.data() + 20);
    constexpr int recordSize = pageSize + 8;
    if (std::all_of(header.begin(), header.begin() + 12, [](auto byte) { return byte == 0; }) &&
        pages > 0 && pages == databaseSize / pageSize &&
        sector >= 512 && sector <= 65536 && (sector & (sector - 1)) == 0 &&
        actual.st_size >= sector && (actual.st_size - sector) % recordSize == 0 &&
        (actual.st_size - sector) / recordSize <= pages) {
        return Sidecar::Cold;
    }
    return Sidecar::Unexpected;
}

Sidecar inspectSidecars(int directory, off_t databaseSize = 0)
{
    for (const auto* name : {"activity.sqlite3-wal", "activity.sqlite3-shm"}) {
        struct stat info {};
        if (fstatat(directory, name, &info, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
            return Sidecar::Unexpected;
        }
    }
    struct stat journal {};
    if (fstatat(directory, "activity.sqlite3-journal", &journal, AT_SYMLINK_NOFOLLOW) != 0) {
        return errno == ENOENT ? Sidecar::Absent : Sidecar::Unexpected;
    }
    return databaseSize > 0 && S_ISREG(journal.st_mode)
        ? inspectJournal(directory, journal, databaseSize) : Sidecar::Unexpected;
}

bool safeSidecars(int directory)
{
    return inspectSidecars(directory) == Sidecar::Absent;
}

bool validExistingHeader(int directory, const struct stat& expected)
{
    const int file = openat(directory, databaseName, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (file < 0) {
        return false;
    }
    const auto closeFile = qScopeGuard([file] { ::close(file); });
    std::array<unsigned char, 100> header {};
    struct stat actual {};
    return fstat(file, &actual) == 0 && isPrivateDatabase(actual) &&
           expected.st_dev == actual.st_dev && expected.st_ino == actual.st_ino &&
           actual.st_size >= pageSize && actual.st_size % pageSize == 0 &&
           pread(file, header.data(), header.size(), 0) == static_cast<ssize_t>(header.size()) &&
           std::memcmp(header.data(), "SQLite format 3", 16) == 0 &&
           header[16] == pageSize >> 8 && header[17] == (pageSize & 255) &&
           header[18] == 1 && header[19] == 1;
}

bool safeDisplayText(const char* text, qsizetype size)
{
    const auto display = QString::fromUtf8(text, size);
    return std::ranges::none_of(display, [](QChar character) {
        switch (character.category()) {
        case QChar::Other_Control:
        case QChar::Other_Format:
        case QChar::Separator_Line:
        case QChar::Separator_Paragraph:
            return true;
        default:
            return false;
        }
    });
}

bool validRow(const ActivityRow& row)
{
    for (size_t field = 0; field < textFields.size(); ++field) {
        const auto& text = row.*textFields[field];
        if (text.size() > static_cast<size_t>(textLimits[field]) || !safeDisplayText(text.data(), text.size())) {
            return false;
        }
    }
    return row.executableKey.size() <= maxRawKeySize && validActivityNote(row.note);
}

bool bindRow(sqlite3_stmt* statement, int position, const ActivityRow& row, bool includeNotes)
{
    if (sqlite3_bind_int(statement, 1, position) != SQLITE_OK ||
        sqlite3_bind_int64(statement, 2, row.unixNano) != SQLITE_OK) {
        return false;
    }
    for (size_t field = 0; field < textFields.size(); ++field) {
        const auto& text = row.*textFields[field];
        if (sqlite3_bind_text(statement, static_cast<int>(field) + 3, text.c_str(),
                              static_cast<int>(text.size()), SQLITE_TRANSIENT) != SQLITE_OK) {
            return false;
        }
    }
    return sqlite3_bind_int64(statement, 8, row.port) == SQLITE_OK &&
           sqlite3_bind_int64(statement, 9, row.uid) == SQLITE_OK &&
           sqlite3_bind_blob(statement, 10, row.executableKey.c_str(),
                             static_cast<int>(row.executableKey.size()), SQLITE_TRANSIENT) == SQLITE_OK &&
           (!includeNotes || sqlite3_bind_text(statement, 11, row.note.c_str(),
                                              static_cast<int>(row.note.size()), SQLITE_TRANSIENT) == SQLITE_OK);
}

bool readRow(sqlite3_stmt* statement, ActivityRow& row, int position, bool includeNotes)
{
    for (const int column : {0, 1, 7, 8}) {
        if (sqlite3_column_type(statement, column) != SQLITE_INTEGER) {
            return false;
        }
    }
    const auto port = sqlite3_column_int64(statement, 7);
    const auto uid = sqlite3_column_int64(statement, 8);
    if (sqlite3_column_int64(statement, 0) != position || port < 0 || uid < 0 ||
        port > std::numeric_limits<std::uint32_t>::max() || uid > std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }
    row.unixNano = sqlite3_column_int64(statement, 1);
    row.port = static_cast<std::uint32_t>(port);
    row.uid = static_cast<std::uint32_t>(uid);
    for (size_t field = 0; field < textFields.size(); ++field) {
        const int column = static_cast<int>(field) + 2;
        if (sqlite3_column_type(statement, column) != SQLITE_TEXT) {
            return false;
        }
        const auto* text = reinterpret_cast<const char*>(sqlite3_column_text(statement, column));
        const int bytes = sqlite3_column_bytes(statement, column);
        if (!text || bytes > textLimits[field] || !safeDisplayText(text, bytes)) {
            return false;
        }
        (row.*textFields[field]).assign(text, bytes);
    }
    if (sqlite3_column_type(statement, 9) != SQLITE_BLOB) {
        return false;
    }
    const auto* key = static_cast<const char*>(sqlite3_column_blob(statement, 9));
    const int bytes = sqlite3_column_bytes(statement, 9);
    if (bytes > maxRawKeySize || (bytes > 0 && !key)) {
        return false;
    }
    if (bytes > 0) {
        row.executableKey.assign(key, bytes);
    }
    if (!includeNotes) {
        return true;
    }
    if (sqlite3_column_type(statement, 10) != SQLITE_TEXT) {
        return false;
    }
    const auto* note = reinterpret_cast<const char*>(sqlite3_column_text(statement, 10));
    const int noteBytes = sqlite3_column_bytes(statement, 10);
    if (!note || noteBytes > activityNoteLimit * 3) {
        return false;
    }
    row.note.assign(note, noteBytes);
    return validActivityNote(row.note);
}

} // namespace

ActivityHistoryStore::ActivityHistoryStore(QString dataRoot) : dataRoot_(std::move(dataRoot)) {}

ActivityHistoryStore::~ActivityHistoryStore()
{
    close();
}

bool ActivityHistoryStore::isOpen() const
{
    return database_ != nullptr;
}

QString ActivityHistoryStore::openDirectory(bool create)
{
    auto components = dataRoot_.split('/', Qt::SkipEmptyParts);
    if (!dataRoot_.startsWith('/') || dataRoot_.contains(QChar::Null) || components.isEmpty() ||
        components.contains(".") || components.contains("..")) {
        return QStringLiteral("Choose a valid absolute data directory for saved activity.");
    }
    components.append("shoof");
    int current = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (current < 0) {
        return QStringLiteral("Could not open the saved activity directory.");
    }
    const auto closeCurrent = qScopeGuard([&current] {
        if (current >= 0) {
            ::close(current);
        }
    });

    for (qsizetype i = 0; i < components.size(); ++i) {
        const auto component = QFile::encodeName(components[i]);
        constexpr int directoryFlags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
        int next = openat(current, component.constData(), directoryFlags);
        if (next < 0 && errno == ENOENT) {
            if (!create) {
                return {};
            }
            struct stat parent {};
            if (fstat(current, &parent) != 0 || parent.st_uid != geteuid() ||
                (mkdirat(current, component.constData(), 0700) != 0 && errno != EEXIST)) {
                return QStringLiteral("Could not create a private saved activity directory.");
            }
            next = openat(current, component.constData(), directoryFlags);
        }
        if (next < 0) {
            return QStringLiteral("Could not open the saved activity directory without following links.");
        }
        ::close(current);
        current = next;
        struct stat info {};
        if (fstat(current, &info) != 0) {
            return QStringLiteral("Could not inspect the saved activity directory.");
        }
        const bool sharedSticky = info.st_uid == 0 && (info.st_mode & S_ISVTX);
        if ((info.st_uid != 0 && info.st_uid != geteuid()) ||
            ((info.st_mode & 0022) && !sharedSticky) ||
            (i >= components.size() - 2 && info.st_uid != geteuid()) ||
            (i == components.size() - 1 && (info.st_mode & 0777) != 0700)) {
            return QStringLiteral("The saved activity directory or an ancestor is not private or trusted.");
        }
    }
    directory_ = std::exchange(current, -1);
    return {};
}

QString ActivityHistoryStore::openDatabase(bool fresh)
{
    if (sqlite3_libversion_number() < 3031000) {
        return QStringLiteral("Saved activity requires SQLite 3.31 or newer.");
    }
    const QByteArray path = QFile::encodeName(dataRoot_ + "/shoof/" + databaseName);
    constexpr int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW | SQLITE_OPEN_PRIVATECACHE;
    if (sqlite3_open_v2(path.constData(), &database_, flags, nullptr) != SQLITE_OK ||
        sqlite3_db_readonly(database_, "main") != 0 || !isDatabaseFile() ||
        sqlite3_db_config(database_, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, nullptr) != SQLITE_OK ||
        sqlite3_db_config(database_, SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr) != SQLITE_OK) {
        return QStringLiteral("Could not open the saved activity database safely.");
    }
    sqlite3_limit(database_, SQLITE_LIMIT_LENGTH, 64 * 1024);
    sqlite3_limit(database_, SQLITE_LIMIT_ATTACHED, 0);

    // One rollback journal, with no mid-transaction page spilling or disk temp store.
    const auto pageSizeSetting = QByteArray("PRAGMA page_size=") + QByteArray::number(pageSize);
    const auto maxPagesSetting = QByteArray("PRAGMA max_page_count=") + QByteArray::number(maxPages);
    if ((fresh && !execute(database_, pageSizeSetting.constData())) ||
        !execute(database_, "PRAGMA journal_mode=DELETE; PRAGMA synchronous=EXTRA; "
                            "PRAGMA temp_store=MEMORY; PRAGMA secure_delete=ON; PRAGMA cache_spill=OFF") ||
        !hasInteger(database_, "PRAGMA page_size", pageSize) ||
        !hasInteger(database_, maxPagesSetting.constData(), maxPages)) {
        return QStringLiteral("Could not apply the saved activity storage limits.");
    }
    {
        const auto journal = prepare(database_, "PRAGMA journal_mode");
        if (!journal || sqlite3_step(journal.get()) != SQLITE_ROW || !columnMatches(journal.get(), 0, "delete")) {
            return QStringLiteral("The saved activity database is not using the expected rollback journal.");
        }
    }

    if (fresh) {
        const auto identifiers = QByteArray("PRAGMA application_id=") + QByteArray::number(applicationId) +
                                 "; PRAGMA user_version=" + QByteArray::number(baseSchemaVersion);
        if (!execute(database_, "BEGIN IMMEDIATE") || !execute(database_, createSchema) ||
            !execute(database_, identifiers.constData()) || !execute(database_, "COMMIT")) {
            return QStringLiteral("Could not initialize the saved activity database.");
        }
    }
    const auto version = hasInteger(database_, "PRAGMA user_version", noteSchemaVersion)
        ? noteSchemaVersion : baseSchemaVersion;
    if (!hasInteger(database_, "PRAGMA application_id", applicationId) ||
        !hasInteger(database_, "PRAGMA user_version", version) || !hasExpectedSchema(database_, version)) {
        return QStringLiteral("The saved activity database has an unrecognized format.");
    }
    schemaVersion_ = version;
    return {};
}

bool ActivityHistoryStore::isDatabaseFile() const
{
    struct stat info {};
    return fstatat(directory_, databaseName, &info, AT_SYMLINK_NOFOLLOW) == 0 &&
           isPrivateDatabase(info) && info.st_dev == device_ && info.st_ino == inode_;
}

void ActivityHistoryStore::closeDatabase()
{
    sqlite3_close_v2(std::exchange(database_, nullptr));
    schemaVersion_ = 0;
}

void ActivityHistoryStore::close()
{
    closeDatabase();
    if (directory_ >= 0) {
        ::close(std::exchange(directory_, -1));
    }
}

QString ActivityHistoryStore::restore(std::vector<ActivityRow>& rows)
{
    rows.clear();
    close();
    const auto error = openDirectory(false);
    if (!error.isEmpty() || directory_ < 0) {
        return error;
    }
    auto cleanup = qScopeGuard([this] { close(); });
    struct stat info {};
    if (fstatat(directory_, databaseName, &info, AT_SYMLINK_NOFOLLOW) != 0) {
        return errno == ENOENT && safeSidecars(directory_)
            ? QString() : QStringLiteral("Could not inspect the saved activity file or its journal.");
    }
    if (!isPrivateDatabase(info) || !validExistingHeader(directory_, info)) {
        return QStringLiteral("The saved activity file has unsafe metadata or an invalid database header.");
    }
    const auto sidecar = inspectSidecars(directory_, info.st_size);
    if (sidecar == Sidecar::Unexpected) {
        return QStringLiteral("Saved activity has an unexpected SQLite sidecar. The files were left in place.");
    }
    device_ = info.st_dev;
    inode_ = info.st_ino;
    const auto openError = openDatabase(false);
    if (!openError.isEmpty()) {
        return openError;
    }
    if (sidecar == Sidecar::Cold) {
        // SQLite ignores this journal on read. Let its write lock and rollback handle cleanup.
        const auto recover = QByteArray("PRAGMA user_version=") + QByteArray::number(schemaVersion_);
        const auto error = QStringLiteral("Could not finish recovering the saved activity journal.");
        if (!execute(database_, "BEGIN IMMEDIATE")) {
            return error;
        }
        const auto current = inspectSidecars(directory_, info.st_size);
        const bool recovered = isDatabaseFile() &&
            (current == Sidecar::Absent || (current == Sidecar::Cold && execute(database_, recover.constData())));
        if (!execute(database_, "ROLLBACK") || !recovered) {
            return error;
        }
    }

    const bool includeNotes = schemaVersion_ == noteSchemaVersion;
    auto query = QByteArray("SELECT position, unix_nano, executable, address, host, "
                            "protocol, action, port, uid, executable_key");
    if (includeNotes) {
        query += ", note";
    }
    query += " FROM activity ORDER BY position LIMIT ?";
    const auto statement = prepare(database_, query.constData());
    if (!statement || sqlite3_bind_int(statement.get(), 1, activityLimit + 1) != SQLITE_OK) {
        return QStringLiteral("Could not read the saved activity snapshot.");
    }
    std::vector<ActivityRow> snapshot;
    int result;
    while ((result = sqlite3_step(statement.get())) == SQLITE_ROW) {
        ActivityRow row {};
        if (snapshot.size() >= activityLimit ||
            !readRow(statement.get(), row, static_cast<int>(snapshot.size()), includeNotes)) {
            return QStringLiteral("The saved activity snapshot contains invalid data.");
        }
        snapshot.push_back(std::move(row));
    }
    if (result != SQLITE_DONE) {
        return QStringLiteral("Could not read the complete saved activity snapshot.");
    }
    if (!safeSidecars(directory_)) {
        return QStringLiteral("Could not finish recovering the saved activity journal. The files were left in place.");
    }
    rows = std::move(snapshot);
    cleanup.dismiss();
    return {};
}

QString ActivityHistoryStore::enable()
{
    if (isOpen()) {
        return QStringLiteral("Saved activity is already enabled.");
    }
    const auto error = openDirectory(true);
    if (!error.isEmpty()) {
        return error;
    }
    auto cleanup = qScopeGuard([this] { close(); });
    if (!safeSidecars(directory_)) {
        return QStringLiteral("An unexpected SQLite sidecar prevents enabling saved activity.");
    }
    constexpr int createFlags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC;
    const int file = openat(directory_, databaseName, createFlags, 0600);
    if (file < 0) {
        return QStringLiteral("Could not create a new saved activity file. Existing entries were preserved.");
    }
    const auto closeFile = qScopeGuard([file] { ::close(file); });
    struct stat info {};
    if (fchmod(file, 0600) != 0 || fstat(file, &info) != 0 || !isPrivateDatabase(info)) {
        return QStringLiteral("Could not verify the new saved activity file. It may remain on disk.");
    }
    device_ = info.st_dev;
    inode_ = info.st_ino;
    const auto openError = openDatabase(true);
    if (!openError.isEmpty()) {
        closeDatabase();
        if (!isDatabaseFile() || !safeSidecars(directory_) || unlinkat(directory_, databaseName, 0) != 0) {
            return openError + QStringLiteral(" An incomplete saved activity file may remain on disk.");
        }
        return openError;
    }
    cleanup.dismiss();
    return {};
}

QString ActivityHistoryStore::save(const std::vector<ActivityRow>& rows)
{
    if (!isOpen() || !isDatabaseFile() || !safeSidecars(directory_)) {
        return QStringLiteral("The saved activity file is unavailable or conflicts with another file.");
    }
    const auto count = std::min(rows.size(), static_cast<size_t>(activityLimit));
    const auto end = rows.begin() + static_cast<std::ptrdiff_t>(count);
    if (!std::all_of(rows.begin(), end, validRow)) {
        return QStringLiteral("An activity row contains invalid or oversized saved activity data.");
    }
    const bool upgrade = schemaVersion_ == baseSchemaVersion &&
                         std::any_of(rows.begin(), end, [](const auto& row) { return !row.note.empty(); });
    const bool includeNotes = upgrade || schemaVersion_ == noteSchemaVersion;
    if (!execute(database_, "BEGIN IMMEDIATE")) {
        return QStringLiteral("Could not begin saving the activity snapshot.");
    }
    auto rollback = qScopeGuard([this] { execute(database_, "ROLLBACK"); });
    if (upgrade) {
        const auto addColumn = QByteArray("ALTER TABLE activity ADD COLUMN ") + noteColumn;
        const auto versionSetting = QByteArray("PRAGMA user_version=") + QByteArray::number(noteSchemaVersion);
        if (!execute(database_, addColumn.constData()) || !execute(database_, versionSetting.constData()) ||
            !hasExpectedSchema(database_, noteSchemaVersion)) {
            return QStringLiteral("Could not add notes to the saved activity database.");
        }
    }
    const auto statement = prepare(database_, includeNotes
        ? "INSERT INTO activity VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        : "INSERT INTO activity VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    if (!statement || !execute(database_, "DELETE FROM activity")) {
        return QStringLiteral("Could not replace the saved activity snapshot.");
    }
    for (size_t position = 0; position < count; ++position) {
        if (!bindRow(statement.get(), static_cast<int>(position), rows[position], includeNotes) ||
            sqlite3_step(statement.get()) != SQLITE_DONE || sqlite3_reset(statement.get()) != SQLITE_OK) {
            return QStringLiteral("Could not write an activity row to the saved snapshot.");
        }
    }
    if (!execute(database_, "COMMIT")) {
        return QStringLiteral("Could not commit the saved activity snapshot.");
    }
    rollback.dismiss();
    if (upgrade) {
        schemaVersion_ = noteSchemaVersion;
    }
    return {};
}

QString ActivityHistoryStore::disable()
{
    if (!isOpen()) {
        std::vector<ActivityRow> unused;
        const auto error = restore(unused);
        if (!error.isEmpty() || !isOpen()) {
            return error;
        }
    }
    if (!isDatabaseFile()) {
        close();
        return QStringLiteral("Could not verify the saved activity file for removal. No files were removed. Saving has stopped.");
    }
    if (!safeSidecars(directory_)) {
        return QStringLiteral("Could not verify the saved activity file for removal. No files were removed.");
    }
    closeDatabase();
    if (isDatabaseFile() && safeSidecars(directory_) && unlinkat(directory_, databaseName, 0) == 0) {
        int synced;
        do {
            synced = fsync(directory_);
        } while (synced < 0 && errno == EINTR);
        close();
        return synced == 0 ? QString()
            : QStringLiteral("Could not flush the saved activity removal. The file may return after a reboot.");
    }
    if (!isDatabaseFile() || !safeSidecars(directory_) || !openDatabase(false).isEmpty()) {
        close();
        return QStringLiteral("Could not remove saved activity. The file may remain and saving has stopped.");
    }
    return QStringLiteral("Could not remove the saved activity file. Saved activity remains enabled.");
}
