#include "activity_export_file.h"

#include <QFile>
#include <QScopeGuard>

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

QString fileError(const QString& operation, int error)
{
    return QStringLiteral("%1 (%2)").arg(operation, QString::fromLocal8Bit(std::strerror(error)));
}

} // namespace

QString writePrivateExport(const QString& path, const QByteArray& contents)
{
    const auto separator = path.lastIndexOf('/');
    const auto name = path.mid(separator + 1);
    if (!path.startsWith('/') || path.contains(QChar::Null) ||
        name.isEmpty() || name == "." || name == "..") {
        return QStringLiteral("Choose an absolute path for the export file.");
    }

    const auto parent = QFile::encodeName(path.left(separator + 1));
    const int directory = open(parent.constData(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (directory < 0) {
        return fileError(QStringLiteral("Could not open the export directory."), errno);
    }
    const auto closeDirectory = qScopeGuard([directory] { close(directory); });

    // Keep the staging file unnamed, even when the export directory is shared.
    const int temporary = openat(directory, ".", O_TMPFILE | O_WRONLY | O_CLOEXEC, 0600);
    if (temporary < 0) {
        if (errno == EOPNOTSUPP) {
            return QStringLiteral("This location does not support private exports. Choose another directory.");
        }
        return fileError(QStringLiteral("Could not stage a private file in the export directory."), errno);
    }
    const auto closeTemporary = qScopeGuard([temporary] { close(temporary); });

    struct stat status {};
    if (fchmod(temporary, 0600) != 0 || fstat(temporary, &status) != 0 ||
        !S_ISREG(status.st_mode) || status.st_uid != geteuid() || (status.st_mode & 0777) != 0600) {
        return QStringLiteral("Could not verify the export file's ownership and permissions.");
    }

    QFile file;
    if (!file.open(temporary, QIODevice::WriteOnly, QFileDevice::DontCloseHandle) ||
        file.write(contents) != contents.size() || !file.flush()) {
        return QStringLiteral("Could not write the export. %1").arg(file.errorString());
    }

    int synced;
    do {
        synced = fsync(temporary);
    } while (synced < 0 && errno == EINTR);
    if (synced < 0) {
        return fileError(QStringLiteral("Could not flush the activity export."), errno);
    }

    // Link the open inode without requiring capabilities.
    const auto descriptor = QByteArray("/proc/self/fd/") + QByteArray::number(temporary);
    const auto destination = QFile::encodeName(name);
    if (linkat(AT_FDCWD, descriptor.constData(), directory, destination.constData(), AT_SYMLINK_FOLLOW) != 0) {
        if (errno == EEXIST) {
            return QStringLiteral("An entry already exists at that path. Choose a new file name.");
        }
        return fileError(QStringLiteral("Could not publish the activity export."), errno);
    }
    return {};
}
