#include "activity_export_file.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QTemporaryDir>

#include <cstdio>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace {

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

QByteArray readExport(const QString& path)
{
    QFile file(path);
    require(file.open(QIODevice::ReadOnly), "Could not open the exported file");
    return file.readAll();
}

void exercise()
{
    const QTemporaryDir directory;
    require(directory.isValid(), "Could not create an export test directory");

    const auto path = directory.filePath("activity.json");
    const QByteArray json = R"({"executable":"/usr/bin/example","port":443})" "\n";
    const auto error = writeActivityExport(path, json);
    if (!error.isEmpty()) {
        throw std::runtime_error(error.toStdString());
    }
    require(readExport(path) == json, "The exported file differs from the original bytes");

    struct stat metadata {};
    require(lstat(QFile::encodeName(path).constData(), &metadata) == 0 && S_ISREG(metadata.st_mode) &&
                metadata.st_uid == geteuid() && (metadata.st_mode & 0777) == 0600,
            "The exported file is not a private regular file owned by the current user");

    require(!writeActivityExport(path, "{}\n").isEmpty() && readExport(path) == json,
            "Export replaced an existing file");

    const auto danglingTarget = directory.filePath("absent.json");
    const auto linkPath = directory.filePath("link.json");
    require(symlink(QFile::encodeName(danglingTarget).constData(), QFile::encodeName(linkPath).constData()) == 0,
            "Could not create the symlink fixture");
    require(!writeActivityExport(linkPath, json).isEmpty() && QFileInfo(linkPath).isSymLink() &&
                QFileInfo(linkPath).symLinkTarget() == danglingTarget && !QFileInfo::exists(danglingTarget),
            "Export replaced a symlink or wrote through it");

    const auto directoryPath = directory.filePath("target.json");
    require(QDir().mkdir(directoryPath), "Could not create the directory fixture");
    require(!writeActivityExport(directoryPath, json).isEmpty() && QFileInfo(directoryPath).isDir(),
            "Export replaced an existing directory");

    const auto missingParent = directory.filePath("missing");
    require(!writeActivityExport(missingParent + "/activity.json", json).isEmpty() &&
                !QFileInfo::exists(missingParent), "Export succeeded without an existing parent directory");
    require(QDir(directory.path()).entryList(QDir::AllEntries | QDir::Hidden | QDir::System |
                                                QDir::NoDotAndDotDot).size() == 3,
            "An export attempt left a temporary file behind");
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);
    try {
        exercise();
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
    return 0;
}
