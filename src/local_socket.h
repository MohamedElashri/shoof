#pragma once

#include <filesystem>
#include <sys/types.h>

class FileDescriptor {
public:
    explicit FileDescriptor(int fd = -1);
    ~FileDescriptor();
    FileDescriptor(FileDescriptor&& other) noexcept;
    FileDescriptor& operator=(FileDescriptor&& other) noexcept;

    int get() const;
    int release();
    explicit operator bool() const;

private:
    int fd_;
};

struct DaemonPeer {
    FileDescriptor socket;
    pid_t pid = 0;
    bool versionVerified = false;
};

bool daemonVersionIsVerified(pid_t pid);

class LocalSocket {
public:
    explicit LocalSocket(const std::filesystem::path& runtimeDirectory);
    ~LocalSocket();
    LocalSocket(const LocalSocket&) = delete;
    LocalSocket& operator=(const LocalSocket&) = delete;

    int fd() const;
    DaemonPeer acceptDaemon() const;

private:
    void removeOwnedSocket() const;

    FileDescriptor directory_;
    FileDescriptor listener_;
    dev_t device_ {};
    ino_t inode_ {};
};
