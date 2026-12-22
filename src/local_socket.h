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

class LocalSocket {
public:
    explicit LocalSocket(const std::filesystem::path& runtimeDirectory);
    ~LocalSocket();
    LocalSocket(const LocalSocket&) = delete;
    LocalSocket& operator=(const LocalSocket&) = delete;

    int fd() const;
    FileDescriptor acceptDaemon() const;

private:
    void removeOwnedSocket() const;

    FileDescriptor directory_;
    FileDescriptor listener_;
    dev_t device_ {};
    ino_t inode_ {};
};
