#include "local_socket.h"

#include <array>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace {

constexpr char socketName[] = "osui.sock";
constexpr char daemonIdentityName[] = "shoof-daemon-identity";
constexpr char daemonVerificationPath[] =
    "/etc/systemd/system/opensnitch.service.d/90-shoof-verify-daemon.conf";

std::string readProcFile(const std::string& path)
{
    std::ifstream file(path);
    std::array<char, 4096> buffer {};
    file.read(buffer.data(), buffer.size());
    if (!file.eof() || file.bad()) {
        return {};
    }
    return std::string(buffer.data(), file.gcount());
}

std::string processStartTime(pid_t pid)
{
    const auto stat = readProcFile("/proc/" + std::to_string(pid) + "/stat");
    // The executable name may contain spaces and closing parentheses.
    const auto end = stat.rfind(") ");
    if (end == std::string::npos) {
        return {};
    }
    std::istringstream fields(stat.substr(end + 2));
    std::string start;
    for (int field = 3; field <= 22; ++field) {
        if (!(fields >> start)) {
            return {};
        }
    }
    std::uint64_t ticks = 0;
    const auto parsed = std::from_chars(start.data(), start.data() + start.size(), ticks);
    return parsed.ec == std::errc {} && parsed.ptr == start.data() + start.size() && ticks != 0
        ? std::to_string(ticks) : std::string();
}

std::string readTrustedProof(const FileDescriptor& proof)
{
    struct stat status {};
    std::array<char, 129> buffer {};
    if (!proof || fstat(proof.get(), &status) != 0 || !S_ISREG(status.st_mode) || status.st_uid != 0 ||
        (status.st_mode & 0022) || status.st_nlink != 1 || status.st_size <= 0 ||
        status.st_size >= static_cast<off_t>(buffer.size())) {
        return {};
    }
    const auto size = read(proof.get(), buffer.data(), buffer.size());
    if (size != status.st_size) {
        return {};
    }
    return std::string(buffer.data(), size);
}

std::optional<DaemonVersion> installedDaemonVersion(pid_t pid)
{
    FileDescriptor directory(open("/run", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    struct stat status {};
    if (!directory || fstat(directory.get(), &status) != 0 || status.st_uid != 0 || (status.st_mode & 0022)) {
        return std::nullopt;
    }
    const auto proof = readTrustedProof(FileDescriptor(openat(directory.get(), daemonIdentityName,
                                                             O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)));
    if (proof.empty()) {
        return std::nullopt;
    }
    const auto start = processStartTime(pid);
    const auto bootId = readProcFile("/proc/sys/kernel/random/boot_id");
    if (start.empty() || bootId.size() != 37 || bootId.back() != '\n') {
        return std::nullopt;
    }
    const auto suffix = " " + std::to_string(geteuid()) + " " +
        std::to_string(pid) + " " + start + " " + bootId;
    for (const auto version : {DaemonVersion::Upstream18, DaemonVersion::Upstream17, DaemonVersion::Ubuntu15}) {
        if (proof == wireVersion(version) + suffix) {
            return version;
        }
    }
    return std::nullopt;
}

[[noreturn]] void fail(const char* operation)
{
    throw std::system_error(errno, std::generic_category(), operation);
}

struct stat directoryInfo(int fd)
{
    struct stat info {};
    if (fstat(fd, &info) == -1) {
        fail("Inspecting runtime directory");
    }
    return info;
}

FileDescriptor openRuntimeDirectory(const std::filesystem::path& path)
{
    if (!path.is_absolute() || path == "/" || path != path.lexically_normal()) {
        throw std::runtime_error("XDG_RUNTIME_DIR must be an absolute, normalized path");
    }

    FileDescriptor directory(open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (!directory) {
        fail("Opening root directory");
    }
    for (const auto& component : path.relative_path()) {
        directory = FileDescriptor(openat(directory.get(), component.c_str(),
                                          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (!directory) {
            fail("Opening XDG_RUNTIME_DIR without following symlinks");
        }
        const auto info = directoryInfo(directory.get());
        const bool sharedSticky = info.st_uid == 0 && (info.st_mode & S_ISVTX);
        if ((info.st_uid != 0 && info.st_uid != geteuid()) ||
            ((info.st_mode & 0022) && !sharedSticky)) {
            throw std::runtime_error("An ancestor of XDG_RUNTIME_DIR is not trusted");
        }
    }

    const auto info = directoryInfo(directory.get());
    if (info.st_uid != geteuid() || (info.st_mode & 0777) != 0700) {
        throw std::runtime_error("XDG_RUNTIME_DIR must be owned by this user with mode 0700");
    }
    return directory;
}

} // namespace

FileDescriptor::FileDescriptor(int fd) : fd_(fd) {}
FileDescriptor::~FileDescriptor()
{
    if (fd_ >= 0) {
        close(fd_);
    }
}

FileDescriptor::FileDescriptor(FileDescriptor&& other) noexcept : fd_(other.release()) {}
FileDescriptor& FileDescriptor::operator=(FileDescriptor&& other) noexcept
{
    std::swap(fd_, other.fd_);
    return *this;
}

int FileDescriptor::get() const { return fd_; }
int FileDescriptor::release() { return std::exchange(fd_, -1); }
FileDescriptor::operator bool() const { return fd_ >= 0; }

LocalSocket::LocalSocket(const std::filesystem::path& runtimeDirectory)
{
    auto runtime = openRuntimeDirectory(runtimeDirectory);
    if (mkdirat(runtime.get(), "shoof", 0700) == -1 && errno != EEXIST) {
        fail("Creating shoof runtime directory");
    }
    directory_ = FileDescriptor(openat(runtime.get(), "shoof",
                                       O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!directory_) {
        fail("Opening shoof runtime directory");
    }
    const auto info = directoryInfo(directory_.get());
    if (info.st_uid != geteuid() || (info.st_mode & 0777) != 0700) {
        throw std::runtime_error("The shoof runtime directory must be private");
    }
    if (flock(directory_.get(), LOCK_EX | LOCK_NB) == -1) {
        fail("Locking the shoof runtime directory");
    }

    const auto path = (runtimeDirectory / "shoof" / socketName).string();
    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    if (path.size() >= sizeof(address.sun_path)) {
        throw std::runtime_error("The shoof socket path is too long");
    }
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    listener_ = FileDescriptor(socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (!listener_) {
        fail("Creating the Unix listener");
    }
    if (bind(listener_.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == -1) {
        fail("Binding the Unix listener (existing entries are preserved)");
    }
    struct stat bound {};
    if (fstatat(directory_.get(), socketName, &bound, AT_SYMLINK_NOFOLLOW) == -1) {
        fail("Inspecting the listening socket");
    }
    if (!S_ISSOCK(bound.st_mode) || bound.st_uid != geteuid() || (bound.st_mode & 0777) != 0700) {
        throw std::runtime_error("The Unix listener must be private");
    }
    device_ = bound.st_dev;
    inode_ = bound.st_ino;
    if (listen(listener_.get(), 8) == -1) {
        const int error = errno;
        removeOwnedSocket();
        errno = error;
        fail("Listening on the Unix socket");
    }
}

LocalSocket::~LocalSocket()
{
    removeOwnedSocket();
}

void LocalSocket::removeOwnedSocket() const
{
    struct stat entry {};
    if (fstatat(directory_.get(), socketName, &entry, AT_SYMLINK_NOFOLLOW) == 0 &&
        S_ISSOCK(entry.st_mode) && entry.st_dev == device_ && entry.st_ino == inode_) {
        unlinkat(directory_.get(), socketName, 0);
    }
}

int LocalSocket::fd() const { return listener_.get(); }

std::optional<DaemonVersion> verifiedDaemonVersion(pid_t pid)
{
    return pid > 0 ? installedDaemonVersion(pid) : std::nullopt;
}

bool managedDaemonVerificationConfigured()
{
    const auto config = readTrustedProof(FileDescriptor(open(daemonVerificationPath,
                                                             O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)));
    return config == "[Service]\nExecStartPost=-/usr/libexec/shoof-verify-daemon ${MAINPID} " +
                         std::to_string(geteuid()) + "\n";
}

DaemonPeer LocalSocket::acceptDaemon() const
{
    FileDescriptor peer(accept4(listener_.get(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC));
    if (!peer) {
        return {std::move(peer)};
    }

    ucred credentials {};
    socklen_t size = sizeof(credentials);
    if (getsockopt(peer.get(), SOL_SOCKET, SO_PEERCRED, &credentials, &size) == -1 ||
        size != sizeof(credentials) || credentials.uid != 0 || credentials.pid <= 0) {
        return {FileDescriptor()};
    }
    return {std::move(peer), credentials.pid, verifiedDaemonVersion(credentials.pid)};
}
