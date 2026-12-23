#pragma once

#include <QString>
#include <QStringView>

#include <algorithm>
#include <array>
#include <optional>
#include <arpa/inet.h>

struct IpLiteral {
    std::array<unsigned char, 16> bytes {};
    int family = AF_INET;
};

inline std::optional<IpLiteral> parseIpLiteral(QStringView input)
{
    if (input.isEmpty() || input.size() >= INET6_ADDRSTRLEN || input.contains(QChar::Null)) {
        return std::nullopt;
    }
    const auto text = input.toLatin1();
    IpLiteral address;
    if (inet_pton(AF_INET, text.constData(), address.bytes.data()) == 1) {
        return address;
    }
    address.family = AF_INET6;
    if (inet_pton(AF_INET6, text.constData(), address.bytes.data()) == 1) {
        return address;
    }
    return std::nullopt;
}

inline QString formatIpLiteral(const IpLiteral& address, bool preserveMapped = false)
{
    const auto* bytes = address.bytes.data();
    const bool mapped = address.family == AF_INET6 && bytes[10] == 255 && bytes[11] == 255 &&
        std::all_of(bytes, bytes + 10, [](unsigned char byte) { return byte == 0; });
    const bool useIpv4 = mapped && !preserveMapped;
    char output[INET6_ADDRSTRLEN];
    const auto* result = inet_ntop(useIpv4 ? AF_INET : address.family, bytes + (useIpv4 ? 12 : 0),
                                   output, sizeof output);
    auto text = QString::fromLatin1(result);
    // Stock OpenSnitch uses Go's hexadecimal spelling for IPv4-compatible addresses.
    if (address.family == AF_INET6 && !mapped && text.contains('.')) {
        const unsigned high = (bytes[12] << 8) | bytes[13];
        const unsigned low = (bytes[14] << 8) | bytes[15];
        text = QStringLiteral("::");
        if (high != 0) {
            text += QString::number(high, 16) + ':';
        }
        text += QString::number(low, 16);
    }
    return text;
}
