#pragma once

#include <algorithm>
#include <string_view>

enum class RuleScope { ExactConnection, ReportedHost, AnyDestination, ProtocolPort, Application };

inline bool validReportedHost(std::string_view host)
{
    if (host.size() > 253 || host.empty() || host.back() == '.') {
        return false;
    }
    const auto letter = [](char character) {
        return (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z');
    };
    const auto alphanumeric = [&](char character) {
        return letter(character) || (character >= '0' && character <= '9');
    };
    while (true) {
        const auto dot = host.find('.');
        const auto label = host.substr(0, dot);
        if (label.empty() || label.size() > 63 || !alphanumeric(label.front()) || !alphanumeric(label.back()) ||
            !std::ranges::all_of(label, [&](char character) { return alphanumeric(character) || character == '-'; })) {
            return false;
        }
        if (dot == std::string_view::npos) {
            return std::ranges::any_of(label, letter);
        }
        host.remove_prefix(dot + 1);
    }
}
