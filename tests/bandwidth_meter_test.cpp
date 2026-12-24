#include "bandwidth_meter.h"

#include <QApplication>
#include <QEventLoop>
#include <QPixmap>

#include <stdexcept>

namespace {

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

QByteArray device(const QByteArray& name, quint64 rx, quint64 tx)
{
    return "  " + name + ":  " + QByteArray::number(rx) + "  0 0 0 0 0 0 0   " +
           QByteArray::number(tx) + " 0 0 0 0 0 0 0\n";
}

void exerciseCounters()
{
    BandwidthHistory history;
    const auto check = [&](double rx, double tx) {
        require(!history.samples().empty() && history.samples().back().receivedPerSecond == rx &&
                    history.samples().back().sentPerSecond == tx, "Unexpected transfer rate");
    };
    const quint64 base = 1ULL << 56;
    history.record("Inter-| Receive | Transmit\n" + device("lo", 0, 0) +
                       device("eth0", base, base) + device("vpn:1", 80, 90), 0);
    require(history.available() && history.samples().empty(), "The first reading is only a baseline");
    history.record(device("eth0", base + 1, base + 2) + device("vpn:1", 84, 98) +
                       device("lo", base, base) + device("wifi", base, base), 2500);
    check(2, 4);
    history.record(device("eth0", 5, 6) + device("wifi", base + 10, base + 20), 3000);
    check(20, 40);
    history.record(device("eth0", 15, 26) + device("vpn:1", base, base), 4000);
    check(10, 20);
    history.record(device("lo", 100, 100), 5000);
    check(0, 0);
    history.record("eth0: 12\nmalformed: x 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n", 6000);
    require(!history.available() && history.samples().empty(), "Bad input retained stale traffic");
    history.record(device("eth0", 1, 2), 7000);
    history.record(device("eth0", 5, 6), 7000);
    require(history.samples().empty(), "A zero interval produced a rate");
    for (int i = 1; i <= 70; ++i) {
        history.record(device("eth0", 5 + i, 6 + i), 7000 + i * 1200);
    }
    require(history.samples().size() == 51 &&
                history.samples().back().timeMs - history.samples().front().timeMs == 60'000,
            "The chart must cover the last minute of elapsed time");
    history.record(device("eth0", base, base), 200'000);
    require(history.samples().empty(), "A long sampling gap should start a fresh baseline");
}

} // namespace

int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    exerciseCounters();
    BandwidthMeter meter(nullptr);
    auto* timer = meter.findChild<QTimer*>();
    require(timer && !timer->isActive(), "A hidden meter started polling");
    meter.resize(400, meter.height());
    meter.show();
    require(timer->isActive() && meter.toolTip().contains("counted twice") &&
                !meter.accessibleDescription().isEmpty(), "Missing meter context or initial status");
    QEventLoop loop;
    QObject::connect(timer, &QTimer::timeout, &loop, &QEventLoop::quit);
    loop.exec();
    require(meter.accessibleDescription().contains("Unavailable") ||
                (meter.accessibleDescription().contains("Download") && meter.accessibleDescription().contains("Upload")),
            "Sampling did not show rates or an unavailable status");
    require(!meter.grab().isNull(), "Could not render the traffic chart");
    meter.hide();
    require(!timer->isActive(), "A hidden meter kept polling");
}
