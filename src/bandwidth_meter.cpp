#include "bandwidth_meter.h"

#include <QFile>
#include <QPainter>
#include <QPainterPath>

#include <algorithm>

namespace {

QString rate(double bytes)
{
    for (const auto* unit : {"B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s"}) {
        if (bytes < 1024) {
            return QString::number(bytes, 'f', bytes < 100 && bytes > 0 ? 1 : 0) + " " + unit;
        }
        bytes /= 1024;
    }
    return QString::number(bytes, 'g', 3) + " PiB/s";
}

} // namespace

void BandwidthHistory::record(const QByteArray& netDev, qint64 timeMs)
{
    QHash<QByteArray, Counters> current;
    bool readable = false;
    for (const auto& line : netDev.split('\n')) {
        const auto colon = line.lastIndexOf(':');
        if (colon < 1) {
            continue;
        }
        const auto name = line.left(colon).trimmed();
        const auto fields = line.mid(colon + 1).simplified().split(' ');
        if (name.isEmpty() || fields.size() < 16) {
            continue;
        }
        bool rxOk, txOk;
        const auto received = fields[0].toULongLong(&rxOk);
        const auto sent = fields[8].toULongLong(&txOk);
        if (rxOk && txOk) {
            readable = true;
            if (name != "lo") {
                current.insert(name, {received, sent});
            }
        }
    }
    // Subtract per interface before summing so a new or reset device cannot cause a spike.
    if (readable && available() && timeMs > lastMs_ && timeMs - lastMs_ <= windowMs) {
        double received = 0;
        double sent = 0;
        for (auto it = current.cbegin(); it != current.cend(); ++it) {
            const auto prior = previous_.constFind(it.key());
            if (prior != previous_.cend()) {
                if (it->received >= prior->received) {
                    received += it->received - prior->received;
                }
                if (it->sent >= prior->sent) {
                    sent += it->sent - prior->sent;
                }
            }
        }
        const double seconds = (timeMs - lastMs_) / 1000.0;
        samples_.push_back({timeMs, received / seconds, sent / seconds});
        while (timeMs - samples_.front().timeMs > windowMs) {
            samples_.pop_front();
        }
    } else {
        samples_.clear();
    }
    previous_ = std::move(current);
    lastMs_ = readable ? timeMs : -1;
}

BandwidthMeter::BandwidthMeter(QWidget* parent) : QWidget(parent), timer_(this)
{
    setObjectName("bandwidthMeter");
    setAccessibleName("System network traffic over the last 60 seconds");
    setToolTip("System-wide receive and transmit rates from /proc/net/dev, excluding loopback. "
               "Traffic through virtual interfaces such as VPNs may be counted twice.");
    setFixedHeight(std::max(78, fontMetrics().height() * 3 + 12));
    timer_.setInterval(1000);
    connect(&timer_, &QTimer::timeout, this, &BandwidthMeter::sample);
}

void BandwidthMeter::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    history_ = {};
    clock_.start();
    sample();
    timer_.start();
}

void BandwidthMeter::hideEvent(QHideEvent* event)
{
    timer_.stop();
    QWidget::hideEvent(event);
}

void BandwidthMeter::sample()
{
    QFile file("/proc/net/dev");
    history_.record(file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray(), clock_.elapsed());
    if (history_.samples().empty()) {
        down_ = history_.available() ? "Measuring..." : "Unavailable";
        up_.clear();
    } else {
        const auto& latest = history_.samples().back();
        down_ = "Download  " + rate(latest.receivedPerSecond);
        up_ = "Upload  " + rate(latest.sentPerSecond);
    }
    setAccessibleDescription(down_ + " " + up_);
    update();
}

void BandwidthMeter::paintEvent(QPaintEvent*)
{
    QPainter painter(this);
    const auto colors = palette();
    const bool dark = colors.base().color().lightness() < 128;
    const QColor download(dark ? "#86bcff" : "#254cb1");
    const QColor upload(dark ? "#6cddc1" : "#006956");
    const int row = (height() - 6) / 3;
    const int left = fontMetrics().horizontalAdvance("Download  1024 MiB/s") + 24;
    const auto label = [&](int index, const QColor& pen, const QString& text) {
        painter.setPen(pen);
        painter.drawText(QRect(8, 3 + row * index, left - 12, row), Qt::AlignVCenter, text);
    };
    label(0, colors.windowText().color(), "System traffic (60 s)");
    label(1, download, down_);
    label(2, upload, up_);

    const QRectF plot(left, 6, width() - left - 6, height() - 12);
    if (plot.isEmpty()) {
        return;
    }
    const double center = plot.center().y();
    painter.setPen(colors.mid().color());
    painter.drawLine(QPointF(plot.left(), center), QPointF(plot.right(), center));
    const auto& samples = history_.samples();
    if (samples.empty()) {
        return;
    }
    double peak = 1;
    for (const auto& s : samples) {
        peak = std::max({peak, s.receivedPerSecond, s.sentPerSecond});
    }
    painter.setRenderHint(QPainter::Antialiasing);
    const auto draw = [&](QColor color, auto field, int direction) {
        QPainterPath line;
        for (const auto& s : samples) {
            const auto age = samples.back().timeMs - s.timeMs;
            const auto x = plot.right() - plot.width() * age / BandwidthHistory::windowMs;
            const auto y = center + direction * plot.height() * 0.48 * (s.*field) / peak;
            if (&s == &samples.front()) {
                line.moveTo(x, y);
            } else {
                line.lineTo(x, y);
            }
        }
        painter.strokePath(line, QPen(color, 2));
        painter.setPen(Qt::NoPen);
        painter.setBrush(color);
        painter.drawEllipse(line.currentPosition(), 2.5, 2.5);
        line.lineTo(plot.right(), center);
        line.lineTo(line.elementAt(0).x, center);
        color.setAlpha(38);
        painter.fillPath(line, color);
    };
    draw(download, &BandwidthHistory::Sample::receivedPerSecond, -1);
    draw(upload, &BandwidthHistory::Sample::sentPerSecond, 1);
}
