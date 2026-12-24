#include "bandwidth_meter.h"

#include <QFile>
#include <QFontMetrics>
#include <QPainter>
#include <QPainterPath>

#include <algorithm>
#include <cmath>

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
    setMinimumHeight(190);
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
        down_ = rate(latest.receivedPerSecond);
        up_ = rate(latest.sentPerSecond);
    }
    setAccessibleDescription(up_.isEmpty() ? down_ : QString("Download %1. Upload %2.").arg(down_, up_));
    update();
}

void BandwidthMeter::paintEvent(QPaintEvent*)
{
    QPainter painter(this);
    const auto colors = palette();
    painter.fillRect(rect(), colors.base());
    const bool dark = colors.base().color().lightness() < 128;
    const QColor download(dark ? "#86bcff" : "#254cb1");
    const QColor upload(dark ? "#6cddc1" : "#006956");
    const auto& samples = history_.samples();
    double peak = 1024;
    for (const auto& s : samples) {
        peak = std::max({peak, s.receivedPerSecond, s.sentPerSecond});
    }
    peak = std::exp2(std::ceil(std::log2(peak)));
    constexpr qint64 timeStep = 10'000;
    const auto window = samples.empty() ? timeStep : std::clamp(
        (samples.back().timeMs - samples.front().timeMs + timeStep - 1) / timeStep * timeStep,
        timeStep, static_cast<qint64>(BandwidthHistory::windowMs));

    constexpr int margin = 18;
    const auto normalFont = painter.font();
    const auto metrics = painter.fontMetrics();
    const int row = metrics.height();
    auto valueFont = normalFont;
    valueFont.setBold(true);
    valueFont.setPointSizeF(std::max(14.0, normalFont.pointSizeF() * 1.35));
    const int valueRow = QFontMetrics(valueFont).height();
    const int rateWidth = std::max(metrics.horizontalAdvance(rate(peak)), metrics.horizontalAdvance(rate(peak / 2)));
    const int left = rateWidth + margin + 10;
    const int top = row + valueRow + margin * 2;
    const QRectF plot(left, top, width() - left - margin, height() - top - row - margin);
    if (plot.isEmpty()) return;

    const int columnWidth = width() / 2 - margin * 2;
    const auto measure = [&](int x, const QString& label, const QString& value, const QColor& color) {
        painter.setFont(normalFont);
        painter.setPen(color);
        painter.drawText(QRect(x, margin, columnWidth, row), Qt::AlignVCenter, label);
        painter.setFont(valueFont);
        painter.setPen(colors.text().color());
        painter.drawText(QRect(x, margin + row, columnWidth, valueRow), Qt::AlignVCenter, value);
    };
    measure(margin, "Download", up_.isEmpty() ? "-" : down_, download);
    measure(width() / 2 + margin, "Upload", up_.isEmpty() ? "-" : up_, upload);
    painter.setFont(normalFont);

    for (const double level : {0.0, 0.5, 1.0}) {
        const auto y = plot.bottom() - level * plot.height();
        painter.setPen(colors.mid().color());
        painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y));
        painter.setPen(colors.text().color());
        painter.drawText(QRectF(0, y - row / 2.0, left - 8, row), Qt::AlignRight | Qt::AlignVCenter,
                         rate(peak * level));
    }
    const QRectF timeLabels(plot.left(), plot.bottom() + 6, plot.width(), row);
    painter.drawText(timeLabels, Qt::AlignLeft, QString("%1 s ago").arg(window / 1000));
    painter.drawText(timeLabels, Qt::AlignRight, "Now");
    if (samples.empty()) {
        painter.drawText(plot, Qt::AlignCenter, down_);
        return;
    }

    painter.setRenderHint(QPainter::Antialiasing);
    const auto draw = [&](const QColor& color, auto field) {
        QPainterPath line;
        for (const auto& s : samples) {
            const auto age = samples.back().timeMs - s.timeMs;
            const auto x = plot.right() - plot.width() * age / window;
            const auto y = plot.bottom() - plot.height() * (s.*field) / peak;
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
    };
    draw(download, &BandwidthHistory::Sample::receivedPerSecond);
    draw(upload, &BandwidthHistory::Sample::sentPerSecond);
}
