#include "country_map.h"
#include "ip_literal.h"

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLocale>
#include <QMouseEvent>
#include <QPainter>
#include <QToolTip>

#include <algorithm>
#include <cmath>
#include <cstring>

namespace {
QByteArray load(const QString& name)
{
    QFile file(":/geography/" + name + ".dat");
    return file.open(QIODevice::ReadOnly) ? qUncompress(file.readAll()) : QByteArray();
}
}

QString countryCode(const QString& address)
{
    auto ip = parseIpLiteral(address);
    if (!ip) {
        return {};
    }
    const auto* bytes = ip->bytes.data();
    bool v4 = ip->family == AF_INET;
    if (!v4 && std::all_of(bytes, bytes + 10, [](auto b) { return b == 0; }) &&
        bytes[10] == 255 && bytes[11] == 255) {
        v4 = true;
        bytes += 12;
    }
    // Some reserved ranges are assigned a country in the source database.
    if (v4) {
        const auto a = bytes[0], b = bytes[1], c = bytes[2];
        if (a == 0 || a == 10 || a == 127 || a >= 224 || (a == 169 && b == 254) ||
            (a == 172 && b >= 16 && b <= 31) || (a == 100 && b >= 64 && b < 128) ||
            (a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)))) ||
            (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) ||
            (a == 203 && b == 0 && c == 113)) {
            return {};
        }
    } else if ((bytes[0] & 0xe0) != 0x20 ||
               // IANA documentation prefixes (2001:db8::/32, 3fff::/20) and benchmarking (2001:2::/48).
               (bytes[0] == 0x3f && bytes[1] == 0xff && (bytes[2] & 0xf0) == 0) ||
               (bytes[0] == 0x20 && bytes[1] == 1 &&
                ((bytes[2] == 0x0d && bytes[3] == 0xb8) ||
                 (bytes[2] == 0 && bytes[3] == 2 && bytes[4] == 0 && bytes[5] == 0)))) {
        return {};
    }
    static const auto ipv4 = load("ipv4");
    static const auto ipv6 = load("ipv6");
    const QByteArrayView data(v4 ? ipv4 : ipv6);
    const int width = v4 ? 4 : 16;
    const int stride = width + 2;
    if (data.isEmpty() || data.size() % stride != 0) return {};
    // Ranges are contiguous. Find the last start no greater than the address.
    qsizetype low = 0, high = data.size() / stride;
    while (low < high) {
        const auto mid = low + (high - low) / 2;
        if (std::memcmp(data.data() + mid * stride, bytes, width) <= 0) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    if (low == 0) {
        return {};
    }
    const auto code = QString::fromLatin1(data.data() + low * stride - 2, 2);
    return code == "ZZ" ? QString() : code;
}

QString countryName(const QString& code)
{
    if (code.isEmpty()) {
        return "Local or unknown";
    }
    const auto territory = QLocale::codeToTerritory(code);
    return territory == QLocale::AnyTerritory ? code : QLocale::territoryToString(territory);
}

CountryMap::CountryMap(QWidget* parent) : QWidget(parent)
{
    setObjectName("countryMap");
    setAccessibleName("Approximate destination countries");
    setMouseTracking(true);
    setMinimumHeight(130);
    const auto countries = QJsonDocument::fromJson(load("world")).array();
    for (const auto& entry : countries) {
        const auto country = entry.toArray();
        auto& path = shapes_[country.at(0).toString()];
        for (const auto& ring : country.at(2).toArray()) {
            QPolygonF polygon;
            for (const auto& vertex : ring.toArray()) {
                const auto point = vertex.toArray();
                polygon << QPointF(180 + point.at(0).toDouble(), 90 - point.at(1).toDouble());
            }
            path.addPolygon(polygon);
        }
    }
}

void CountryMap::setCounts(const QMap<QString, int>& counts, const QString& selection)
{
    const bool changed = counts_ != counts;
    counts_ = counts;
    selection_ = selection;
    if (changed && rect().contains(hover_.toPoint())) updateHover(hover_);
    update();
}

QTransform CountryMap::projection() const
{
    const qreal scale = std::min(width() / 360.0, height() / 180.0);
    return QTransform::fromTranslate(width() / 2.0 - 180 * scale, height() / 2.0 - 90 * scale).scale(scale, scale);
}

void CountryMap::paintEvent(QPaintEvent*)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.fillRect(rect(), palette().base());
    painter.setTransform(projection());
    const int peak = counts_.isEmpty() ? 1 : *std::max_element(counts_.cbegin(), counts_.cend());
    for (auto it = shapes_.cbegin(); it != shapes_.cend(); ++it) {
        const int count = counts_.value(it.key());
        auto fill = count ? palette().link().color() : palette().mid().color();
        fill.setAlphaF(count ? 0.45 + 0.55 * std::sqrt(double(count) / peak) : 0.42);
        const bool selected = it.key() == selection_;
        QPen pen(selected ? palette().text() : palette().base(), selected ? 2 : 0.8);
        pen.setCosmetic(true);
        painter.setPen(pen);
        painter.setBrush(fill);
        painter.drawPath(it.value());
    }
}

QString CountryMap::countryAt(QPointF point) const
{
    const auto location = projection().inverted().map(point);
    for (auto it = shapes_.cbegin(); it != shapes_.cend(); ++it) {
        if (counts_.contains(it.key()) && it.value().contains(location)) {
            return it.key();
        }
    }
    return {};
}

void CountryMap::mouseMoveEvent(QMouseEvent* event)
{
    hover_ = event->position();
    updateHover(hover_);
}

void CountryMap::clearHover()
{
    if (hover_.x() < 0) return;
    hover_ = {-1, -1};
    unsetCursor();
    QToolTip::hideText();
}

void CountryMap::resizeEvent(QResizeEvent* event)
{
    clearHover();
    QWidget::resizeEvent(event);
}

void CountryMap::leaveEvent(QEvent* event)
{
    clearHover();
    QWidget::leaveEvent(event);
}

void CountryMap::updateHover(QPointF point)
{
    const auto code = countryAt(point);
    setCursor(code.isEmpty() ? Qt::ArrowCursor : Qt::PointingHandCursor);
    if (code.isEmpty()) {
        QToolTip::hideText();
    } else {
        const auto count = counts_.value(code);
        QToolTip::showText(mapToGlobal(point).toPoint(),
                           QString("%1 (%2 %3)").arg(countryName(code)).arg(count)
                               .arg(count == 1 ? "event" : "events"), this);
    }
}

void CountryMap::mousePressEvent(QMouseEvent* event)
{
    const auto code = countryAt(event->position());
    if (event->button() == Qt::LeftButton && !code.isEmpty()) {
        emit countrySelected(code);
    }
}
