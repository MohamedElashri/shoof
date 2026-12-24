#pragma once

#include <QApplication>
#include <QDateTime>
#include <QMouseEvent>
#include <QPainter>
#include <QTimer>
#include <QWidget>

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

using ActivityInterval = std::pair<std::int64_t, std::int64_t>;

inline QString observedAt(std::int64_t unixNano)
{
    return unixNano > 0
        ? QDateTime::fromMSecsSinceEpoch(unixNano / 1'000'000).toString("yyyy-MM-dd HH:mm:ss")
        : QString();
}

class ActivityTrend final : public QWidget {
public:
    ActivityTrend(QWidget* parent, std::function<void(std::optional<ActivityInterval>)> finishSelection)
        : QWidget(parent), finishSelection_(std::move(finishSelection))
    {
        setObjectName("activityTrend");
        setAccessibleName("Shown observations by time");
        setToolTip("Drag across the chart to select a time interval.");
        setFixedHeight(2 * fontMetrics().height() + 40);
        hide();
    }

    void setObservations(const std::vector<std::int64_t>& timestamps, bool limitTime,
                         std::int64_t earliest, std::int64_t latest, const QString& title = {})
    {
        // Keep the displayed observations and time scale stable while a selection is in progress.
        if (drag_) {
            return;
        }
        if (!title.isEmpty() && title != accessibleName()) setAccessibleName(title);
        setVisible(!timestamps.empty());
        if (timestamps.empty()) {
            setAccessibleDescription({});
            axisBounds_ = {};
            return;
        }
        if (!limitTime) {
            const auto [first, last] = std::ranges::minmax(timestamps);
            earliest = first;
            latest = last;
        }
        axisBounds_ = {earliest, latest};
        setCursor(earliest < latest ? Qt::CrossCursor : Qt::ArrowCursor);
        start_ = observedAt(earliest);
        end_ = observedAt(latest);
        bins_.fill(0);
        const auto span = latest - earliest;
        const auto bucketWidth = span / binCount + 1;
        for (const auto time : timestamps) {
            ++bins_[std::min<std::int64_t>((time - earliest) / bucketWidth, binCount - 1)];
        }
        peak_ = std::ranges::max(bins_);
        setAccessibleDescription(QString("Showing %1 %2 with reported timestamps from %3 to %4. Peak %5 per interval.")
                                     .arg(timestamps.size())
                                     .arg(timestamps.size() == 1 ? "observation" : "observations", start_, end_)
                                     .arg(peak_));
        update();
    }

protected:
    void mousePressEvent(QMouseEvent* event) override
    {
        if (event->button() != Qt::LeftButton || axisBounds_.first >= axisBounds_.second || width() < 2) {
            return QWidget::mousePressEvent(event);
        }
        const int right = width() - 1;
        const int x = std::clamp(event->position().toPoint().x(), 0, right);
        drag_ = Drag {x, x, right};
        event->accept();
    }

    void mouseMoveEvent(QMouseEvent* event) override
    {
        if (!drag_) {
            return QWidget::mouseMoveEvent(event);
        }
        drag_->current = std::clamp(event->position().toPoint().x(), 0, drag_->right);
        update();
    }

    void mouseReleaseEvent(QMouseEvent* event) override
    {
        if (event->button() != Qt::LeftButton || !drag_) {
            return QWidget::mouseReleaseEvent(event);
        }
        const auto drag = *drag_;
        const int released = std::clamp(event->position().toPoint().x(), 0, drag.right);
        const auto [left, right] = std::minmax(drag.start, released);
        std::optional<ActivityInterval> selection;
        if (right - left >= QApplication::startDragDistance()) {
            const auto span = axisBounds_.second - axisBounds_.first;
            const auto timestamp = [&](int x) {
                return axisBounds_.first + span / drag.right * x + (span % drag.right) * x / drag.right;
            };
            const auto first = timestamp(left);
            const auto last = timestamp(right);
            if (first < last) {
                selection = ActivityInterval {first, last};
            }
        }
        drag_.reset();
        update();
        finishSelection_(selection);
        event->accept();
    }

    bool event(QEvent* event) override
    {
        if (drag_ && (event->type() == QEvent::UngrabMouse || event->type() == QEvent::Hide)) {
            drag_.reset();
            update();
            // Qt also hides the chart while destroying its owner. Only refresh
            // if the chart survives the current event.
            QTimer::singleShot(0, this, [this] { finishSelection_(std::nullopt); });
        }
        return QWidget::event(event);
    }

    void paintEvent(QPaintEvent*) override
    {
        QPainter painter(this);
        const int lineHeight = fontMetrics().height();
        const QRect heading(0, 0, width(), lineHeight);
        painter.setPen(palette().color(QPalette::WindowText));
        painter.drawText(heading, Qt::AlignLeft, fontMetrics().elidedText(accessibleName(), Qt::ElideRight, width()));
        const auto peak = QString("Peak %1 per interval").arg(peak_);
        if (fontMetrics().horizontalAdvance(accessibleName() + "  " + peak) <= width()) {
            painter.drawText(heading, Qt::AlignRight, peak);
        }

        const int baseline = height() - lineHeight - 3;
        const int barAreaHeight = baseline - lineHeight - 3;
        painter.setPen(palette().color(QPalette::Mid));
        painter.drawLine(0, baseline, width(), baseline);
        const auto fill = palette().base().color().lightness() < 128 ? QColor("#93adff") : QColor("#5478ce");
        for (int index = 0; index < binCount; ++index) {
            if (bins_[index] == 0) {
                continue;
            }
            const int left = width() * index / binCount;
            const int right = width() * (index + 1) / binCount;
            const int barHeight = std::max(1, barAreaHeight * bins_[index] / peak_);
            painter.fillRect(left, baseline - barHeight, std::max(1, right - left - 2), barHeight, fill);
        }
        if (drag_) {
            const auto [left, right] = std::minmax(drag_->start, drag_->current);
            auto selection = fill;
            selection.setAlpha(70);
            painter.fillRect(left, lineHeight, right - left + 1, baseline - lineHeight, selection);
        }

        const QRect labels(0, height() - lineHeight, width(), lineHeight);
        painter.setPen(palette().color(QPalette::WindowText));
        painter.drawText(labels, Qt::AlignLeft, start_);
        if (end_ != start_ && fontMetrics().horizontalAdvance(start_ + "  " + end_) <= width()) {
            painter.drawText(labels, Qt::AlignRight, end_);
        }
    }

private:
    struct Drag {
        int start;
        int current;
        int right;
    };

    static constexpr int binCount = 16;
    std::array<int, binCount> bins_ {};
    int peak_ = 0;
    QString start_;
    QString end_;
    std::function<void(std::optional<ActivityInterval>)> finishSelection_;
    ActivityInterval axisBounds_ {};
    std::optional<Drag> drag_;
};
