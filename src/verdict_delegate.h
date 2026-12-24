#pragma once

#include <QApplication>
#include <QPainter>
#include <QStyle>
#include <QStyledItemDelegate>

class VerdictDelegate final : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;

    QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override
    {
        auto size = QStyledItemDelegate::sizeHint(option, index);
        size.rwidth() += 16;
        return size;
    }

    void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override
    {
        auto item = option;
        initStyleOption(&item, index);
        const auto verdict = item.text.toLower();
        const bool allow = verdict == "allow" || verdict == "allowed";
        if (!allow && verdict != "deny" && verdict != "denied" && verdict != "reject" && verdict != "rejected") {
            QStyledItemDelegate::paint(painter, option, index);
            return;
        }

        const auto label = item.text;
        item.text.clear();
        const auto* style = item.widget ? item.widget->style() : QApplication::style();
        style->drawControl(QStyle::CE_ItemViewItem, &item, painter, item.widget);
        const bool dark = item.palette.base().color().lightness() < 128;
        const QColor fill = allow ? (dark ? "#16473e" : "#dcf6ec") : (dark ? "#592b3c" : "#ffe7ec");
        const QColor ink = allow ? (dark ? "#89f0cd" : "#00634c") : (dark ? "#ffb5c5" : "#a31336");

        painter->save();
        painter->setClipRect(item.rect, Qt::IntersectClip);
        painter->setRenderHint(QPainter::Antialiasing);
        item.font.setWeight(QFont::DemiBold);
        painter->setFont(item.font);
        const auto metrics = painter->fontMetrics();
        QRect badge(0, 0, metrics.horizontalAdvance(label) + 16, metrics.height() + 6);
        badge.moveCenter(item.rect.center());
        painter->setBrush(fill);
        painter->setPen(Qt::NoPen);
        painter->drawRoundedRect(badge, 6, 6);
        painter->setPen(ink);
        painter->drawText(badge, Qt::AlignCenter, label);
        painter->restore();
    }
};
