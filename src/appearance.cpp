#include "appearance.h"

#include <QApplication>
#include <QFont>
#include <QIcon>
#include <QPainter>
#include <QPainterPath>
#include <QPalette>
#include <QPixmap>

namespace {
const QColor accent("#344b9e");
}

QIcon shoofIcon(bool pending)
{
    QIcon icon;
    for (const int size : {22, 32, 48, 64}) {
        QPixmap pixmap(size, size);
        pixmap.fill(Qt::transparent);
        QPainter painter(&pixmap);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.scale(size / 24.0, size / 24.0);
        painter.setPen(Qt::NoPen);
        painter.setBrush(accent);
        painter.drawRoundedRect(QRectF(1, 1, 22, 22), 6, 6);
        QPainterPath eye;
        eye.moveTo(4.5, 12);
        eye.cubicTo(8.5, 6, 15.5, 6, 19.5, 12);
        eye.cubicTo(15.5, 18, 8.5, 18, 4.5, 12);
        painter.setPen(QPen(Qt::white, 1.5));
        painter.setBrush(Qt::NoBrush);
        painter.drawPath(eye);
        painter.setPen(Qt::NoPen);
        painter.setBrush(Qt::white);
        painter.drawEllipse(QPointF(12, 12), 2.2, 2.2);
        if (pending) {
            painter.setBrush(QColor("#ffce78"));
            painter.setPen(QPen(Qt::white, 1));
            painter.drawEllipse(QPointF(18.5, 5.5), 3.2, 3.2);
        }
        painter.end();
        icon.addPixmap(pixmap);
    }
    return icon;
}

void applyAppearance(QApplication& app)
{
    const bool dark = app.palette().color(QPalette::Window).lightness() < 128;
    app.setStyle("Fusion");
    auto palette = app.palette();
    const QColor canvas(dark ? "#1b2030" : "#f1f3f9");
    const QColor surface(dark ? "#242b3e" : "#ffffff");
    const QColor ink(dark ? "#eff2ff" : "#1d2944");
    const QColor muted(dark ? "#bec9e5" : "#485779");
    const QColor edge(dark ? "#59678a" : "#a5b1cd");
    const QColor subtle(dark ? "#2e374e" : "#eef1fa");
    palette.setColor(QPalette::Window, canvas);
    palette.setColor(QPalette::Base, surface);
    palette.setColor(QPalette::AlternateBase, subtle);
    palette.setColor(QPalette::WindowText, ink);
    palette.setColor(QPalette::Text, ink);
    palette.setColor(QPalette::Button, surface);
    palette.setColor(QPalette::ButtonText, ink);
    palette.setColor(QPalette::Mid, edge);
    palette.setColor(QPalette::Highlight, accent);
    palette.setColor(QPalette::HighlightedText, Qt::white);
    palette.setColor(QPalette::Link, dark ? QColor("#bac9ff") : accent);
    palette.setColor(QPalette::PlaceholderText, muted);
    for (const auto role : {QPalette::WindowText, QPalette::Text, QPalette::ButtonText}) {
        palette.setColor(QPalette::Disabled, role, muted);
    }
    app.setPalette(palette);

    auto font = app.font();
    if (font.pointSizeF() > 0 && font.pointSizeF() < 10) {
        font.setPointSizeF(10);
        app.setFont(font);
    }

    auto style = QStringLiteral(R"(
        QPushButton, QToolButton {
            background: palette(button);
            color: palette(button-text);
            border: 1px solid palette(mid);
            border-radius: 7px;
            padding: 5px 10px;
            min-height: 20px;
        }
        QPushButton:hover, QToolButton:hover {
            background: palette(alternate-base);
            border-color: %1;
        }
        QPushButton:focus, QToolButton:focus, QLineEdit:focus, QComboBox:focus {
            border-color: %1;
            outline: 1px solid %1;
        }
        QPushButton:checked, QPushButton:pressed, QToolButton:pressed {
            background: palette(alternate-base);
            border-color: %1;
        }
        QPushButton:disabled, QToolButton:disabled, QLineEdit:disabled, QComboBox:disabled {
            background: palette(window);
            color: %2;
        }
        QLineEdit, QComboBox {
            background: palette(base);
            border: 1px solid palette(mid);
            border-radius: 6px;
            min-height: 20px;
            padding: 4px 8px;
        }
        QComboBox { padding-right: 22px; }
        QTreeView, QTableView, QPlainTextEdit {
            background: palette(base);
            border: 1px solid palette(mid);
            border-radius: 6px;
        }
        QTreeView::item, QTableView::item { padding: 4px 5px; }
        QTreeView::item:selected, QTableView::item:selected {
            background: palette(highlight);
            color: palette(highlighted-text);
        }
        QHeaderView::section {
            background: palette(alternate-base);
            color: %2;
            border: 0;
            border-bottom: 1px solid palette(mid);
            padding: 6px;
            font-weight: 600;
        }
        QTabWidget::pane { border: 0; border-top: 1px solid palette(mid); }
        QTabBar::tab {
            color: %2;
            padding: 8px 11px;
            border-bottom: 3px solid transparent;
        }
        QTabBar::tab:hover { background: palette(alternate-base); }
        QTabBar::tab:selected {
            border-color: %1;
            color: palette(window-text);
            font-weight: 600;
        }
        QDialog#connectionPrompt { background: palette(base); }
        QFrame#connectionSummary {
            background: palette(window);
            border-bottom: 1px solid palette(mid);
        }
        QWidget#daemonStatusBar {
            background: palette(base);
            border: 1px solid palette(mid);
            border-radius: 9px;
        }
        QFrame#connectionSummary QLabel, QWidget#daemonStatusBar QLabel {
            background: transparent;
        }
        QDialog#connectionPrompt QRadioButton::indicator {
            width: 14px;
            height: 14px;
            border: 1px solid palette(mid);
            border-radius: 8px;
            background: palette(base);
        }
        QDialog#connectionPrompt QRadioButton::indicator:checked {
            width: 6px;
            height: 6px;
            border: 5px solid %1;
        }
        QLabel#dashboardTitle { font-size: 15pt; font-weight: 700; }
        QLabel[muted="true"] { color: %2; }
        QDialog#connectionPrompt QPushButton[decision="allow"],
        QDialog#connectionPrompt QPushButton[decision="deny"] {
            font-weight: 600;
            min-height: 22px;
        }
        QDialog#connectionPrompt QPushButton[decision="allow"] {
            background: #287634;
            border-color: #287634;
            color: #ffffff;
        }
        QDialog#connectionPrompt QPushButton[decision="allow"]:hover {
            background: #205e2a;
        }
        QDialog#connectionPrompt QPushButton[decision="allow"]:focus,
        QDialog#connectionPrompt QPushButton[decision="deny"]:focus {
            border-color: %1;
            outline: 1px solid %1;
        }
        QDialog#connectionPrompt QPushButton[decision="deny"] {
            background: palette(alternate-base);
            border-color: palette(mid);
            color: palette(window-text);
        }
        QDialog#connectionPrompt QPushButton[decision="deny"]:hover { background: palette(window); }
    )").arg(dark ? "#acbaff" : accent.name(), muted.name());
    app.setStyleSheet(style);
}
