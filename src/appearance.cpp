#include "appearance.h"

#include <QApplication>
#include <QFont>
#include <QIcon>
#include <QPainter>
#include <QPalette>
#include <QPixmap>

namespace {
const QColor accent("#344b9e");
}

QIcon shoofIcon(bool pending)
{
    QPixmap pixmap(":/icons/shoof.png");
    if (pending) {
        QPainter painter(&pixmap);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.scale(pixmap.width() / 64.0, pixmap.height() / 64.0);
        painter.setBrush(QColor("#ffce78"));
        painter.setPen(QPen(Qt::white, 2.5));
        painter.drawEllipse(QPointF(51, 13), 7.5, 7.5);
    }
    return QIcon(pixmap);
}

void applyAppearance(QApplication& app, bool dark)
{
    if (app.styleSheet().isEmpty()) {
        app.setStyle("Fusion");
    }
    auto palette = app.palette();
    const QColor canvas(dark ? "#1b2030" : "#f4f6fb");
    const QColor surface(dark ? "#242b3e" : "#ffffff");
    const QColor ink(dark ? "#eff2ff" : "#1d2944");
    const QColor muted(dark ? "#bec9e5" : "#485779");
    const QColor edge(dark ? "#59678a" : "#c3cde0");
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
        QComboBox {
            color: palette(text);
            padding-right: 22px;
            combobox-popup: 0;
        }
        QComboBox QAbstractItemView, QMenu {
            background: palette(base);
            color: palette(text);
            border: 1px solid palette(mid);
            selection-background-color: palette(highlight);
            selection-color: palette(highlighted-text);
        }
        QComboBox QAbstractItemView::item { padding: 5px 8px; }
        QComboBox QAbstractItemView::item:selected, QMenu::item:selected {
            background: palette(highlight);
            color: palette(highlighted-text);
        }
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
        QTabWidget::pane { border: 0; }
        QPushButton[nav="true"] {
            border-color: transparent;
            border-radius: 6px;
            outline: none;
            padding: 5px 13px;
            font-weight: 600;
        }
        QPushButton[nav="true"]:hover { background: palette(alternate-base); }
        QPushButton[nav="true"]:checked {
            background: palette(highlight);
            color: palette(highlighted-text);
        }
        QPushButton[nav="true"]:focus { border-color: %1; }
        QPushButton[nav="true"]:checked:focus { border-color: palette(highlighted-text); }
        QPushButton#moreViews { padding-right: 22px; }
        QPushButton#showPending, QPushButton#pendingRequests {
            background: palette(highlight);
            color: palette(highlighted-text);
            font-weight: 600;
        }
        QLabel[heading="true"] { font-weight: 600; }
        QTreeWidget#monitorConnections::item { padding: 7px 5px; }
        QTreeWidget#monitorConnections::item:selected {
            background: %3;
            color: palette(text);
        }
        QTextBrowser#monitorDetails {
            background: palette(base);
            border: 1px solid palette(mid);
            border-radius: 7px;
        }
        QToolButton#broaderRules, QToolButton#technicalDetails {
            border-color: transparent;
            color: %1;
            padding: 3px 4px;
            background: transparent;
        }
        QToolButton#broaderRules:focus, QToolButton#technicalDetails:focus,
        QToolButton#broaderRules:hover, QToolButton#technicalDetails:hover {
            border-color: %1;
            background: palette(alternate-base);
        }
        QFrame#promptActions {
            background: palette(window);
            border-top: 1px solid palette(mid);
        }
        QFrame#addressChangeNotice {
            border-left: 3px solid %1;
            background: palette(alternate-base);
            border-radius: 5px;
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
    )").arg(dark ? "#acbaff" : accent.name(), muted.name(), dark ? "#364976" : "#e0eaff");
    app.setStyleSheet(style);
}
