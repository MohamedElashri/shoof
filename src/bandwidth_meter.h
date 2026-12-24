#pragma once

#include <QElapsedTimer>
#include <QHash>
#include <QTimer>
#include <QWidget>

#include <deque>

class BandwidthHistory {
public:
    struct Sample {
        qint64 timeMs;
        double receivedPerSecond;
        double sentPerSecond;
    };

    static constexpr int windowMs = 60'000;
    void record(const QByteArray& netDev, qint64 timeMs);
    bool available() const { return lastMs_ >= 0; }
    const std::deque<Sample>& samples() const { return samples_; }

private:
    struct Counters {
        quint64 received;
        quint64 sent;
    };
    QHash<QByteArray, Counters> previous_;
    qint64 lastMs_ = -1;
    std::deque<Sample> samples_;
};

class BandwidthMeter final : public QWidget {
    Q_OBJECT

public:
    explicit BandwidthMeter(QWidget* parent);

protected:
    void showEvent(QShowEvent* event) override;
    void hideEvent(QHideEvent* event) override;
    void paintEvent(QPaintEvent*) override;

private:
    void sample();

    BandwidthHistory history_;
    QElapsedTimer clock_;
    QTimer timer_;
    QString down_;
    QString up_;
};
