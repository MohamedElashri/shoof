#pragma once

#include "dashboard_data.h"

#include <QString>
#include <QThread>

#include <future>
#include <memory>
#include <vector>

class ActivityHistoryStore;

class ActivityHistory final {
public:
    explicit ActivityHistory(const QString& dataRoot);
    ~ActivityHistory();

    using Snapshot = std::shared_ptr<const std::vector<ActivityRow>>;
    void update(const Snapshot& live);
    Snapshot rows() const { return rows_; }
    Snapshot displayedRows() const { return rows_ ? rows_ : sessionRows_; }
    bool canChange() const;
    bool failed() const { return failed_; }
    QString takeMessage();
    void setEnabled(bool enabled);
    bool setNote(std::uint64_t id, std::string note);
    void clear();

private:
    enum class Operation { Restore, Enable, Save, Clear, Disable };

    struct Result {
        std::vector<ActivityRow> restored;
        QString error;
        bool open = false;
    };

    void start(Operation operation);
    void finish();
    void savePending();
    void observe(const Snapshot& live);
    void updateSessionRows(const Snapshot& live);

    std::unique_ptr<ActivityHistoryStore> store_;
    QThread thread_;
    QObject* worker_;
    std::future<Result> pending_;
    Operation operation_ = Operation::Restore;
    Snapshot rows_;
    Snapshot openingRows_;
    Snapshot sessionRows_;
    Snapshot lastLive_;
    std::uint64_t lastLiveId_ = 0;
    bool dirty_ = false;
    bool failed_ = false;
    bool clearRequested_ = false;
    bool disableRequested_ = false;
    QString message_;
};
