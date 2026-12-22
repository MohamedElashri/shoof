#pragma once

#include "dashboard_data.h"

#include <QString>

#include <sys/types.h>
#include <vector>

struct sqlite3;

class ActivityHistoryStore {
public:
    explicit ActivityHistoryStore(QString dataRoot);
    ~ActivityHistoryStore();
    ActivityHistoryStore(const ActivityHistoryStore&) = delete;
    ActivityHistoryStore& operator=(const ActivityHistoryStore&) = delete;

    bool isOpen() const;
    QString restore(std::vector<ActivityRow>& rows);
    QString enable();
    QString save(const std::vector<ActivityRow>& rows);
    QString disable();

private:
    QString openDirectory(bool create);
    QString openDatabase(bool fresh);
    bool isDatabaseFile() const;
    void closeDatabase();
    void close();

    QString dataRoot_;
    int directory_ = -1;
    sqlite3* database_ = nullptr;
    int schemaVersion_ = 0;
    dev_t device_ {};
    ino_t inode_ {};
};
