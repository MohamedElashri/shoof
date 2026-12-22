#include "activity_history.h"
#include "activity_history_store.h"
#include "activity_note.h"

#include <algorithm>
#include <chrono>
#include <limits>
#include <utility>

namespace {

void appendRetainedRows(std::vector<ActivityRow>& fresh, const std::vector<ActivityRow>& retained)
{
    if (fresh.size() > activityLimit) {
        fresh.resize(activityLimit);
    }
    const auto kept = std::min(retained.size(), activityLimit - fresh.size());
    fresh.insert(fresh.end(), retained.begin(), retained.begin() + kept);
    std::ranges::stable_sort(fresh, std::greater<> {}, &ActivityRow::unixNano);
}

} // namespace

ActivityHistory::ActivityHistory(const QString& dataRoot)
    : store_(std::make_unique<ActivityHistoryStore>(dataRoot)), worker_(new QObject)
{
    worker_->moveToThread(&thread_);
    QObject::connect(&thread_, &QThread::finished, worker_, &QObject::deleteLater);
    start(Operation::Restore);
    thread_.start();
}

ActivityHistory::~ActivityHistory()
{
    while (pending_.valid()) {
        finish();
        savePending();
    }
    QMetaObject::invokeMethod(worker_, [this] { store_.reset(); }, Qt::BlockingQueuedConnection);
    thread_.quit();
    thread_.wait();
}

void ActivityHistory::start(Operation operation)
{
    operation_ = operation;
    if (operation == Operation::Restore || operation == Operation::Enable) {
        openingRows_ = std::make_shared<const std::vector<ActivityRow>>();
    }
    auto task = std::make_shared<std::packaged_task<Result()>>([this, operation, snapshot = rows_] {
        Result result;
        switch (operation) {
        case Operation::Restore:
            result.error = store_->restore(result.restored);
            break;
        case Operation::Enable:
            result.error = store_->enable();
            break;
        case Operation::Save:
        case Operation::Clear:
            result.error = store_->save(*snapshot);
            break;
        case Operation::Disable:
            result.error = store_->disable();
            break;
        }
        result.open = store_->isOpen();
        return result;
    });
    pending_ = task->get_future();
    QMetaObject::invokeMethod(worker_, [task] { (*task)(); }, Qt::QueuedConnection);
}

void ActivityHistory::finish()
{
    auto result = pending_.get();
    const bool clearOnOpen = openingRows_ && clearRequested_;
    failed_ = !result.error.isEmpty();
    if (!result.open) {
        rows_.reset();
        clearRequested_ = false;
        dirty_ = false;
    } else if (openingRows_) {
        if (clearRequested_) {
            result.restored.clear();
        }
        // The daemon session assigns IDs from the low end of the range.
        auto id = std::numeric_limits<std::uint64_t>::max();
        for (auto& row : result.restored) {
            row.id = id--;
        }
        if (openingRows_->empty()) {
            rows_ = std::make_shared<const std::vector<ActivityRow>>(std::move(result.restored));
        } else {
            auto merged = std::make_shared<std::vector<ActivityRow>>(*openingRows_);
            appendRetainedRows(*merged, result.restored);
            rows_ = std::move(merged);
            dirty_ = true;
        }
    }
    openingRows_.reset();

    if (failed_) {
        message_ = clearOnOpen || operation_ == Operation::Clear
            ? QStringLiteral("Could not clear saved activity. ") + result.error : std::move(result.error);
        return;
    }
    if (clearOnOpen && !result.open) {
        message_ = "Recent and saved activity cleared";
        return;
    }
    switch (operation_) {
    case Operation::Enable:
        message_ = "Activity saving enabled";
        break;
    case Operation::Clear:
        message_ = "Recent and saved activity cleared";
        break;
    case Operation::Disable:
        message_ = "Saved activity removed";
        break;
    case Operation::Restore:
    case Operation::Save:
        break;
    }
}

void ActivityHistory::savePending()
{
    if (pending_.valid() || !rows_) {
        return;
    }
    if (std::exchange(disableRequested_, false)) {
        start(Operation::Disable);
    } else if (std::exchange(clearRequested_, false)) {
        dirty_ = false;
        start(Operation::Clear);
    } else if (dirty_ && !failed_) {
        dirty_ = false;
        start(Operation::Save);
    }
}

void ActivityHistory::observe(const Snapshot& live)
{
    auto& retained = rows_ ? rows_ : openingRows_;
    std::vector<ActivityRow> fresh;
    auto latest = lastLiveId_;
    for (const auto& row : *live) {
        if (row.id > lastLiveId_) {
            latest = std::max(latest, row.id);
            if (retained) {
                fresh.push_back(row);
            }
        }
    }
    lastLiveId_ = latest;
    if (fresh.empty()) {
        return;
    }

    appendRetainedRows(fresh, *retained);
    retained = std::make_shared<const std::vector<ActivityRow>>(std::move(fresh));
    dirty_ = static_cast<bool>(rows_);
}

void ActivityHistory::updateSessionRows(const Snapshot& live)
{
    const auto previous = std::exchange(sessionRows_, live);
    if (!live || !previous) {
        return;
    }

    std::shared_ptr<std::vector<ActivityRow>> annotated;
    for (const auto& row : *previous) {
        if (row.note.empty()) {
            continue;
        }
        const auto current = std::ranges::find(*live, row.id, &ActivityRow::id);
        if (current != live->end()) {
            if (!annotated) {
                annotated = std::make_shared<std::vector<ActivityRow>>(*live);
            }
            (*annotated)[current - live->begin()].note = row.note;
        }
    }
    if (annotated) {
        sessionRows_ = std::move(annotated);
    }
}

void ActivityHistory::update(const Snapshot& live)
{
    const bool ready = pending_.valid() && pending_.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
    if (ready && !openingRows_) {
        finish();
    }
    if (lastLive_ != live) {
        updateSessionRows(live);
        lastLive_ = live;
        if (sessionRows_) {
            observe(sessionRows_);
        }
    }
    if (ready && openingRows_) {
        // Include observations delivered while the archive was still opening.
        finish();
    }
    savePending();
}

bool ActivityHistory::canChange() const
{
    return !disableRequested_ && (!pending_.valid() || operation_ == Operation::Save || operation_ == Operation::Clear);
}

QString ActivityHistory::takeMessage()
{
    return std::exchange(message_, {});
}

void ActivityHistory::setEnabled(bool enabled)
{
    if (enabled == static_cast<bool>(rows_) || !canChange()) {
        return;
    }
    if (enabled) {
        start(Operation::Enable);
    } else {
        disableRequested_ = true;
        savePending();
    }
}

void ActivityHistory::clear()
{
    sessionRows_.reset();
    auto& retained = rows_ ? rows_ : openingRows_;
    if (retained) {
        retained = std::make_shared<const std::vector<ActivityRow>>();
        clearRequested_ = true;
        savePending();
    } else if (failed_ && !pending_.valid()) {
        // Retry verification before touching an archive that failed to restore.
        clearRequested_ = true;
        start(Operation::Restore);
    }
}

bool ActivityHistory::setNote(std::uint64_t id, std::string note)
{
    if (!validActivityNote(note)) {
        return false;
    }
    const auto edit = [&](Snapshot& snapshot) {
        if (!snapshot) {
            return false;
        }
        const auto row = std::ranges::find(*snapshot, id, &ActivityRow::id);
        if (row == snapshot->end()) {
            return false;
        }
        if (row->note != note) {
            auto updated = std::make_shared<std::vector<ActivityRow>>(*snapshot);
            (*updated)[row - snapshot->begin()].note = note;
            snapshot = std::move(updated);
        }
        return true;
    };

    auto& active = rows_ ? rows_ : sessionRows_;
    const auto before = active;
    if (!edit(active)) {
        return false;
    }
    if (rows_) {
        edit(sessionRows_);
        if (before != rows_) {
            dirty_ = true;
            savePending();
        }
    } else {
        edit(openingRows_);
    }
    return true;
}
