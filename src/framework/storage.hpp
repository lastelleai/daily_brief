#pragma once

#include "domain.hpp"

#include <sqlite3.h>

#include <optional>
#include <string>
#include <vector>

namespace brief {

struct UpsertInput {
    std::string record_id;
    std::string record_type;
    std::string title;
    std::string agency;
    std::string naics_code;
    double amount = 0.0;
    std::string recipient_or_set_aside;
    std::string deadline_or_date;
    std::string url;
    int score = 0;
    std::string tier;
    std::vector<std::string> reasons;
    lastelle::JsonValue payload;
};

struct ListQuery {
    std::string record_type = "all";
    int min_score = 0;
    bool only_unemailed = false;
    int limit = 50;
};

struct StatusUpdateSpec {
    std::string record_id;
    std::string status;
};

struct RunLogEntry {
    int sam_fetched = 0;
    int sam_new = 0;
    int prime_fetched = 0;
    int prime_new = 0;
    bool email_sent = false;
    std::string notes;
};

class TrackerStore {
  public:
    explicit TrackerStore(const std::string& db_path);
    ~TrackerStore();

    TrackerStore(const TrackerStore&) = delete;
    TrackerStore& operator=(const TrackerStore&) = delete;

    bool upsert_record(const UpsertInput& input);
    std::vector<TrackedRecord> list_records(const ListQuery& query) const;
    std::optional<TrackedRecord> get_record(const std::string& record_id) const;
    void mark_emailed(const std::vector<std::string>& record_ids);
    bool update_status(const StatusUpdateSpec& spec);
    void log_run(const RunLogEntry& entry);

  private:
    void exec_sql(const char* sql) const;

    sqlite3* db_ = nullptr;
};

}
