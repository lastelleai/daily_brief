#include "storage.hpp"

#include "audit_ledger.hpp"

#include <filesystem>
#include <stdexcept>

namespace brief {

namespace {

class StmtGuard {
  public:
    StmtGuard(sqlite3* db, const char* sql) {
        if (sqlite3_prepare_v2(db, sql, -1, &stmt_, nullptr) != SQLITE_OK) {
            throw std::runtime_error(std::string("SQLite prepare error: ") + sqlite3_errmsg(db));
        }
    }
    ~StmtGuard() {
        if (stmt_ != nullptr) sqlite3_finalize(stmt_);
    }
    StmtGuard(const StmtGuard&) = delete;
    StmtGuard& operator=(const StmtGuard&) = delete;

    sqlite3_stmt* get() const { return stmt_; }

  private:
    sqlite3_stmt* stmt_ = nullptr;
};

void bind_text_strict(sqlite3* db, sqlite3_stmt* stmt, int index, const std::string& value) {
    if (sqlite3_bind_text(stmt, index, value.c_str(), static_cast<int>(value.size()), SQLITE_TRANSIENT) != SQLITE_OK) {
        throw std::runtime_error(std::string("SQLite bind text error: ") + sqlite3_errmsg(db));
    }
}

std::string col_text(sqlite3_stmt* stmt, int col) {
    const unsigned char* raw = sqlite3_column_text(stmt, col);
    if (raw == nullptr) return "";
    return std::string(reinterpret_cast<const char*>(raw));
}

std::string serialize_reasons(const std::vector<std::string>& reasons) {
    lastelle::JsonArray arr;
    arr.reserve(reasons.size());
    for (const auto& r : reasons) {
        arr.emplace_back(r);
    }
    return lastelle::JsonValue(std::move(arr)).dump();
}

std::vector<std::string> parse_reasons(const std::string& raw) {
    std::vector<std::string> out;
    if (raw.empty()) return out;
    try {
        lastelle::JsonValue parsed = lastelle::JsonValue::parse(raw);
        if (parsed.is_array()) {
            for (const auto& el : parsed.as_array()) {
                if (el.is_string()) out.push_back(el.as_string());
            }
        }
    } catch (const std::exception&) {
        return out;
    }
    return out;
}

TrackedRecord row_to_record(sqlite3_stmt* stmt) {
    TrackedRecord rec;
    rec.record_id = col_text(stmt, 0);
    rec.record_type = col_text(stmt, 1);
    rec.title = col_text(stmt, 2);
    rec.agency = col_text(stmt, 3);
    rec.naics_code = col_text(stmt, 4);
    rec.amount = sqlite3_column_double(stmt, 5);
    rec.recipient_or_set_aside = col_text(stmt, 6);
    rec.deadline_or_date = col_text(stmt, 7);
    rec.url = col_text(stmt, 8);
    rec.score = sqlite3_column_int(stmt, 9);
    rec.tier = col_text(stmt, 10);
    rec.reasons = parse_reasons(col_text(stmt, 11));
    std::string payload_raw = col_text(stmt, 12);
    if (!payload_raw.empty()) {
        try {
            rec.payload = lastelle::JsonValue::parse(payload_raw);
        } catch (const std::exception&) {
            rec.payload = lastelle::JsonObject{};
        }
    } else {
        rec.payload = lastelle::JsonObject{};
    }
    rec.first_seen_at = col_text(stmt, 13);
    rec.last_seen_at = col_text(stmt, 14);
    rec.emailed_at = col_text(stmt, 15);
    rec.status = col_text(stmt, 16);
    return rec;
}

constexpr const char* kSchemaSql = "CREATE TABLE IF NOT EXISTS records ("
                                   "record_id TEXT PRIMARY KEY,"
                                   "record_type TEXT NOT NULL,"
                                   "title TEXT NOT NULL,"
                                   "agency TEXT NOT NULL,"
                                   "naics_code TEXT NOT NULL,"
                                   "amount REAL NOT NULL DEFAULT 0,"
                                   "recipient_or_set_aside TEXT NOT NULL DEFAULT '',"
                                   "deadline_or_date TEXT NOT NULL DEFAULT '',"
                                   "url TEXT NOT NULL DEFAULT '',"
                                   "score INTEGER NOT NULL,"
                                   "tier TEXT NOT NULL,"
                                   "reasons_json TEXT NOT NULL,"
                                   "payload_json TEXT NOT NULL,"
                                   "first_seen_at TEXT NOT NULL,"
                                   "last_seen_at TEXT NOT NULL,"
                                   "emailed_at TEXT,"
                                   "status TEXT NOT NULL DEFAULT 'new'"
                                   ");"
                                   "CREATE TABLE IF NOT EXISTS runs ("
                                   "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                                   "run_at TEXT NOT NULL,"
                                   "sam_fetched INTEGER NOT NULL DEFAULT 0,"
                                   "sam_new INTEGER NOT NULL DEFAULT 0,"
                                   "prime_fetched INTEGER NOT NULL DEFAULT 0,"
                                   "prime_new INTEGER NOT NULL DEFAULT 0,"
                                   "email_sent INTEGER NOT NULL DEFAULT 0,"
                                   "notes TEXT NOT NULL DEFAULT ''"
                                   ");";

}

TrackerStore::TrackerStore(const std::string& db_path) {
    std::filesystem::path p(db_path);
    if (p.has_parent_path()) {
        std::filesystem::create_directories(p.parent_path());
    }
    if (sqlite3_open_v2(db_path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK) {
        std::string msg = db_ != nullptr ? sqlite3_errmsg(db_) : "unknown error";
        if (db_ != nullptr) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        throw std::runtime_error("SQLite open error: " + msg);
    }
    sqlite3_busy_timeout(db_, 5000);
    exec_sql("PRAGMA busy_timeout=5000;");
    exec_sql("PRAGMA journal_mode=WAL;");
    exec_sql(kSchemaSql);
}

TrackerStore::~TrackerStore() {
    if (db_ != nullptr) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

void TrackerStore::exec_sql(const char* sql) const {
    char* err = nullptr;
    int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        std::string msg = err != nullptr ? err : sqlite3_errmsg(db_);
        if (err != nullptr) sqlite3_free(err);
        throw std::runtime_error("SQLite exec error: " + msg);
    }
}

bool TrackerStore::upsert_record(const UpsertInput& input) {
    std::string now = lastelle::utc_timestamp_now();
    bool is_new = false;

    {
        StmtGuard check(db_, "SELECT 1 FROM records WHERE record_id = ? LIMIT 1;");
        bind_text_strict(db_, check.get(), 1, input.record_id);
        is_new = (sqlite3_step(check.get()) != SQLITE_ROW);
    }

    std::string reasons_json = serialize_reasons(input.reasons);
    std::string payload_json = input.payload.dump();

    if (is_new) {
        StmtGuard ins(db_, "INSERT INTO records ("
                           "record_id, record_type, title, agency, naics_code, amount,"
                           "recipient_or_set_aside, deadline_or_date, url, score, tier,"
                           "reasons_json, payload_json, first_seen_at, last_seen_at, emailed_at, status"
                           ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'new');");
        bind_text_strict(db_, ins.get(), 1, input.record_id);
        bind_text_strict(db_, ins.get(), 2, input.record_type);
        bind_text_strict(db_, ins.get(), 3, input.title);
        bind_text_strict(db_, ins.get(), 4, input.agency);
        bind_text_strict(db_, ins.get(), 5, input.naics_code);
        sqlite3_bind_double(ins.get(), 6, input.amount);
        bind_text_strict(db_, ins.get(), 7, input.recipient_or_set_aside);
        bind_text_strict(db_, ins.get(), 8, input.deadline_or_date);
        bind_text_strict(db_, ins.get(), 9, input.url);
        sqlite3_bind_int(ins.get(), 10, input.score);
        bind_text_strict(db_, ins.get(), 11, input.tier);
        bind_text_strict(db_, ins.get(), 12, reasons_json);
        bind_text_strict(db_, ins.get(), 13, payload_json);
        bind_text_strict(db_, ins.get(), 14, now);
        bind_text_strict(db_, ins.get(), 15, now);
        if (sqlite3_step(ins.get()) != SQLITE_DONE) {
            throw std::runtime_error(std::string("SQLite insert error: ") + sqlite3_errmsg(db_));
        }
    } else {
        StmtGuard upd(db_, "UPDATE records SET "
                           "title = ?, agency = ?, naics_code = ?, amount = ?,"
                           "recipient_or_set_aside = ?, deadline_or_date = ?, url = ?,"
                           "score = ?, tier = ?, reasons_json = ?, payload_json = ?, last_seen_at = ? "
                           "WHERE record_id = ?;");
        bind_text_strict(db_, upd.get(), 1, input.title);
        bind_text_strict(db_, upd.get(), 2, input.agency);
        bind_text_strict(db_, upd.get(), 3, input.naics_code);
        sqlite3_bind_double(upd.get(), 4, input.amount);
        bind_text_strict(db_, upd.get(), 5, input.recipient_or_set_aside);
        bind_text_strict(db_, upd.get(), 6, input.deadline_or_date);
        bind_text_strict(db_, upd.get(), 7, input.url);
        sqlite3_bind_int(upd.get(), 8, input.score);
        bind_text_strict(db_, upd.get(), 9, input.tier);
        bind_text_strict(db_, upd.get(), 10, reasons_json);
        bind_text_strict(db_, upd.get(), 11, payload_json);
        bind_text_strict(db_, upd.get(), 12, now);
        bind_text_strict(db_, upd.get(), 13, input.record_id);
        if (sqlite3_step(upd.get()) != SQLITE_DONE) {
            throw std::runtime_error(std::string("SQLite update error: ") + sqlite3_errmsg(db_));
        }
    }

    return is_new;
}

std::vector<TrackedRecord> TrackerStore::list_records(const ListQuery& query) const {
    std::string sql = "SELECT record_id, record_type, title, agency, naics_code, amount,"
                      "recipient_or_set_aside, deadline_or_date, url, score, tier,"
                      "reasons_json, payload_json, first_seen_at, last_seen_at, emailed_at, status "
                      "FROM records WHERE score >= ?";
    bool filter_type = (query.record_type != "all" && !query.record_type.empty());
    if (filter_type) sql += " AND record_type = ?";
    if (query.only_unemailed) sql += " AND emailed_at IS NULL";
    sql += " ORDER BY score DESC, amount DESC, last_seen_at DESC LIMIT ?;";

    StmtGuard stmt(db_, sql.c_str());
    int idx = 1;
    sqlite3_bind_int(stmt.get(), idx++, query.min_score);
    if (filter_type) {
        bind_text_strict(db_, stmt.get(), idx++, query.record_type);
    }
    sqlite3_bind_int(stmt.get(), idx, query.limit);

    std::vector<TrackedRecord> rows;
    while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        rows.push_back(row_to_record(stmt.get()));
    }
    return rows;
}

std::optional<TrackedRecord> TrackerStore::get_record(const std::string& record_id) const {
    StmtGuard stmt(db_, "SELECT record_id, record_type, title, agency, naics_code, amount,"
                        "recipient_or_set_aside, deadline_or_date, url, score, tier,"
                        "reasons_json, payload_json, first_seen_at, last_seen_at, emailed_at, status "
                        "FROM records WHERE record_id = ? LIMIT 1;");
    bind_text_strict(db_, stmt.get(), 1, record_id);
    if (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        return row_to_record(stmt.get());
    }
    return std::nullopt;
}

void TrackerStore::mark_emailed(const std::vector<std::string>& record_ids) {
    if (record_ids.empty()) return;
    std::string now = lastelle::utc_timestamp_now();
    exec_sql("BEGIN IMMEDIATE;");
    try {
        StmtGuard stmt(db_, "UPDATE records SET emailed_at = ? WHERE record_id = ?;");
        for (const auto& id : record_ids) {
            sqlite3_reset(stmt.get());
            sqlite3_clear_bindings(stmt.get());
            bind_text_strict(db_, stmt.get(), 1, now);
            bind_text_strict(db_, stmt.get(), 2, id);
            if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
                throw std::runtime_error(std::string("SQLite mark_emailed error: ") + sqlite3_errmsg(db_));
            }
        }
        exec_sql("COMMIT;");
    } catch (...) {
        exec_sql("ROLLBACK;");
        throw;
    }
}

bool TrackerStore::update_status(const StatusUpdateSpec& spec) {
    StmtGuard stmt(db_, "UPDATE records SET status = ? WHERE record_id = ?;");
    bind_text_strict(db_, stmt.get(), 1, spec.status);
    bind_text_strict(db_, stmt.get(), 2, spec.record_id);
    if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
        throw std::runtime_error(std::string("SQLite status update error: ") + sqlite3_errmsg(db_));
    }
    return sqlite3_changes(db_) > 0;
}

void TrackerStore::log_run(const RunLogEntry& entry) {
    std::string now = lastelle::utc_timestamp_now();
    StmtGuard stmt(db_, "INSERT INTO runs (run_at, sam_fetched, sam_new, prime_fetched, prime_new, email_sent, notes) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?);");
    bind_text_strict(db_, stmt.get(), 1, now);
    sqlite3_bind_int(stmt.get(), 2, entry.sam_fetched);
    sqlite3_bind_int(stmt.get(), 3, entry.sam_new);
    sqlite3_bind_int(stmt.get(), 4, entry.prime_fetched);
    sqlite3_bind_int(stmt.get(), 5, entry.prime_new);
    sqlite3_bind_int(stmt.get(), 6, entry.email_sent ? 1 : 0);
    bind_text_strict(db_, stmt.get(), 7, entry.notes);
    if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
        throw std::runtime_error(std::string("SQLite run log error: ") + sqlite3_errmsg(db_));
    }
}

}
