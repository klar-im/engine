#include "event_store.h"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <random>
#include <sstream>

#include <sqlite3.h>

namespace klar {

// ---------------------------------------------------------------------------
// EventStore
// ---------------------------------------------------------------------------

EventStore::EventStore() = default;

EventStore::~EventStore() { close(); }

bool EventStore::open(const std::string& path) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (db_) return false;

    int rc = sqlite3_open(path.c_str(), &db_);
    if (rc != SQLITE_OK) {
        if (db_) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        return false;
    }

    // Wait for another writer (a second milter instance, the stress rig)
    // instead of failing the open on SQLITE_BUSY, which would leave this
    // process with no event store until it restarts.
    sqlite3_busy_timeout(db_, 5000);

    // Enable WAL mode for better concurrent read performance.
    sqlite3_exec(db_, "PRAGMA journal_mode=WAL;", nullptr, nullptr, nullptr);

    if (!ensure_schema()) {
        sqlite3_close(db_);
        db_ = nullptr;
        return false;
    }

    return true;
}

// Schema version of the CURRENT code. Bump it and add a case to apply_migrations
// whenever the events/feedback tables change.
static constexpr int kSchemaVersion = 3;

bool EventStore::ensure_schema() {
    // No score_gibberish here, though v2 drops it: a fresh database then skips
    // v2's DROP COLUMN, which SQLite before 3.35 (Debian 11, YunoHost 11)
    // refuses, and which would leave a fresh install with no event store.
    const char* ddl = R"SQL(
CREATE TABLE IF NOT EXISTS events (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    ts               TEXT    NOT NULL,
    queue_id         TEXT    NOT NULL,
    mail_from        TEXT    NOT NULL,
    rcpt_count       INTEGER NOT NULL,
    bytes_seen       INTEGER NOT NULL,
    truncated        INTEGER NOT NULL,
    model_version    TEXT    NOT NULL,
    score_spam       REAL    NOT NULL,
    score_regular    REAL    NOT NULL,
    score_marketing  REAL    NOT NULL,
    label            TEXT    NOT NULL,
    action           TEXT    NOT NULL,
    latency_ms       REAL    NOT NULL,
    status           TEXT    NOT NULL,
    error_code       TEXT    NOT NULL,
    message_id_header TEXT   NOT NULL,
    event_id         TEXT    NOT NULL,
    policy_reason    TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_ts            ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_action        ON events(action);
CREATE INDEX IF NOT EXISTS idx_events_status        ON events(status);
CREATE INDEX IF NOT EXISTS idx_events_policy_reason ON events(policy_reason);
CREATE UNIQUE INDEX IF NOT EXISTS idx_events_event_id ON events(event_id);

CREATE TABLE IF NOT EXISTS feedback (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        TEXT NOT NULL,
    event_id  TEXT NOT NULL,
    verdict   TEXT NOT NULL,
    source    TEXT NOT NULL,
    reporter  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_feedback_event_id ON feedback(event_id);
CREATE INDEX IF NOT EXISTS idx_feedback_ts       ON feedback(ts);
-- One mailbox's corrections read back (TASK-547). NOCASE, because the lookup
-- compares `reporter = ? COLLATE NOCASE` (Dovecot hands the login as typed)
-- and SQLite uses an index only under the comparison's own collation: a
-- BINARY index here is a full scan of feedback on every message.
CREATE INDEX IF NOT EXISTS idx_feedback_reporter ON feedback(reporter COLLATE NOCASE);
-- What this server sent (TASK-509). New tables, so IF NOT EXISTS on every open
-- is the whole migration: no version, and an old build simply never reads them.
CREATE TABLE IF NOT EXISTS sent_message_ids (
    message_id TEXT PRIMARY KEY,
    sent_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sent_message_ids_sent_at ON sent_message_ids(sent_at);
CREATE TABLE IF NOT EXISTS sent_recipients (
    sender  TEXT    NOT NULL,
    rcpt    TEXT    NOT NULL,
    count   INTEGER NOT NULL,
    last_at TEXT    NOT NULL,
    PRIMARY KEY (sender, rcpt)
);
CREATE INDEX IF NOT EXISTS idx_sent_recipients_last_at ON sent_recipients(last_at);
)SQL";

    char* err_msg = nullptr;
    int rc = sqlite3_exec(db_, ddl, nullptr, nullptr, &err_msg);
    if (rc != SQLITE_OK) {
        if (err_msg) sqlite3_free(err_msg);
        return false;
    }
    return apply_migrations();
}

// Bring an existing database up to kSchemaVersion (TASK-388).
//
// Before this, the schema was CREATE TABLE IF NOT EXISTS and nothing else, so
// adding a column would have broken every deployed database: the table already
// exists, IF NOT EXISTS skips it, and the next INSERT names a column that is not
// there. Hence the version ladder — and hence the DDL above deliberately does NOT
// carry the new columns, so a fresh database and an upgraded one reach an
// IDENTICAL schema by the same path instead of two paths that can drift.
// 1 if `table` already has `column`, 0 if not, -1 if SQLite could not say. Used
// to make a step idempotent, so a database left half-migrated by an older build
// (or any interrupted run) heals on the next open instead of failing forever on
// "duplicate column name". An error is not an answer: v2 reads "absent" as
// "already dropped", so reading an error as absent would bump the version over
// a column still there, and every later INSERT would fail on its NOT NULL.
static int column_exists(sqlite3* db, const char* table, const char* column) {
    const std::string sql = std::string("PRAGMA table_info(") + table + ");";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) return -1;
    int found = 0;
    int rc = SQLITE_ROW;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const unsigned char* name = sqlite3_column_text(stmt, 1);  // 1 = column name
        if (name != nullptr && std::strcmp(reinterpret_cast<const char*>(name), column) == 0) {
            found = 1;
            break;
        }
    }
    sqlite3_finalize(stmt);
    if (found == 0 && rc != SQLITE_DONE) return -1;
    return found;
}

bool EventStore::apply_migrations() {
    int version = 0;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "PRAGMA user_version;", -1, &stmt, nullptr) != SQLITE_OK) {
        return false;
    }
    if (sqlite3_step(stmt) == SQLITE_ROW) version = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);

    if (version >= kSchemaVersion) return true;

    // Each step is idempotent-by-version and applied in order.
    const char* migrations[] = {
        // v1: record WHICH structural offsets fired (TASK-388). Defaulted rather
        // than nullable so every historical row reads as "no offsets recorded"
        // instead of NULL, which a reader would have to special-case.
        "ALTER TABLE events ADD COLUMN fired_offsets TEXT NOT NULL DEFAULT '';",
        // v2: the engine's scores are three classes (TASK-540). The gibberish
        // score was 0 on every row a three-class model wrote, which is every
        // row since gen3-v6 reached the box on the store's first days. A table
        // rebuild, not DROP COLUMN: SQLite before 3.35 (Debian 11, YunoHost 11)
        // refuses DROP COLUMN, and the milter links the system libsqlite3.
        R"SQL(
CREATE TABLE events_v2 (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    ts               TEXT    NOT NULL,
    queue_id         TEXT    NOT NULL,
    mail_from        TEXT    NOT NULL,
    rcpt_count       INTEGER NOT NULL,
    bytes_seen       INTEGER NOT NULL,
    truncated        INTEGER NOT NULL,
    model_version    TEXT    NOT NULL,
    score_spam       REAL    NOT NULL,
    score_regular    REAL    NOT NULL,
    score_marketing  REAL    NOT NULL,
    label            TEXT    NOT NULL,
    action           TEXT    NOT NULL,
    latency_ms       REAL    NOT NULL,
    status           TEXT    NOT NULL,
    error_code       TEXT    NOT NULL,
    message_id_header TEXT   NOT NULL,
    event_id         TEXT    NOT NULL,
    policy_reason    TEXT    NOT NULL,
    fired_offsets    TEXT    NOT NULL DEFAULT ''
);
INSERT INTO events_v2 SELECT
    id, ts, queue_id, mail_from, rcpt_count, bytes_seen, truncated, model_version,
    score_spam, score_regular, score_marketing, label, action, latency_ms, status,
    error_code, message_id_header, event_id, policy_reason, fired_offsets
FROM events;
DROP TABLE events;
ALTER TABLE events_v2 RENAME TO events;
CREATE INDEX idx_events_ts            ON events(ts);
CREATE INDEX idx_events_action        ON events(action);
CREATE INDEX idx_events_status        ON events(status);
CREATE INDEX idx_events_policy_reason ON events(policy_reason);
CREATE UNIQUE INDEX idx_events_event_id ON events(event_id);
)SQL",
        // v3: the From address, so a feedback row (which names its decision by
        // event_id) says which sender the user corrected (TASK-547). The
        // reporter index is in the DDL above with the other indexes: IF NOT
        // EXISTS on every open, so it needs no version.
        "ALTER TABLE events ADD COLUMN from_email TEXT NOT NULL DEFAULT '';",
    };
    // The column each step adds (applied when present) or drops (applied when
    // absent), read for the idempotency check below.
    const char* step_column[] = {"fired_offsets", "score_gibberish", "from_email"};
    const bool step_adds[] = {true, false, true};

    // Two guards, because a schema migration gets exactly one chance to be wrong.
    // (1) Each step runs in a transaction WITH its version bump: SQLite's DDL is
    //     transactional, so a crash between the two rolls both back rather than
    //     leaving a database whose schema and version disagree.
    // (2) Each step is idempotent anyway, so a database ALREADY left in that state
    //     -- by an older build, or any interrupted run -- heals on the next open
    //     instead of failing on "duplicate column name" forever. Without (2) a
    //     single badly-timed kill would be a permanently dead daemon.
    // (3) The idempotency check runs inside the write transaction, so a second
    //     process opening the same file cannot migrate between check and step
    //     (open()'s busy timeout makes it wait for the first).
    for (int v = version; v < kSchemaVersion; ++v) {
        if (sqlite3_exec(db_, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK) {
            return false;
        }
        const int present = column_exists(db_, "events", step_column[v]);
        if (present < 0) {  // never guessed: the open fails and is retried
            sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
            return false;
        }
        const bool already_applied = step_adds[v] ? present == 1 : present == 0;
        const std::string step = std::string(already_applied ? "" : migrations[v]) +
                                 "PRAGMA user_version = " + std::to_string(v + 1) +
                                 ";COMMIT;";
        char* err_msg = nullptr;
        if (sqlite3_exec(db_, step.c_str(), nullptr, nullptr, &err_msg) != SQLITE_OK) {
            if (err_msg) sqlite3_free(err_msg);
            sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
            return false;
        }
    }
    return true;
}

bool EventStore::record(const DecisionEvent& event) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return false;

    const char* sql = R"SQL(
INSERT INTO events (
    ts, queue_id, mail_from, rcpt_count, bytes_seen, truncated,
    model_version, score_spam, score_regular, score_marketing,
    label, action, latency_ms, status, error_code,
    message_id_header, event_id, policy_reason, fired_offsets, from_email
) VALUES (
    ?1, ?2, ?3, ?4, ?5, ?6,
    ?7, ?8, ?9, ?10,
    ?11, ?12, ?13, ?14, ?15,
    ?16, ?17, ?18, ?19, ?20
);
)SQL";

    sqlite3_stmt* stmt = nullptr;
    int rc = sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr);
    if (rc != SQLITE_OK) return false;

    sqlite3_bind_text(stmt, 1, event.ts.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, event.queue_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, event.mail_from.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 4, event.rcpt_count);
    sqlite3_bind_int64(stmt, 5, event.bytes_seen);
    sqlite3_bind_int(stmt, 6, event.truncated ? 1 : 0);
    sqlite3_bind_text(stmt, 7, event.model_version.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_double(stmt, 8, static_cast<double>(event.score_spam));
    sqlite3_bind_double(stmt, 9, static_cast<double>(event.score_regular));
    sqlite3_bind_double(stmt, 10, static_cast<double>(event.score_marketing));
    sqlite3_bind_text(stmt, 11, event.label.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 12, event.action.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_double(stmt, 13, event.latency_ms);
    sqlite3_bind_text(stmt, 14, event.status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 15, event.error_code.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 16, event.message_id_header.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 17, event.event_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 18, event.policy_reason.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 19, event.fired_offsets.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 20, event.from_email.c_str(), -1, SQLITE_TRANSIENT);

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    return rc == SQLITE_DONE;
}

bool EventStore::record_feedback(const FeedbackEvent& fb) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return false;

    const char* sql = R"SQL(
INSERT INTO feedback (ts, event_id, verdict, source, reporter)
VALUES (?1, ?2, ?3, ?4, ?5);
)SQL";

    sqlite3_stmt* stmt = nullptr;
    int rc = sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr);
    if (rc != SQLITE_OK) return false;

    sqlite3_bind_text(stmt, 1, fb.ts.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, fb.event_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, fb.verdict.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, fb.source.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, fb.reporter.c_str(), -1, SQLITE_TRANSIENT);

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE;
}

// A year: long enough that a reply to last spring's mail still matches, short
// enough that the tables stay a year of one server's outbound mail.
static constexpr int kSentRetentionDays = 365;

bool EventStore::record_sent(const std::string& message_id, const std::vector<std::string>& senders,
                             const std::vector<std::string>& rcpts, const std::string& ts) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return false;
    if (sqlite3_exec(db_, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK) return false;
    bool ok = true;
    auto run = [&](const char* sql, const std::vector<std::string>& args) {
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) { ok = false; return; }
        for (size_t i = 0; i < args.size(); ++i) {
            sqlite3_bind_text(stmt, static_cast<int>(i + 1), args[i].c_str(), -1, SQLITE_TRANSIENT);
        }
        if (sqlite3_step(stmt) != SQLITE_DONE) ok = false;
        sqlite3_finalize(stmt);
    };
    if (!message_id.empty()) {
        run("INSERT OR IGNORE INTO sent_message_ids (message_id, sent_at) VALUES (?1, ?2);",
            {message_id, ts});
    }
    for (const auto& sender : senders) {
        for (const auto& rcpt : rcpts) {
            if (rcpt.empty() || sender.empty()) continue;
            run("INSERT INTO sent_recipients (sender, rcpt, count, last_at) VALUES (?1, ?2, 1, ?3) "
                "ON CONFLICT(sender, rcpt) DO UPDATE SET count = count + 1, last_at = ?3;",
                {sender, rcpt, ts});
        }
    }
    const std::string cutoff = "strftime('%Y-%m-%dT%H:%M:%S', 'now', '-" +
                               std::to_string(kSentRetentionDays) + " days')";
    run(("DELETE FROM sent_message_ids WHERE sent_at < " + cutoff + ";").c_str(), {});
    run(("DELETE FROM sent_recipients WHERE last_at < " + cutoff + ";").c_str(), {});
    sqlite3_exec(db_, ok ? "COMMIT;" : "ROLLBACK;", nullptr, nullptr, nullptr);
    return ok;
}

bool EventStore::has_sent_message_id(const std::string& message_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_ || message_id.empty()) return false;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT 1 FROM sent_message_ids WHERE message_id = ?1;",
                           -1, &stmt, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(stmt, 1, message_id.c_str(), -1, SQLITE_TRANSIENT);
    const bool found = sqlite3_step(stmt) == SQLITE_ROW;
    sqlite3_finalize(stmt);
    return found;
}

int EventStore::sent_count(const std::string& sender, const std::string& rcpt) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return 0;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT count FROM sent_recipients WHERE sender = ?1 AND rcpt = ?2;",
                           -1, &stmt, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_text(stmt, 1, sender.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, rcpt.c_str(), -1, SQLITE_TRANSIENT);
    const int n = sqlite3_step(stmt) == SQLITE_ROW ? sqlite3_column_int(stmt, 0) : 0;
    sqlite3_finalize(stmt);
    return n;
}

void EventStore::close() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

bool EventStore::is_open() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return db_ != nullptr;
}

// ---------------------------------------------------------------------------
// Free functions
// ---------------------------------------------------------------------------

std::string generate_uuid() {
    unsigned char buf[16];

    std::ifstream urandom("/dev/urandom", std::ios::binary);
    if (!urandom.read(reinterpret_cast<char*>(buf), sizeof(buf))) {
        // Fallback (urandom unavailable): never emit the degenerate all-zero
        // UUID — it collides on the events table's unique index and silently
        // stops event logging. Seed from the high-res clock (so it is never
        // constant) and mix in whatever entropy random_device offers.
        uint64_t hi = static_cast<uint64_t>(
            std::chrono::high_resolution_clock::now().time_since_epoch().count());
        uint64_t lo = hi * 0x9E3779B97F4A7C15ull;
        try {
            std::random_device rd;
            hi ^= (static_cast<uint64_t>(rd()) << 32) ^ rd();
            lo ^= (static_cast<uint64_t>(rd()) << 32) ^ rd();
        } catch (...) {
            // random_device unavailable too — clock seed alone still avoids zero.
        }
        std::memcpy(buf, &hi, sizeof(hi));
        std::memcpy(buf + 8, &lo, sizeof(lo));
    }

    // Set version 4 (bits 12-15 of time_hi_and_version).
    buf[6] = (buf[6] & 0x0F) | 0x40;
    // Set variant 1 (bits 6-7 of clock_seq_hi_and_reserved).
    buf[8] = (buf[8] & 0x3F) | 0x80;

    char out[37];
    std::snprintf(out, sizeof(out),
                  "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                  buf[0], buf[1], buf[2], buf[3],
                  buf[4], buf[5],
                  buf[6], buf[7],
                  buf[8], buf[9],
                  buf[10], buf[11], buf[12], buf[13], buf[14], buf[15]);

    return std::string(out);
}

std::string now_rfc3339() {
    using namespace std::chrono;

    auto now = system_clock::now();
    auto ms = duration_cast<milliseconds>(now.time_since_epoch()) % 1000;
    auto tt = system_clock::to_time_t(now);

    std::tm utc{};
    gmtime_r(&tt, &utc);

    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
                  utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
                  utc.tm_hour, utc.tm_min, utc.tm_sec,
                  static_cast<int>(ms.count()));

    return std::string(buf);
}

// Escape a string for embedding in a JSON value.
static std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n";  break;
        case '\r': out += "\\r";  break;
        case '\t': out += "\\t";  break;
        default:
            if (static_cast<unsigned char>(c) < 0x20) {
                char hex[8];
                std::snprintf(hex, sizeof(hex), "\\u%04x", static_cast<unsigned>(c));
                out += hex;
            } else {
                out += c;
            }
            break;
        }
    }
    return out;
}

std::string event_to_json(const DecisionEvent& e) {
    std::ostringstream o;
    o << std::fixed;
    o << "{";
    o << "\"ts\":\"" << json_escape(e.ts) << "\"";
    o << ",\"queue_id\":\"" << json_escape(e.queue_id) << "\"";
    o << ",\"mail_from\":\"" << json_escape(e.mail_from) << "\"";
    o << ",\"rcpt_count\":" << e.rcpt_count;
    o << ",\"bytes_seen\":" << e.bytes_seen;
    o << ",\"truncated\":" << (e.truncated ? "true" : "false");
    o << ",\"model_version\":\"" << json_escape(e.model_version) << "\"";
    o << std::setprecision(6);
    o << ",\"score_spam\":" << e.score_spam;
    o << ",\"score_regular\":" << e.score_regular;
    o << ",\"score_marketing\":" << e.score_marketing;
    o << ",\"label\":\"" << json_escape(e.label) << "\"";
    o << ",\"action\":\"" << json_escape(e.action) << "\"";
    o << std::setprecision(3);
    o << ",\"latency_ms\":" << e.latency_ms;
    o << ",\"status\":\"" << json_escape(e.status) << "\"";
    o << ",\"error_code\":\"" << json_escape(e.error_code) << "\"";
    o << ",\"message_id_header\":\"" << json_escape(e.message_id_header) << "\"";
    o << ",\"event_id\":\"" << json_escape(e.event_id) << "\"";
    o << ",\"policy_reason\":\"" << json_escape(e.policy_reason) << "\"";
    // Only when something fired, so the common line stays as terse as it was.
    if (!e.fired_offsets.empty()) {
        o << ",\"fired_offsets\":\"" << json_escape(e.fired_offsets) << "\"";
    }
    o << "}";
    return o.str();
}

} // namespace klar
