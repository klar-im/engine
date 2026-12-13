// Unit tests for the event store's schema migration and the structural-offset
// column (TASK-388). Links event_store.cpp + sqlite3 only — no engine, no milter.
//
// The migration is the part that needs proving: before TASK-388 the schema was
// CREATE TABLE IF NOT EXISTS and nothing else, so a new column would have broken
// every already-deployed database. The tests below open a database written by the
// OLD code and require it to keep working.

#include "event_store.h"
#include "sent_history.h"

#include <sqlite3.h>

#include <chrono>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

namespace {
int g_fail = 0, g_checks = 0;
void check(bool c, const char* what) {
  ++g_checks;
  if (!c) { ++g_fail; std::printf("  [FAIL] %s\n", what); }
}

// Exactly the schema the pre-migration code created: no fired_offsets, and
// user_version left at its default 0.
const char* kLegacyDdl = R"SQL(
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
    score_gibberish  REAL    NOT NULL,
    label            TEXT    NOT NULL,
    action           TEXT    NOT NULL,
    latency_ms       REAL    NOT NULL,
    status           TEXT    NOT NULL,
    error_code       TEXT    NOT NULL,
    message_id_header TEXT   NOT NULL,
    event_id         TEXT    NOT NULL,
    policy_reason    TEXT    NOT NULL
);
CREATE TABLE IF NOT EXISTS feedback (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        TEXT NOT NULL,
    event_id  TEXT NOT NULL,
    verdict   TEXT NOT NULL,
    source    TEXT NOT NULL,
    reporter  TEXT NOT NULL
);
INSERT INTO events (ts, queue_id, mail_from, rcpt_count, bytes_seen, truncated,
    model_version, score_spam, score_regular, score_marketing, score_gibberish,
    label, action, latency_ms, status, error_code, message_id_header, event_id,
    policy_reason)
VALUES ('2026-01-01T00:00:00Z', 'OLD1', 'a@b.test', 1, 100, 0, 'v0',
        0.1, 0.9, 0.0, 0.0, 'regular', 'tag', 1.0, 'ok', '', '', 'old-event-1', 'ml');
)SQL";

void write_legacy_db(const std::string& path) {
  std::remove(path.c_str());
  sqlite3* db = nullptr;
  sqlite3_open(path.c_str(), &db);
  sqlite3_exec(db, kLegacyDdl, nullptr, nullptr, nullptr);
  sqlite3_close(db);
}

// Single-value query helpers, so the tests read as assertions rather than sqlite.
int int_query(const std::string& path, const char* sql) {
  sqlite3* db = nullptr;
  sqlite3_open(path.c_str(), &db);
  sqlite3_stmt* stmt = nullptr;
  int out = -1;
  if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) == SQLITE_OK &&
      sqlite3_step(stmt) == SQLITE_ROW) {
    out = sqlite3_column_int(stmt, 0);
  }
  sqlite3_finalize(stmt);
  sqlite3_close(db);
  return out;
}

std::string text_query(const std::string& path, const char* sql) {
  sqlite3* db = nullptr;
  sqlite3_open(path.c_str(), &db);
  sqlite3_stmt* stmt = nullptr;
  std::string out;
  if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) == SQLITE_OK &&
      sqlite3_step(stmt) == SQLITE_ROW) {
    const unsigned char* t = sqlite3_column_text(stmt, 0);
    if (t != nullptr) out = reinterpret_cast<const char*>(t);
  }
  sqlite3_finalize(stmt);
  sqlite3_close(db);
  return out;
}

klar::DecisionEvent sample_event(const std::string& id, const std::string& fired,
                                 const std::string& reason) {
  klar::DecisionEvent ev;
  ev.ts = "2026-07-30T12:00:00Z";
  ev.queue_id = "QID";
  ev.mail_from = "spammer@evil.test";
  ev.rcpt_count = 1;
  ev.bytes_seen = 2048;
  ev.model_version = "v1";
  ev.score_spam = 0.02f;      // the case that motivates the whole task:
  ev.score_regular = 0.90f;   // content says ham, a structural offset condemned
  ev.label = "spam";
  ev.action = "tag";
  ev.latency_ms = 12.5;
  ev.status = "ok";
  ev.event_id = id;
  ev.policy_reason = reason;
  ev.fired_offsets = fired;
  return ev;
}
}  // namespace

int main() {
  const std::string legacy = "/tmp/klar_event_store_legacy.sqlite3";
  const std::string fresh = "/tmp/klar_event_store_fresh.sqlite3";

  // 1. A database written by the OLD code must upgrade in place, keep its rows,
  //    and accept writes that use the new column.
  write_legacy_db(legacy);
  check(int_query(legacy, "PRAGMA user_version;") == 0, "legacy db starts at version 0");
  {
    klar::EventStore store;
    check(store.open(legacy), "legacy db opens");
    check(store.record(sample_event("new-event-1", "connect_ip_drop!", "structural")),
          "a post-migration write succeeds against an upgraded legacy db");
  }
  check(int_query(legacy, "PRAGMA user_version;") == 3, "legacy db is migrated to version 3");
  check(int_query(legacy,
        "SELECT COUNT(*) FROM pragma_table_info('events') WHERE name='score_gibberish';") == 0,
        "v2 drops the gibberish score: the engine's scores are three classes (TASK-540)");
  check(int_query(legacy, "SELECT COUNT(*) FROM events;") == 2,
        "the pre-existing row survived the migration");
  check(int_query(legacy,
        "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND tbl_name='events' "
        "AND name IN ('idx_events_ts','idx_events_action','idx_events_status',"
        "'idx_events_policy_reason','idx_events_event_id');") == 5,
        "v2's table rebuild recreates every index, the unique event_id one included");
  check(text_query(legacy,
        "SELECT fired_offsets FROM events WHERE event_id='old-event-1';").empty(),
        "a historical row reads as empty, not NULL");
  check(text_query(legacy,
        "SELECT fired_offsets FROM events WHERE event_id='new-event-1';") ==
        "connect_ip_drop!", "the new row records which offset fired and that it flipped");

  // 2. Re-opening an already-migrated database is a no-op, not a second ALTER.
  {
    klar::EventStore store;
    check(store.open(legacy), "an already-migrated db re-opens");
    check(store.record(sample_event("new-event-2", "", "ml")), "and still accepts writes");
  }
  check(int_query(legacy, "PRAGMA user_version;") == 3, "version is unchanged on re-open");

  // 2a. Same for the v2 step: the column already dropped, the version still 1.
  const std::string half_v2 = "/tmp/klar_event_store_half_v2.sqlite3";
  write_legacy_db(half_v2);
  {
    sqlite3* db = nullptr;
    sqlite3_open(half_v2.c_str(), &db);
    sqlite3_exec(db,
                 "ALTER TABLE events ADD COLUMN fired_offsets TEXT NOT NULL DEFAULT '';"
                 "ALTER TABLE events DROP COLUMN score_gibberish;"
                 "PRAGMA user_version = 1;",
                 nullptr, nullptr, nullptr);
    sqlite3_close(db);
  }
  {
    klar::EventStore store;
    const bool opened = store.open(half_v2);
    check(opened, "a half-applied v2 migration does not wedge startup");
    if (opened) {
      check(store.record(sample_event("post-v2-crash", "", "ml")),
            "and the store works afterwards");
    }
  }
  check(int_query(half_v2, "PRAGMA user_version;") == 3,
        "the half-applied v2 db heals to the current version");

  // 2b. A crash between the ALTER and the version bump must not wedge startup.
  //     Simulate it: apply the ALTER by hand, leave user_version at 0, and require
  //     the next open to recover rather than die on "duplicate column".
  const std::string crashed = "/tmp/klar_event_store_crashed.sqlite3";
  write_legacy_db(crashed);
  {
    sqlite3* db = nullptr;
    sqlite3_open(crashed.c_str(), &db);
    sqlite3_exec(db, "ALTER TABLE events ADD COLUMN fired_offsets TEXT NOT NULL DEFAULT '';",
                 nullptr, nullptr, nullptr);
    sqlite3_close(db);
  }
  check(int_query(crashed, "PRAGMA user_version;") == 0,
        "the half-applied db still reads as version 0");
  {
    klar::EventStore store;
    const bool opened = store.open(crashed);
    check(opened, "a half-applied migration does not wedge startup");
    if (opened) {
      check(store.record(sample_event("post-crash", "connect_ip_drop!", "structural")),
            "and the store works afterwards");
    }
  }

  // 2c. A second process holding the write lock while this one migrates (two
  //     milter instances, the stress rig) makes the open wait, not fail: the
  //     store would otherwise run with no event store until the next restart.
  const std::string contended = "/tmp/klar_event_store_contended.sqlite3";
  write_legacy_db(contended);
  {
    sqlite3* other = nullptr;
    sqlite3_open(contended.c_str(), &other);
    sqlite3_exec(other, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr);
    std::thread release([other] {
      std::this_thread::sleep_for(std::chrono::milliseconds(300));
      sqlite3_exec(other, "COMMIT;", nullptr, nullptr, nullptr);
    });
    klar::EventStore store;
    const bool opened = store.open(contended);
    release.join();
    sqlite3_close(other);
    check(opened, "a migration that meets another writer's lock waits for it");
  }
  check(int_query(contended, "PRAGMA user_version;") == 3,
        "and the contended db reaches the current version");

  // 3. A fresh database must land on the SAME schema by the SAME path, so the two
  //    cannot drift.
  std::remove(fresh.c_str());
  {
    klar::EventStore store;
    check(store.open(fresh), "fresh db opens");
    check(store.record(sample_event("fresh-1", "sender_auth!", "structural")),
          "fresh db accepts a write");
  }
  check(int_query(fresh, "PRAGMA user_version;") == 3, "fresh db is at the current version");
  {
    klar::EventStore store;
    check(store.open(fresh), "fresh db re-opens");
    auto ev = sample_event("fresh-from", "", "ml");
    ev.from_email = "news@shop.example";
    check(store.record(ev), "a decision with a From address is recorded");
  }
  check(text_query(fresh, "SELECT from_email FROM events WHERE event_id='fresh-from';") ==
        "news@shop.example", "v3 records the From address a correction is keyed by (TASK-547)");
  check(int_query(fresh,
        "SELECT COUNT(*) FROM sqlite_master WHERE name='idx_feedback_reporter';") == 1,
        "v3 indexes feedback by reporter");
  check(int_query(legacy,
        "SELECT COUNT(*) FROM events WHERE event_id='old-event-1' AND from_email='';") == 1,
        "a historical row reads an empty From, not NULL");
  check(text_query(fresh, "SELECT fired_offsets FROM events WHERE event_id='fresh-1';") ==
        "sender_auth!", "fresh db records the offset");

  // 4. A DROP-driven junk is reconstructible from the event store alone: the
  //    scores say ham, so without these two columns the row is inexplicable.
  const std::string reason = text_query(legacy,
      "SELECT policy_reason FROM events WHERE event_id='new-event-1';");
  const std::string fired = text_query(legacy,
      "SELECT fired_offsets FROM events WHERE event_id='new-event-1';");
  const std::string label = text_query(legacy,
      "SELECT label FROM events WHERE event_id='new-event-1';");
  check(label == "spam" && reason == "structural" && fired == "connect_ip_drop!",
        "junked-at-score-0.02 row explains itself: structural, connect_ip_drop, flipped");

  // 5. The JSON log line carries it too, and only when something fired.
  const std::string json_fired = klar::event_to_json(
      sample_event("j1", "connect_ip_drop!", "structural"));
  check(json_fired.find("\"fired_offsets\":\"connect_ip_drop!\"") != std::string::npos,
        "json line carries fired_offsets");
  check(json_fired.find("\"policy_reason\":\"structural\"") != std::string::npos,
        "json line carries the structural policy_reason");
  const std::string json_plain = klar::event_to_json(sample_event("j2", "", "ml"));
  check(json_plain.find("fired_offsets") == std::string::npos,
        "no offset fired -> the key is omitted, the common line stays terse");

  // 6. What this server sent (TASK-509), read back for an inbound reply.
  //    Model-free: the engine's header parse is not needed to prove the lookup.
  {
    const std::string sent_db = "/tmp/klar_event_store_sent.sqlite3";
    std::remove(sent_db.c_str());
    klar::EventStore store;
    check(store.open(sent_db), "a fresh store opens with the sent tables");
    const std::string now = klar::now_rfc3339();
    check(store.record_sent(klar::normalize_message_id(" <abc.123@example.com> "), "user@example.com",
                            {"pat@correspondent.example", "team@other.example"}, now),
          "an authenticated submission is recorded");
    store.record_sent("def.456@example.com", "user@example.com", {"pat@correspondent.example"}, now);
    check(store.has_sent_message_id("abc.123@example.com"), "its Message-ID is held, normalized");
    check(store.sent_count("user@example.com", "pat@correspondent.example") == 2,
          "two messages to one address count twice");
    check(store.sent_count("user@example.com", "nobody@else.example") == 0,
          "an address never written to counts zero");

    const auto yes = [] { return true; };
    const auto no = [] { return false; };
    const std::vector<std::string> me = {"User@example.com"};

    const std::string pat = "pat@correspondent.example";
    const auto reply = klar::sent_history_for(store, {"<abc.123@example.com>", ""}, me, pat, yes);
    check(reply.phase2_match == 1 && reply.replied_to_own_sent == 1,
          "a reply naming our Message-ID, from an authenticated correspondent, is a reply to our own mail");
    check(reply.exact_send_count == 2, "and the send count rides on the same verdict");

    // THE SPOOF: every recipient knows the Message-ID, so the ID alone proves nothing.
    const auto spoofed = klar::sent_history_for(store, {"<abc.123@example.com>", ""}, me, pat, no);
    check(spoofed.phase2_match == 0 && spoofed.replied_to_own_sent == 0 && spoofed.exact_send_count == 0,
          "the right Message-ID without dmarc=pass earns nothing");
    const auto stranger = klar::sent_history_for(store, {"<abc.123@example.com>", ""}, me,
                                                 "stranger@elsewhere.example", yes);
    check(stranger.replied_to_own_sent == 0,
          "the right Message-ID from an address we never wrote to earns nothing, even with dmarc=pass");

    const auto by_reference = klar::sent_history_for(store, {"", "<def.456@example.com>"}, me, pat, yes);
    check(by_reference.replied_to_own_sent == 1, "the first References entry counts too");
    // Someone else started the thread; the direct parent, last in References, is ours.
    const std::string refs = "<root@outside.example> <def.456@example.com>";
    check(klar::last_reference(refs) == "<def.456@example.com>", "the direct parent is the last reference");
    const auto by_parent = klar::sent_history_for(store, {"", "<root@outside.example>",
                                                         klar::last_reference(refs)}, me, pat, yes);
    check(by_parent.replied_to_own_sent == 1, "a reply whose direct parent we sent matches");

    // THE FORGERY: an In-Reply-To naming an ID this server never sent earns
    // nothing here; only thread_headers, which the engine already caps.
    const auto forged = klar::sent_history_for(store, {"<made.up@example.com>", "<also.made.up@x>"}, me,
                                               "pat@correspondent.example", no);
    check(forged.phase2_match == 0 && forged.replied_to_own_sent == 0 && forged.exact_send_count == 0,
          "a forged In-Reply-To earns nothing beyond thread_headers");

    const auto verified = klar::sent_history_for(store, {}, me, "Pat@Correspondent.example", yes);
    check(verified.exact_send_count == 2 && verified.replied_to_own_sent == 0,
          "with dmarc=pass the count is the recipient's own, case-insensitive");

    bool asked = false;
    const auto multi = klar::sent_history_for(store, {}, {"user@example.com", "other@example.com"},
                                              "pat@correspondent.example", [&] { asked = true; return true; });
    check(multi.exact_send_count == 0 && !asked,
          "a multi-recipient message reads no one mailbox's history, and parses nothing for it");

    // An envelope sender and a login that differ are one submission, one write.
    check(store.record_sent("two.keys@example.com", std::vector<std::string>{"alias@example.com", "login"},
                            {"kim@friend.example"}, now) &&
              store.sent_count("alias@example.com", "kim@friend.example") == 1 &&
              store.sent_count("login", "kim@friend.example") == 1,
          "both keys of one submission are recorded by one call");

    // The retention bound: a row older than a year goes on the next write.
    store.record_sent("old@example.com", "user@example.com", {"old@friend.example"}, "2020-01-01T00:00:00.000Z");
    check(!store.has_sent_message_id("old@example.com") &&
              store.sent_count("user@example.com", "old@friend.example") == 0,
          "rows past the retention window are pruned on write");
    check(store.has_sent_message_id("abc.123@example.com"), "and recent ones stay");
  }

  std::printf("\n%d checks, %d failures\n", g_checks, g_fail);
  return g_fail == 0 ? 0 : 1;
}
