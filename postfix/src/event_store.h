#pragma once
#include <mutex>
#include <string>
#include <vector>

struct sqlite3;

namespace klar {

struct DecisionEvent {
    std::string ts;              // RFC3339
    std::string queue_id;
    std::string mail_from;
    int rcpt_count = 0;
    int64_t bytes_seen = 0;
    bool truncated = false;
    std::string model_version;
    float score_spam = 0;
    float score_regular = 0;
    float score_marketing = 0;
    std::string label;           // "spam" or "regular"
    std::string action;          // "tag", "reject", "bypass"
    double latency_ms = 0;
    std::string status;          // "ok" or "error"
    std::string error_code;      // "E_NONE", "E_ENGINE_LOAD", "E_EVENT_STORE" (a submission not recorded), etc.
    std::string message_id_header;
    std::string event_id;        // UUIDv4
    std::string policy_reason;   // "ml", "structural", "allowlist_sender", etc.
    // Which structural offsets fired, comma-separated, "!" marking the one that
    // flipped the verdict (TASK-388). Straight from the engine fold, so a junked
    // message with a near-zero content score is explainable after the fact
    // instead of reading as an inexplicable "ml" decision.
    std::string fired_offsets;
    // The From header's address, lowercased (TASK-547). A feedback row names
    // its decision by event_id, so this is what turns a user's Junk move into
    // a correction about a sender.
    std::string from_email;
};

struct FeedbackEvent {
    std::string ts;
    std::string event_id;    // references DecisionEvent.event_id
    std::string verdict;     // "spam" or "ham"
    std::string source;      // "sieve", "cli", "api", "jmap"
    std::string reporter;    // the mailbox that moved it (IMAP/JMAP login) or empty
};

class EventStore {
public:
    EventStore();
    ~EventStore();

    bool open(const std::string& path);
    bool record(const DecisionEvent& event);
    bool record_feedback(const FeedbackEvent& fb);
    // What this server sent (TASK-509): one authenticated submission's
    // Message-ID (normalized, sent_history.h) and its recipients, counted per
    // (sender login, recipient), both lowercased by the caller. Rows older than
    // kSentRetentionDays go on the same write, so the tables are bounded by a
    // year of the server's own outbound mail.
    // `senders` are the keys of one submission (envelope sender and login) and
    // are written in one transaction, so a failure leaves no partial record.
    bool record_sent(const std::string& message_id, const std::vector<std::string>& senders,
                     const std::vector<std::string>& rcpts, const std::string& ts);
    bool record_sent(const std::string& message_id, const std::string& sender,
                     const std::vector<std::string>& rcpts, const std::string& ts) {
        return record_sent(message_id, std::vector<std::string>{sender}, rcpts, ts);
    }
    bool has_sent_message_id(const std::string& message_id);
    int sent_count(const std::string& sender, const std::string& rcpt);
    void close();
    bool is_open() const;

private:
    sqlite3* db_ = nullptr;
    mutable std::mutex mutex_;
    bool ensure_schema();
    bool apply_migrations();
};

// Generate a UUIDv4 string
std::string generate_uuid();

// Get current time as RFC3339 string with millis
std::string now_rfc3339();

// Format a DecisionEvent as JSON for stdout logging
std::string event_to_json(const DecisionEvent& event);

} // namespace klar
