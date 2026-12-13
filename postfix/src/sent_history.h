#pragma once
#include <functional>
#include <string>
#include <vector>

// What this server sent, read back for an inbound message (TASK-509). The
// engine has taken these three caller-state facts since #888; the milter
// handed it zeros because it never knew what its own users sent. Recording is
// EventStore::record_sent, on an authenticated submission (milter_server.cpp).

namespace klar {

class EventStore;

struct SentHistory {
    int phase2_match = 0;         // the reply names a Message-ID we sent
    int replied_to_own_sent = 0;  // the same fact: every ID in the table is ours
    int exact_send_count = 0;     // times the recipient wrote to this From address
};

// A Message-ID as both sides store it: surrounding whitespace and one pair of
// angle brackets removed. Case kept: the left part is case-sensitive (RFC 5322).
std::string normalize_message_id(const std::string& id);

// The last <...> of a References header value, empty when there is none.
std::string last_reference(const std::string& references);

// The caller state for one inbound message. `parent_ids` are the IDs a reply
// names: In-Reply-To and the first References entry from the engine's own
// header parse, and the last References entry (the direct parent) beside them.
// A forged In-Reply-To naming an ID we never sent matches nothing. But every
// recipient of a mail we did send knows its ID, so a match alone is no proof of
// who is replying: it counts only when the receiver verified the From address
// (`dmarc_pass`) AND a recipient has written to that address (the Apple side's
// ownSentMatch AND receivedSenderIdentityAuthenticated). The send count rides on
// the same verdict, asked at most once, and only for a single recipient, whose
// mailbox the history is.
SentHistory sent_history_for(EventStore& store,
                             const std::vector<std::string>& parent_ids,
                             const std::vector<std::string>& rcpt_to,
                             const std::string& from_email,
                             const std::function<bool()>& dmarc_pass);

} // namespace klar
