#include "sent_history.h"
#include "event_store.h"

#include <algorithm>
#include <cctype>

namespace klar {

std::string normalize_message_id(const std::string& id) {
    size_t b = 0, e = id.size();
    while (b < e && std::isspace(static_cast<unsigned char>(id[b]))) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(id[e - 1]))) --e;
    if (e - b >= 2 && id[b] == '<' && id[e - 1] == '>') { ++b; --e; }
    return id.substr(b, e - b);
}

static std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string last_reference(const std::string& references) {
    const size_t close = references.rfind('>');
    if (close == std::string::npos) return {};
    const size_t open = references.rfind('<', close);
    if (open == std::string::npos) return {};
    return references.substr(open, close - open + 1);
}

SentHistory sent_history_for(EventStore& store,
                             const std::vector<std::string>& parent_ids,
                             const std::vector<std::string>& rcpt_to,
                             const std::string& from_email,
                             const std::function<bool()>& dmarc_pass) {
    SentHistory h;
    // One receiver verdict for both uses, asked at most once and only when
    // something below needs it.
    int verified = -1;
    const auto authenticated = [&] {
        if (verified < 0) verified = dmarc_pass() ? 1 : 0;
        return verified == 1;
    };
    // The parent veto needs an authenticated sender identity AND a sender we
    // have written to, as the Apple side does (ownSentMatch AND
    // receivedSenderIdentityAuthenticated): a Message-ID is known to every
    // recipient of that mail, so on its own it lets any of them spoof a From
    // with In-Reply-To to veto display-impersonation.
    bool parent_ours = false;
    for (const auto& id : parent_ids) {
        const std::string n = normalize_message_id(id);
        if (!n.empty() && store.has_sent_message_id(n)) { parent_ours = true; break; }
    }
    if (parent_ours && !from_email.empty()) {
        const std::string from = lower(from_email);
        bool correspondent = false;
        for (const auto& r : rcpt_to) {
            if (store.sent_count(lower(r), from) > 0) { correspondent = true; break; }
        }
        if (correspondent && authenticated()) {
            h.phase2_match = 1;
            h.replied_to_own_sent = 1;
        }
    }
    if (rcpt_to.size() == 1 && !from_email.empty()) {
        const int count = store.sent_count(lower(rcpt_to.front()), lower(from_email));
        if (count > 0 && authenticated()) h.exact_send_count = count;
    }
    return h;
}

} // namespace klar
