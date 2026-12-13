# Klar filing rules for Stalwart, as a per-account Sieve script.
#
# klar-milterd stamps X-Klar-Label (spam|regular) and X-Klar-Class
# (regular|marketing|spam) on every message Stalwart runs through it
# (stalwart/config/mta-milter.json). Stalwart's own junk decision is a flag its
# built-in filter sets before milters run, so a header cannot un-junk anything
# and filing on the milter's verdict has to happen where Stalwart files per
# account: the account's active Sieve script, run at delivery
# (crates/email/src/sieve/ingest.rs). This is that script.
#
# The spam LABEL wins: a spam-labelled message goes to Junk even if its class
# was marketing. Same rules as postfix/packaging/klar.sieve for Dovecot; only
# the mailbox addressing differs (model-lab/test_filing.py replays real mail
# through all three copies and fails when they disagree).
#
# Mail an applicant-tracking system sends to a candidate (an interview
# invitation, scheduling, an application receipt) stays in the Inbox whatever
# its class: its templates read as marketing to the model, and a recruiter's
# invitation filed there goes unseen. It is recognised by a header the ATS
# writes (Ashby's X-Ashby-Stage, Lever's X-Lever-Msgid) or by its candidate-mail
# host, and only without List-Unsubscribe, which 69 of 70 real candidate mails
# lacked and a bulk sender to Gmail or Yahoo must carry. The cost of a sender
# faking the marker is an Inbox delivery instead of Marketing, never an escape
# from Junk. `:specialuse` finds the Junk
# folder whatever it is called ("Junk", "Junk Mail", "Spam") and falls back to
# creating the named one, so no per-account folder naming is assumed.
#
# The special-use value is "junk", not RFC 8579's "\Junk": Stalwart 0.16.18
# matches the role name without the backslash (crates/types/src/special_use.rs
# SpecialUse::parse), and with "\\Junk" the lookup fails silently and :create
# makes a second folder called "Junk" beside the real one. Observed on klar.im
# on 2026-09-13; this script is Stalwart's, so it speaks Stalwart's spelling.
#
# Install: stalwart/scripts/apply.py publishes it as the global user script
# "klar"; stalwart/scripts/sieve_activate.py activates a one-line
# `include :global "klar"` on each mailbox that should file (never on a
# collection mailbox whose contents are the point). Or paste it into the
# account's own filters over ManageSieve / the webmail.

require ["fileinto", "special-use", "mailbox"];

if header :is "X-Klar-Label" "spam" {
    fileinto :specialuse "junk" :create "Junk";
} elsif allof (header :is "X-Klar-Class" "marketing",
               not exists "List-Unsubscribe",
               anyof (exists "X-Ashby-Stage", exists "X-Lever-Msgid",
                      address :domain :is "from" ["ashbyhq.com", "hire.lever.co"],
                      address :domain :matches "from" [
                          "greenhouse-mail.io", "*.greenhouse-mail.io",
                          "teamtailor-mail.com", "*.teamtailor-mail.com",
                          "workablemail.com", "*.workablemail.com",
                          "myworkday.com", "*.myworkday.com"])) {
    keep;
} elsif header :is "X-Klar-Class" "marketing" {
    fileinto :create "Marketing";
}
