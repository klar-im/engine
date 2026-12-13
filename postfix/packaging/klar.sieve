# Klar filing rules for Dovecot (global LMTP-delivery script).
#
# Install as a sieve_before script so it runs on every delivery, e.g. in
# dovecot.conf:
#
#   plugin {
#     sieve_before = /etc/dovecot/sieve/klar.sieve
#   }
#
# and create the target mailboxes in the inbox namespace:
#
#   namespace inbox {
#     mailbox Junk      { auto = subscribe  special_use = \Junk }
#     mailbox Marketing { auto = subscribe }
#   }
#
# The milter stamps X-Klar-Label (spam|regular) and X-Klar-Class
# (regular|marketing|spam, the 3-class argmax). The spam LABEL wins:
# a spam-labelled message goes to Junk even if its class was marketing.
#
# Mail an applicant-tracking system sends to a candidate stays in the Inbox
# whatever its class, when it carries the ATS's own header or comes from its
# candidate-mail host and has no List-Unsubscribe. The same rule, and why, is
# in stalwart/sieve/klar.sieve.

require ["fileinto"];

if header :is "X-Klar-Label" "spam" {
    fileinto "Junk";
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
    fileinto "Marketing";
}
