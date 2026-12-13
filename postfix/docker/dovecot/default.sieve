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
