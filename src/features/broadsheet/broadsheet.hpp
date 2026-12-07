#pragma once

#include "domain.hpp"

#include <string>
#include <vector>

namespace brief {

struct BroadsheetInput {
    std::vector<TrackedRecord> sam_items;
    std::vector<TrackedRecord> prime_items;
    SimpleDate edition_date;
    std::vector<std::string> notes;
    VetStats vet_stats;
    RevenueGoals revenue_goals;
    std::string recipient_email = "damien@lastelle.ai";
    std::string assets_dir = "assets";
    bool use_cid = false;
};

struct BroadsheetOutput {
    std::string subject;
    std::string plain_text;
    std::string html;
    std::string edition_sha3_512;
};

BroadsheetOutput render_broadsheet(const BroadsheetInput& input);

}
