#pragma once

#include "domain.hpp"

#include <string>
#include <vector>

namespace brief {

struct ScoreResult {
    int score = 0;
    std::string tier = "LOW";
    std::string pathway = "BID_PRIME";
    std::string speed = "STANDARD";
    std::vector<std::string> lanes;
    std::vector<std::string> reasons;
    std::vector<std::string> matched_keywords;
    std::vector<std::string> match_provenance;
    bool excluded = false;
    std::string rejection_reason;
};

struct MatchHit {
    std::string phrase;
    std::string match_kind;
};

struct TextMatchQuery {
    std::string haystack;
    std::vector<std::string> phrases;
};

std::vector<MatchHit> find_phrase_matches(const TextMatchQuery& query);
ScoreResult evaluate_sam_opportunity(const SamRecord& record, const AppConfig& cfg, const SimpleDate& today);
ScoreResult evaluate_prime_award(const PrimeRecord& record, const AppConfig& cfg);

}
