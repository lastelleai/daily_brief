#include "vetting_engine.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <set>
#include <vector>

namespace brief {

namespace {

struct TokenPair {
    std::string left;
    std::string right;
};

std::vector<std::string> tokenize_normalized(const std::string& input) {
    std::vector<std::string> tokens;
    std::string cur;
    for (char ch : input) {
        auto uch = static_cast<unsigned char>(ch);
        if (std::isalnum(uch) != 0) {
            cur.push_back(static_cast<char>(std::tolower(uch)));
        } else if (ch == '+' && !cur.empty()) {
            cur.push_back('+');
        } else if (!cur.empty()) {
            tokens.push_back(std::move(cur));
            cur.clear();
        }
    }
    if (!cur.empty()) tokens.push_back(std::move(cur));
    return tokens;
}

std::string light_stem(const std::string& token) {
    if (token.size() <= 5) return token;
    if (token.size() > 7 && token.ends_with("ization")) return token.substr(0, token.size() - 5);
    if (token.size() > 6 && token.ends_with("ation")) return token.substr(0, token.size() - 5);
    if (token.size() > 6 && token.ends_with("ing")) return token.substr(0, token.size() - 3);
    if (token.size() > 6 && token.ends_with("ies")) return token.substr(0, token.size() - 3) + "y";
    if (token.size() > 6 && token.ends_with("ed")) return token.substr(0, token.size() - 2);
    if (token.size() > 5 && token.ends_with("s") && !token.ends_with("ss") && !token.ends_with("us")) {
        return token.substr(0, token.size() - 1);
    }
    return token;
}

bool damerau_levenshtein_le_one(const TokenPair& pair) {
    const std::string& a = pair.left;
    const std::string& b = pair.right;
    if (a == b) return true;
    size_t la = a.size();
    size_t lb = b.size();
    if (la < 7 || lb < 7) return false;
    if (la > lb + 1 || lb > la + 1) return false;

    size_t i = 0;
    while (i < la && i < lb && a[i] == b[i]) {
        ++i;
    }
    if (la == lb) {
        if (i + 1 < la && a[i] == b[i + 1] && a[i + 1] == b[i]) {
            return a.substr(i + 2) == b.substr(i + 2);
        }
        return a.substr(i + 1) == b.substr(i + 1);
    }
    if (la == lb + 1) {
        return a.substr(i + 1) == b.substr(i);
    }
    return a.substr(i) == b.substr(i + 1);
}

std::string token_match_kind(const TokenPair& pair) {
    if (pair.left == pair.right) return "exact";
    if (pair.right.size() >= 6 && pair.left.size() >= 6 && light_stem(pair.left) == light_stem(pair.right)) {
        return "stem";
    }
    if (damerau_levenshtein_le_one(pair)) return "fuzzy";
    return "";
}

std::string join_tokens(const std::vector<std::string>& toks) {
    std::string out;
    for (const auto& t : toks) {
        out += t;
    }
    return out;
}

struct PhraseMatchInput {
    const std::vector<std::string>& hay_tokens;
    const std::vector<std::string>& needle_tokens;
};

std::string match_phrase_in_tokens(const PhraseMatchInput& input) {
    const auto& hay_tokens = input.hay_tokens;
    const auto& needle_tokens = input.needle_tokens;
    if (needle_tokens.empty() || hay_tokens.empty()) return "";

    if (needle_tokens.size() == 1) {
        const std::string& target = needle_tokens[0];
        for (const auto& tok : hay_tokens) {
            std::string kind = token_match_kind({tok, target});
            if (!kind.empty()) return kind;
        }
        return "";
    }

    if (hay_tokens.size() >= needle_tokens.size()) {
        for (size_t i = 0; i + needle_tokens.size() <= hay_tokens.size(); ++i) {
            std::string strongest = "exact";
            bool all_ok = true;
            for (size_t j = 0; j < needle_tokens.size(); ++j) {
                std::string k = token_match_kind({hay_tokens[i + j], needle_tokens[j]});
                if (k.empty()) {
                    all_ok = false;
                    break;
                }
                if (k == "fuzzy") {
                    strongest = "fuzzy";
                } else if (k == "stem" && strongest == "exact") {
                    strongest = "stem";
                }
            }
            if (all_ok) return strongest;
        }
    }

    std::string collapsed_needle = join_tokens(needle_tokens);
    if (collapsed_needle.size() >= 7) {
        for (const auto& tok : hay_tokens) {
            if (tok == collapsed_needle) return "compound";
            if (damerau_levenshtein_le_one({tok, collapsed_needle})) return "fuzzy";
        }
    }

    return "";
}

struct LaneEvalInput {
    std::vector<std::string> hay_tokens;
    std::string naics;
    std::string psc;
};

struct LaneEvalOutput {
    std::vector<std::string> lanes;
    std::vector<std::string> provenance;
};

LaneEvalOutput match_capability_lanes(const LaneEvalInput& input, const std::vector<CapabilityLane>& lanes_cfg) {
    LaneEvalOutput out;
    std::string psc_u = to_upper_ascii(input.psc);
    for (const auto& lane : lanes_cfg) {
        std::vector<std::string> hit_provenance;
        for (const auto& kw : lane.keywords) {
            auto needle = tokenize_normalized(kw);
            std::string kind = match_phrase_in_tokens({input.hay_tokens, needle});
            if (!kind.empty()) {
                std::string entry = lane.id;
                entry += ":";
                entry += kw;
                entry += "[";
                entry += kind;
                entry += "]";
                hit_provenance.push_back(std::move(entry));
            }
        }
        if (hit_provenance.empty()) continue;

        bool naics_match =
            input.naics.empty() || std::find(lane.naics.begin(), lane.naics.end(), input.naics) != lane.naics.end();
        bool psc_match = !psc_u.empty() && std::find(lane.pscs.begin(), lane.pscs.end(), psc_u) != lane.pscs.end();
        if (naics_match || psc_match || hit_provenance.size() >= 2) {
            out.lanes.push_back(lane.id);
            for (size_t i = 0; i < std::min<size_t>(hit_provenance.size(), 3); ++i) {
                out.provenance.push_back(hit_provenance[i]);
            }
        }
    }
    return out;
}

struct PhraseListQuery {
    const std::vector<std::string>& hay_tokens;
    const std::vector<std::string>& phrases;
};

std::vector<MatchHit> find_hits_in_tokens(const PhraseListQuery& query) {
    std::vector<MatchHit> hits;
    for (const auto& phrase : query.phrases) {
        auto needle = tokenize_normalized(phrase);
        std::string kind = match_phrase_in_tokens({query.hay_tokens, needle});
        if (!kind.empty()) {
            hits.push_back({phrase, kind});
        }
    }
    return hits;
}

std::string join_hit_phrases(const std::vector<MatchHit>& hits, size_t max_items) {
    std::string out;
    size_t n = std::min(hits.size(), max_items);
    for (size_t i = 0; i < n; ++i) {
        if (i > 0) out += ", ";
        out += hits[i].phrase;
    }
    return out;
}

bool has_excluded_psc(const std::string& psc_upper, const std::vector<std::string>& prefixes) {
    if (psc_upper.empty()) return false;
    for (const auto& p : prefixes) {
        std::string pu = to_upper_ascii(p);
        if (!pu.empty() && psc_upper.rfind(pu, 0) == 0) return true;
    }
    return false;
}

struct SubstringQuery {
    const std::string& haystack;
    const std::string& needle;
};

bool contains_case_insensitive(const SubstringQuery& query) {
    if (query.needle.empty()) return false;
    return to_lower_ascii(query.haystack).find(to_lower_ascii(query.needle)) != std::string::npos;
}

std::string tier_from_score(int score) {
    if (score >= 75) return "HOT";
    if (score >= 55) return "STRONG";
    if (score >= 45) return "WATCH";
    return "LOW";
}

struct RejectionSpec {
    std::string reason;
    std::string speed = "N/A";
};

ScoreResult make_rejection(const RejectionSpec& spec) {
    ScoreResult res;
    res.score = 0;
    res.tier = "REJECTED";
    res.pathway = "REJECT";
    res.speed = spec.speed;
    res.excluded = true;
    res.rejection_reason = spec.reason;
    res.reasons.push_back(spec.reason);
    return res;
}

}

std::vector<MatchHit> find_phrase_matches(const TextMatchQuery& query) {
    auto hay_tokens = tokenize_normalized(query.haystack);
    return find_hits_in_tokens({hay_tokens, query.phrases});
}

ScoreResult evaluate_sam_opportunity(const SamRecord& record, const AppConfig& cfg, const SimpleDate& today) {
    const auto& targeting = cfg.targeting;
    const auto& vet = targeting.vetting;

    std::string naics = trim_ascii(record.naics_code);
    std::string psc = to_upper_ascii(trim_ascii(record.psc_code));
    std::string ptype = to_lower_ascii(trim_ascii(record.procurement_type));
    std::string set_aside = to_upper_ascii(trim_ascii(record.set_aside_code));
    std::string haystack = record.title + " " + record.description + " " + record.agency + " " + record.set_aside_desc;
    auto hay_tokens = tokenize_normalized(haystack);

    for (const auto& code : vet.ineligible_set_aside_codes) {
        if (!set_aside.empty() && set_aside == to_upper_ascii(code)) {
            return make_rejection({"Ineligible set-aside (" + set_aside + ")"});
        }
    }

    if (has_excluded_psc(psc, vet.excluded_psc_prefixes)) {
        return make_rejection({"Excluded PSC code (" + psc + ")"});
    }

    auto bad_kw = find_hits_in_tokens({hay_tokens, vet.hard_exclude_keywords});
    if (!bad_kw.empty()) {
        return make_rejection({"Excluded scope (OSP / COTS / off-domain): " + join_hit_phrases(bad_kw, 3)});
    }

    bool is_award = (ptype == "a" || ptype == "award notice");
    if (ptype == "u" || ptype == "justification (j&a)") {
        return make_rejection({"Sole-source J&A notice (wired incumbent)"});
    }
    auto wired = find_hits_in_tokens({hay_tokens, vet.wired_incumbent_phrases});
    if (!wired.empty() && !is_award) {
        return make_rejection({"Incumbent-wired / sole-source intent: " + wired.front().phrase});
    }

    bool is_rfi =
        (ptype == "r" || ptype == "sources sought" || ptype == "p" || ptype == "presolicitation" || ptype == "s" ||
         ptype == "special notice" || ptype.find("commercial solutions opening") != std::string::npos ||
         ptype.find("baa") != std::string::npos);
    auto parsed_deadline = parse_flexible_date(record.response_deadline);
    if (parsed_deadline.has_value() && !is_award) {
        int days_left = days_between({today, *parsed_deadline});
        if (days_left < 0) {
            return make_rejection({"Expired deadline (" + record.response_deadline + ")"});
        }
        if (is_rfi && days_left < targeting.min_days_for_rfi) {
            return make_rejection({"Too late for RFI (" + std::to_string(days_left) + "d left)"});
        }
        if (!is_rfi && days_left < targeting.min_days_for_solicitation) {
            return make_rejection({"Too late for solicitation (" + std::to_string(days_left) + "d left)"});
        }
    }

    LaneEvalOutput lane_eval = match_capability_lanes({hay_tokens, naics, psc}, cfg.capability_lanes);
    if (lane_eval.lanes.empty()) {
        return make_rejection({"No match to Lastelle AI capability lanes"});
    }

    std::vector<std::string> flags;
    std::string pathway = is_rfi ? "SHAPE_RFI" : (is_award ? "SUBCONTRACT_ONLY" : "BID_PRIME");

    auto fcl_hits = find_hits_in_tokens({hay_tokens, vet.fcl_blocker_phrases});
    if (!fcl_hits.empty() && !cfg.company.holds_active_fcl) {
        pathway = "SUBCONTRACT_ONLY";
        flags.push_back("Requires active clearance (" + fcl_hits.front().phrase +
                        ") -> target cleared prime for sponsorship & subcontracting");
    }

    std::set<std::string> held_vehicles_low;
    for (const auto& v : cfg.company.held_vehicles) {
        held_vehicles_low.insert(to_lower_ascii(v));
    }
    auto vehicle_hits = find_hits_in_tokens({hay_tokens, vet.locked_vehicle_phrases});
    std::vector<MatchHit> unheld_vehicles;
    for (const auto& vh : vehicle_hits) {
        if (held_vehicles_low.count(to_lower_ascii(vh.phrase)) == 0) {
            unheld_vehicles.push_back(vh);
        }
    }
    if (!unheld_vehicles.empty() && !is_award) {
        pathway = "TEAMING_ONLY";
        flags.push_back("Locked vehicle (" + unheld_vehicles.front().phrase + ") -> team under vehicle holder");
    }

    auto fast_hits = find_hits_in_tokens({hay_tokens, vet.fast_track_phrases});
    auto slow_hits = find_hits_in_tokens({hay_tokens, vet.slow_burn_phrases});

    std::string speed = "STANDARD";
    if (is_award) {
        speed = "FAST_TRACK";
        flags.push_back("Fresh Award Notice - immediate prime SBLO outreach window");
    } else if (!fast_hits.empty() || ptype == "r" || ptype == "sources sought" || ptype == "k" ||
               ptype == "combined synopsis/solicitation") {
        speed = "FAST_TRACK";
        if (!fast_hits.empty()) {
            flags.push_back("Fast-track mechanism: " + join_hit_phrases(fast_hits, 2));
        }
    } else if (!slow_hits.empty()) {
        speed = "SLOW_BURN";
        flags.push_back("Slow-burn cycle: " + join_hit_phrases(slow_hits, 2));
    }

    if (speed == "SLOW_BURN" && cfg.alerts.exclude_slow_burn_by_default && pathway == "BID_PRIME") {
        ScoreResult rej =
            make_rejection({"Slow-burn IDIQ cycle (" + join_hit_phrases(slow_hits, 2) + ")", "SLOW_BURN"});
        rej.lanes = std::move(lane_eval.lanes);
        return rej;
    }

    ScoreResult res;
    res.pathway = pathway;
    res.speed = speed;
    res.lanes = std::move(lane_eval.lanes);
    res.match_provenance = std::move(lane_eval.provenance);

    if (std::find(targeting.naics_codes.begin(), targeting.naics_codes.end(), naics) != targeting.naics_codes.end()) {
        res.score += 14;
        res.reasons.push_back("Target NAICS " + naics);
    }
    if (!psc.empty() &&
        std::find(targeting.psc_codes.begin(), targeting.psc_codes.end(), psc) != targeting.psc_codes.end()) {
        res.score += 8;
        res.reasons.push_back("Target PSC " + psc);
    }

    static const std::set<std::string> kSdvosbCodes = {"SDVOSBC", "SDVOSBS", "VSA", "VSS"};
    static const std::set<std::string> kSbCodes = {"SBA", "SBP"};
    if (kSdvosbCodes.count(set_aside) > 0 || contains_case_insensitive({record.set_aside_desc, "sdvosb"}) ||
        contains_case_insensitive({record.set_aside_desc, "veteran"})) {
        res.score += 24;
        res.reasons.push_back("Veteran/SDVOSB set-aside (" + (!set_aside.empty() ? set_aside : record.set_aside_desc) +
                              ")");
    } else if (kSbCodes.count(set_aside) > 0 ||
               contains_case_insensitive({record.set_aside_desc, "total small business"})) {
        res.score += 14;
        res.reasons.push_back("Total Small Business set-aside (" +
                              (!set_aside.empty() ? set_aside : record.set_aside_desc) + ")");
    } else if (contains_case_insensitive({record.set_aside_desc, "small business"})) {
        res.score += 10;
        res.reasons.push_back("Small Business eligible R&D program (" + record.set_aside_desc + ")");
    }

    if (res.speed == "FAST_TRACK") {
        res.score += 14;
        res.reasons.push_back("FAST_TRACK vehicle/timeline");
    }
    if (ptype.find("commercial solutions opening") != std::string::npos) {
        res.score += 14;
        res.reasons.push_back("DIU Commercial Solutions Opening (rapid OTA prototyping entry)");
    } else if (ptype.find("baa") != std::string::npos) {
        res.score += 12;
        res.reasons.push_back("Federal BAA / R&D opportunity (direct technical proposal entry)");
    } else if (ptype == "r" || ptype == "sources sought") {
        res.score += 10;
        res.reasons.push_back("Sources Sought / RFI (low-friction 2-page entry & shaping)");
    } else if (is_award) {
        res.score += 12;
        res.reasons.push_back("Fresh Award Notice (immediate prime quota outreach)");
    } else if (ptype == "p" || ptype == "presolicitation") {
        res.score += 8;
        res.reasons.push_back("Presolicitation (early teaming window)");
    }

    auto t1 = find_hits_in_tokens({hay_tokens, targeting.keywords.tier1_high});
    auto t2 = find_hits_in_tokens({hay_tokens, targeting.keywords.tier2_medium});
    auto t3 = find_hits_in_tokens({hay_tokens, targeting.keywords.tier3_context});
    res.matched_keywords.reserve(t1.size() + t2.size() + t3.size());
    for (const auto& h : t1)
        res.matched_keywords.push_back(h.phrase);
    for (const auto& h : t2)
        res.matched_keywords.push_back(h.phrase);
    for (const auto& h : t3)
        res.matched_keywords.push_back(h.phrase);

    if (!t1.empty()) {
        int pts = std::min(24, 12 + static_cast<int>(t1.size() - 1) * 5);
        res.score += pts;
        res.reasons.push_back("Core Lastelle AI tech fit: " + join_hit_phrases(t1, 4));
    }
    if (!t2.empty()) {
        int pts = std::min(12, static_cast<int>(t2.size()) * 4);
        res.score += pts;
        res.reasons.push_back("Delivery/vehicle fit: " + join_hit_phrases(t2, 4));
    }
    if (!t3.empty()) {
        res.score += std::min(6, static_cast<int>(t3.size()) * 2);
    }

    for (const auto& pa : targeting.priority_agencies) {
        if (contains_case_insensitive({record.agency, pa})) {
            res.score += 8;
            res.reasons.push_back("Priority agency (" + record.agency + ")");
            break;
        }
    }

    if (record.award_amount >= cfg.revenue_goals.ideal_direct_contract_min_usd &&
        record.award_amount <= cfg.revenue_goals.ideal_direct_contract_max_usd) {
        res.score += 4;
        res.reasons.push_back("Aligned with direct revenue target band");
    }

    for (const auto& f : flags) {
        res.reasons.push_back(f);
    }
    res.score = std::min(100, res.score);
    res.tier = tier_from_score(res.score);
    return res;
}

ScoreResult evaluate_prime_award(const PrimeRecord& record, const AppConfig& cfg) {
    const auto& targeting = cfg.targeting;
    const auto& vet = targeting.vetting;

    std::string naics = trim_ascii(record.naics_code);
    std::string psc = to_upper_ascii(trim_ascii(record.psc_code));
    double amount = record.award_amount;

    if (!record.is_idv_parent && amount < targeting.prime_min_award_amount) {
        return make_rejection({"Below FAR 52.219-9 threshold (" + format_money_exact(amount) + " < " +
                               format_money_exact(targeting.prime_min_award_amount) + ")"});
    }
    if (record.is_idv_parent && record.sblo_portal_url.empty() && amount < targeting.prime_min_award_amount) {
        return make_rejection({"Unmapped parent IDV without obligated award value"});
    }
    if (targeting.prime_max_award_amount > 0.0 && amount > targeting.prime_max_award_amount) {
        return make_rejection({"Mega-award exceeds configured cap (" + format_money_exact(amount) + ")", "SLOW_BURN"});
    }

    if (has_excluded_psc(psc, vet.excluded_psc_prefixes)) {
        return make_rejection({"Excluded PSC code (" + psc + ")"});
    }

    std::string haystack = record.recipient_name + " " + record.description + " " + record.awarding_agency + " " +
                           record.awarding_sub_agency + " " + record.contract_type;
    auto hay_tokens = tokenize_normalized(haystack);

    auto bad_kw = find_hits_in_tokens({hay_tokens, vet.hard_exclude_keywords});
    if (!bad_kw.empty()) {
        return make_rejection({"Excluded scope (OSP / COTS / off-domain): " + join_hit_phrases(bad_kw, 3)});
    }

    LaneEvalOutput lane_eval = match_capability_lanes({hay_tokens, naics, psc}, cfg.capability_lanes);
    if (lane_eval.lanes.empty()) {
        bool target_naics_hit =
            std::find(targeting.naics_codes.begin(), targeting.naics_codes.end(), naics) != targeting.naics_codes.end();
        bool target_psc_hit = !psc.empty() && std::find(targeting.psc_codes.begin(), targeting.psc_codes.end(), psc) !=
                                                  targeting.psc_codes.end();
        if (record.is_idv_parent && !record.sblo_portal_url.empty() && target_naics_hit && target_psc_hit) {
            lane_eval.lanes.push_back("CUSTOM_GOV_SOFTWARE");
            lane_eval.provenance.push_back("IDV_PARENT:" + naics + "/" + psc + "[vehicle]");
        } else {
            return make_rejection({"Prime award does not match Lastelle AI capability lanes"});
        }
    }

    ScoreResult res;
    res.pathway = "SUBCONTRACT_ONLY";
    res.speed = (amount <= 75000000.0) ? "FAST_TRACK" : "STANDARD";
    res.lanes = std::move(lane_eval.lanes);
    res.match_provenance = std::move(lane_eval.provenance);

    if (record.is_idv_parent && amount < targeting.prime_min_award_amount) {
        res.score += 22;
        std::string vlabel = !record.contract_type.empty() ? record.contract_type : "IDIQ/GWAC";
        res.reasons.push_back("Fresh Parent " + vlabel +
                              " Vehicle Award - early prime teaming roster window before task orders drop");
    } else if (amount >= 5000000.0 && amount <= 75000000.0) {
        res.score += 24;
        res.reasons.push_back("Prime Quota Sweet Spot (" + format_money_exact(amount) +
                              ") - FAR 52.219-9 SDVOSB mandate & active staffing window");
    } else if (amount > 75000000.0) {
        res.score += 20;
        res.reasons.push_back("Large Multi-Year Prime Award (" + format_money_exact(amount) +
                              ") - major FAR 52.219-9 SDVOSB subcontracting mandate");
    } else {
        res.score += 18;
        res.reasons.push_back("Agile Prime/Subprime Award (" + format_money_exact(amount) +
                              ") - fast decision cycle + FAR 52.219-9 applies");
    }

    if (!record.sblo_portal_url.empty()) {
        res.score += 16;
        res.reasons.push_back("Mapped SBLO Portal (" +
                              (!record.sblo_prime_name.empty() ? record.sblo_prime_name : record.recipient_name) + ")");
    }

    if (std::find(targeting.naics_codes.begin(), targeting.naics_codes.end(), naics) != targeting.naics_codes.end()) {
        res.score += 10;
        res.reasons.push_back("Target NAICS " + naics);
    }
    if (!psc.empty() &&
        std::find(targeting.psc_codes.begin(), targeting.psc_codes.end(), psc) != targeting.psc_codes.end()) {
        res.score += 8;
        res.reasons.push_back("Target PSC " + psc);
    }

    auto t1 = find_hits_in_tokens({hay_tokens, targeting.keywords.tier1_high});
    auto t2 = find_hits_in_tokens({hay_tokens, targeting.keywords.tier2_medium});
    auto t3 = find_hits_in_tokens({hay_tokens, targeting.keywords.tier3_context});
    res.matched_keywords.reserve(t1.size() + t2.size() + t3.size());
    for (const auto& h : t1)
        res.matched_keywords.push_back(h.phrase);
    for (const auto& h : t2)
        res.matched_keywords.push_back(h.phrase);
    for (const auto& h : t3)
        res.matched_keywords.push_back(h.phrase);

    if (!t1.empty()) {
        int pts = std::min(24, 14 + static_cast<int>(t1.size() - 1) * 5);
        res.score += pts;
        res.reasons.push_back("Immediate-impact scope: " + join_hit_phrases(t1, 4));
    }
    if (!t2.empty()) {
        int pts = std::min(12, static_cast<int>(t2.size()) * 4);
        res.score += pts;
        res.reasons.push_back("Core architecture overlap: " + join_hit_phrases(t2, 4));
    }
    if (!t3.empty()) {
        res.score += std::min(6, static_cast<int>(t3.size()) * 2);
    }

    std::string agency_blob = record.awarding_agency + " " + record.awarding_sub_agency;
    for (const auto& pa : targeting.priority_agencies) {
        if (contains_case_insensitive({agency_blob, pa})) {
            res.score += 8;
            res.reasons.push_back(
                "Priority agency (" +
                (!record.awarding_sub_agency.empty() ? record.awarding_sub_agency : record.awarding_agency) + ")");
            break;
        }
    }

    res.reasons.push_back("FAR 52.219-9 SDVOSB subcontracting mandate applies to large primes");
    if (!cfg.company.holds_active_fcl && cfg.company.prior_clearance_sponsorship_eligible) {
        auto fcl_hits = find_hits_in_tokens({hay_tokens, vet.fcl_blocker_phrases});
        if (!fcl_hits.empty()) {
            res.reasons.push_back("Prime can sponsor clearance reactivation for classified task orders");
        }
    }

    res.score = std::min(100, res.score);
    res.tier = tier_from_score(res.score);
    return res;
}

}
