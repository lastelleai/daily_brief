#pragma once

#include "json.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace brief {

struct CompanyProfile {
    std::string name;
    std::string website;
    std::string ceo;
    std::string email;
    std::string uei;
    std::string cage_code;
    std::vector<std::string> certifications;
    bool holds_active_fcl = false;
    bool prior_clearance_sponsorship_eligible = true;
    std::vector<std::string> held_vehicles;
};

struct RevenueGoals {
    double annual_target_usd = 500000.0;
    double quarterly_target_usd = 125000.0;
    double ideal_subcontract_slice_usd = 250000.0;
    double ideal_direct_contract_min_usd = 50000.0;
    double ideal_direct_contract_max_usd = 2500000.0;
};

struct AlertsConfig {
    std::string recipient_email = "damien@lastelle.ai";
    int min_score_for_email = 50;
    int max_items_per_section = 12;
    bool exclude_slow_burn_by_default = true;
};

struct CapabilityLane {
    std::string id;
    std::string label;
    std::vector<std::string> naics;
    std::vector<std::string> pscs;
    std::vector<std::string> keywords;
};

struct KeywordTiers {
    std::vector<std::string> tier1_high;
    std::vector<std::string> tier2_medium;
    std::vector<std::string> tier3_context;
};

struct VettingRules {
    std::vector<std::string> ineligible_set_aside_codes;
    std::vector<std::string> excluded_psc_prefixes;
    std::vector<std::string> hard_exclude_keywords;
    std::vector<std::string> wired_incumbent_phrases;
    std::vector<std::string> fcl_blocker_phrases;
    std::vector<std::string> locked_vehicle_phrases;
    std::vector<std::string> fast_track_phrases;
    std::vector<std::string> slow_burn_phrases;
};

struct TargetingConfig {
    std::vector<std::string> naics_codes;
    std::vector<std::string> psc_codes;
    std::vector<std::string> sam_procurement_types;
    int sam_lookback_days = 14;
    int usaspending_lookback_days = 30;
    double prime_min_award_amount = 750000.0;
    double prime_max_award_amount = 150000000.0;
    int min_days_for_solicitation = 7;
    int min_days_for_rfi = 3;
    std::vector<std::string> priority_agencies;
    KeywordTiers keywords;
    VettingRules vetting;
};

struct AppConfig {
    CompanyProfile company;
    RevenueGoals revenue_goals;
    AlertsConfig alerts;
    std::vector<CapabilityLane> capability_lanes;
    TargetingConfig targeting;
};

struct SamRecord {
    std::string record_id;
    std::string notice_id;
    std::string solicitation_number;
    std::string title;
    std::string agency;
    std::string naics_code;
    std::string psc_code;
    std::string procurement_type;
    std::string set_aside_code;
    std::string set_aside_desc;
    std::string posted_date;
    std::string response_deadline;
    std::string poc_name;
    std::string poc_email;
    std::string awardee_name;
    double award_amount = 0.0;
    std::string description;
    std::string url;
    std::string vet_pathway;
    std::string vet_speed;
    std::vector<std::string> vet_lanes;
    std::vector<std::string> match_provenance;
};

struct PrimeRecord {
    std::string record_id;
    std::string award_id;
    std::string internal_id;
    std::string recipient_name;
    double award_amount = 0.0;
    std::string start_date;
    std::string end_date;
    std::string awarding_agency;
    std::string awarding_sub_agency;
    std::string naics_code;
    std::string psc_code;
    std::string contract_type;
    bool is_idv_parent = false;
    std::string description;
    std::string url;
    std::string sblo_prime_name;
    std::string sblo_portal_url;
    std::string sblo_notes;
    std::string sdvosb_priority;
    std::string vet_pathway;
    std::string vet_speed;
    std::vector<std::string> vet_lanes;
    std::vector<std::string> match_provenance;
};

struct TrackedRecord {
    std::string record_id;
    std::string record_type;
    std::string title;
    std::string agency;
    std::string naics_code;
    double amount = 0.0;
    std::string recipient_or_set_aside;
    std::string deadline_or_date;
    std::string url;
    int score = 0;
    std::string tier;
    std::vector<std::string> reasons;
    lastelle::JsonValue payload;
    std::string first_seen_at;
    std::string last_seen_at;
    std::string emailed_at;
    std::string status = "new";
};

struct VetStats {
    int prime_fetched = 0;
    int prime_rejected = 0;
    int sam_fetched = 0;
    int sam_rejected = 0;
};

struct SimpleDate {
    int year = 0;
    int month = 0;
    int day = 0;
};

struct DateDeltaSpec {
    SimpleDate from;
    SimpleDate to;
};

std::string to_lower_ascii(const std::string& input);
std::string to_upper_ascii(const std::string& input);
std::string trim_ascii(const std::string& input);
std::string html_escape(const std::string& input);
std::string base64_encode(const std::string& bytes);
std::string format_money_short(double amount);
std::string format_money_prose(double amount);
std::string format_money_exact(double amount);
SimpleDate today_utc_date();
std::string format_iso_date(const SimpleDate& d);
std::string format_us_date(const SimpleDate& d);
std::string format_dateline(const SimpleDate& d);
int day_of_year(const SimpleDate& d);
SimpleDate subtract_days(const SimpleDate& d, int days);
std::optional<SimpleDate> parse_flexible_date(const std::string& raw);
int days_between(const DateDeltaSpec& spec);
double json_get_number(const lastelle::JsonValue& obj, const std::string& key, double fallback);
lastelle::JsonValue sam_record_to_json(const SamRecord& rec);
lastelle::JsonValue prime_record_to_json(const PrimeRecord& rec);

}
