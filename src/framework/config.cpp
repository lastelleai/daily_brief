#include "config.hpp"

#include "audit_ledger.hpp"
#include "json.hpp"

#include <cstdlib>
#include <stdexcept>

namespace brief {

namespace {

int clamp_int(int64_t value, int min_v, int max_v) {
    if (value < min_v) return min_v;
    if (value > max_v) return max_v;
    return static_cast<int>(value);
}

}

std::string read_runtime_env(const std::string& var_name, const EnvFallback& fallback) {
    const char* raw = std::getenv(var_name.c_str());
    if (raw == nullptr) return fallback.value;
    std::string trimmed = trim_ascii(std::string(raw));
    return trimmed.empty() ? fallback.value : trimmed;
}

AppConfig load_app_config(const std::string& config_path) {
    lastelle::FileReadResult file = lastelle::read_regular_file_bytes(config_path);
    if (!file.ok) {
        throw std::runtime_error("Unable to read config file: " + config_path);
    }

    lastelle::JsonValue root = lastelle::JsonValue::parse(file.content);
    if (!root.is_object()) {
        throw std::runtime_error("Config root must be a JSON object.");
    }

    AppConfig cfg;

    if (const lastelle::JsonValue* comp = root.get("company"); comp != nullptr && comp->is_object()) {
        cfg.company.name = comp->get_string("name", {"Lastelle AI"});
        cfg.company.website = comp->get_string("website", {"https://lastelle.ai"});
        cfg.company.ceo = comp->get_string("ceo", {"Damien Rosecraft"});
        cfg.company.email = comp->get_string("email", {"damien@lastelle.ai"});
        cfg.company.uei = read_runtime_env("LASTELLE_UEI", {comp->get_string("uei", {"[SET VIA LASTELLE_UEI]"})});
        cfg.company.cage_code =
            read_runtime_env("LASTELLE_CAGE", {comp->get_string("cage_code", {"[SET VIA LASTELLE_CAGE]"})});
        cfg.company.certifications = comp->get_string_array("certifications");
        cfg.company.holds_active_fcl = comp->get_bool("holds_active_fcl", false);
        cfg.company.prior_clearance_sponsorship_eligible = comp->get_bool("prior_clearance_sponsorship_eligible", true);
        cfg.company.held_vehicles = comp->get_string_array("held_vehicles");
    }

    if (const lastelle::JsonValue* rev = root.get("revenue_goals"); rev != nullptr && rev->is_object()) {
        cfg.revenue_goals.annual_target_usd = json_get_number(*rev, "annual_target_usd", 500000.0);
        cfg.revenue_goals.quarterly_target_usd = json_get_number(*rev, "quarterly_target_usd", 125000.0);
        cfg.revenue_goals.ideal_subcontract_slice_usd = json_get_number(*rev, "ideal_subcontract_slice_usd", 250000.0);
        cfg.revenue_goals.ideal_direct_contract_min_usd =
            json_get_number(*rev, "ideal_direct_contract_min_usd", 50000.0);
        cfg.revenue_goals.ideal_direct_contract_max_usd =
            json_get_number(*rev, "ideal_direct_contract_max_usd", 2500000.0);
    }

    if (const lastelle::JsonValue* alerts = root.get("alerts"); alerts != nullptr && alerts->is_object()) {
        cfg.alerts.recipient_email = alerts->get_string("recipient_email", {"damien@lastelle.ai"});
        cfg.alerts.min_score_for_email = clamp_int(alerts->get_int("min_score_for_email", 50), 0, 100);
        cfg.alerts.max_items_per_section = clamp_int(alerts->get_int("max_items_per_section", 12), 1, 100);
        cfg.alerts.exclude_slow_burn_by_default = alerts->get_bool("exclude_slow_burn_by_default", true);
    }

    if (const lastelle::JsonValue* lanes = root.get("capability_lanes"); lanes != nullptr && lanes->is_object()) {
        for (const auto& [lane_id, lane_val] : lanes->as_object()) {
            if (!lane_val.is_object()) continue;
            CapabilityLane lane;
            lane.id = lane_id;
            lane.label = lane_val.get_string("label", {lane_id});
            lane.naics = lane_val.get_string_array("naics");
            lane.pscs = lane_val.get_string_array("pscs");
            lane.keywords = lane_val.get_string_array("keywords");
            cfg.capability_lanes.push_back(std::move(lane));
        }
    }

    if (const lastelle::JsonValue* tgt = root.get("targeting"); tgt != nullptr && tgt->is_object()) {
        cfg.targeting.naics_codes = tgt->get_string_array("naics_codes");
        cfg.targeting.psc_codes = tgt->get_string_array("psc_codes");
        cfg.targeting.sam_procurement_types = tgt->get_string_array("sam_procurement_types");
        cfg.targeting.sam_lookback_days = clamp_int(tgt->get_int("sam_lookback_days", 14), 1, 365);
        cfg.targeting.usaspending_lookback_days = clamp_int(tgt->get_int("usaspending_lookback_days", 30), 1, 365);
        cfg.targeting.prime_min_award_amount = json_get_number(*tgt, "prime_min_award_amount", 750000.0);
        cfg.targeting.prime_max_award_amount = json_get_number(*tgt, "prime_max_award_amount", 150000000.0);
        cfg.targeting.min_days_for_solicitation = clamp_int(tgt->get_int("min_days_for_solicitation", 7), 0, 365);
        cfg.targeting.min_days_for_rfi = clamp_int(tgt->get_int("min_days_for_rfi", 3), 0, 365);
        cfg.targeting.priority_agencies = tgt->get_string_array("priority_agencies");

        if (const lastelle::JsonValue* kw = tgt->get("keywords"); kw != nullptr && kw->is_object()) {
            cfg.targeting.keywords.tier1_high = kw->get_string_array("tier1_high");
            cfg.targeting.keywords.tier2_medium = kw->get_string_array("tier2_medium");
            cfg.targeting.keywords.tier3_context = kw->get_string_array("tier3_context");
        }

        if (const lastelle::JsonValue* vet = tgt->get("vetting"); vet != nullptr && vet->is_object()) {
            cfg.targeting.vetting.ineligible_set_aside_codes = vet->get_string_array("ineligible_set_aside_codes");
            cfg.targeting.vetting.excluded_psc_prefixes = vet->get_string_array("excluded_psc_prefixes");
            cfg.targeting.vetting.hard_exclude_keywords = vet->get_string_array("hard_exclude_keywords");
            cfg.targeting.vetting.wired_incumbent_phrases = vet->get_string_array("wired_incumbent_phrases");
            cfg.targeting.vetting.fcl_blocker_phrases = vet->get_string_array("fcl_blocker_phrases");
            cfg.targeting.vetting.locked_vehicle_phrases = vet->get_string_array("locked_vehicle_phrases");
            cfg.targeting.vetting.fast_track_phrases = vet->get_string_array("fast_track_phrases");
            cfg.targeting.vetting.slow_burn_phrases = vet->get_string_array("slow_burn_phrases");
        }
    }

    return cfg;
}

}
