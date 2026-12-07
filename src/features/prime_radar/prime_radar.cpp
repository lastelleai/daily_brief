#include "prime_radar.hpp"

#include "json.hpp"

#include <algorithm>
#include <cctype>
#include <set>
#include <sstream>
#include <stdexcept>

namespace brief {

namespace {

constexpr const char* kUsaSpendingSearchUrl = "https://api.usaspending.gov/api/v2/search/spending_by_award/";

const std::vector<PrimeSbloEntry>& sblo_directory() {
    static const std::vector<PrimeSbloEntry> kEntries = {
        {"Lockheed Martin",
         {"LOCKHEED MARTIN", "SIKORSKY"},
         "https://www.lockheedmartin.com/en-us/suppliers/business-area-procurement/small-business.html",
         "Register in Lockheed Martin Supplier Portal; target RMS and Space/Aeronautics SBLOs for PQC, austere edge, "
         "and AI security.",
         "High - explicit annual SDVOSB subcontracting goals across DoD IDIQs."},
        {"Northrop Grumman",
         {"NORTHROP GRUMMAN"},
         "https://www.northropgrumman.com/suppliers/global-supplier-diversity-programs",
         "Register in Supplier Portal and contact Mission Systems and Defense Systems SBLOs for C4ISR, PQC, and "
         "autonomy.",
         "High - active DoD Mentor-Protege sponsor with dedicated SDVOSB targets."},
        {"General Dynamics IT",
         {"GENERAL DYNAMICS", "GDIT"},
         "https://www.gdit.com/about-gdit/suppliers/small-business/",
         "GDIT runs large DoD and federal cloud, cyber, and custom software task orders; submit capability brief to "
         "GDIT Small Business Office.",
         "Very High - heavy cloud, cyber, AI security, and clearance-sponsorship alignment."},
        {"Booz Allen Hamilton",
         {"BOOZ ALLEN"},
         "https://www.boozallen.com/about/doing-business-with-us/small-business.html",
         "Major DoD AI, PQC, cyber, and cloud modernization prime; pitch AI/MCP security, PQC assurance, and hybrid "
         "cloud.",
         "Very High - direct overlap with AI systems architecture and DoD cyber."},
        {"Leidos",
         {"LEIDOS", "DYNETICS", "DYNATICS"},
         "https://www.leidos.com/suppliers/small-business",
         "Strong across Defense/Intel software, Dynetics tactical hardware/autonomy, and VA/DHA.",
         "Very High - strong fit across both custom software/cloud and edge hardware (Dynetics)."},
        {"SAIC",
         {"SCIENCE APPLICATIONS INTERNATIONAL", "SAIC"},
         "https://www.saic.com/who-we-are/small-business",
         "Heavy Army, Air Force, and Space Force digital engineering, cloud migration, and C4ISR contracts.",
         "High - strong federal cloud, software modernization, and analytics alignment."},
        {"CACI International",
         {"CACI"},
         "https://www.caci.com/small-business-program",
         "Deep footprint in Army Cyber, EW, Intel, and software-defined mission systems.",
         "Very High - Army Cyber Command domain familiarity and clearance-sponsorship channel."},
        {"L3Harris Technologies",
         {"L3HARRIS", "L3 TECHNOLOGIES", "HARRIS"},
         "https://www.l3harris.com/supply-chain/supplier-diversity",
         "Leading tactical comms, austere edge compute, sensors, and autonomous systems prime.",
         "High - austere/DDIL edge hardware, firmware, and tactical autonomy overlap."},
        {"RTX (Raytheon)",
         {"RAYTHEON", "RTX", "COLLINS AEROSPACE", "BBN TECHNOLOGIES"},
         "https://www.rtx.com/suppliers/supplier-diversity",
         "BBN Technologies and Raytheon regularly subcontract specialized R&D, cyber, PQC, and AI prototyping.",
         "High - strong R&D (NAICS 541715) and defense systems overlap."},
        {"Peraton",
         {"PERATON"},
         "https://www.peraton.com/suppliers/small-business/",
         "National security, space, cyber, and mission software prime.",
         "High - strong cyber, hybrid cloud, and clearance-sponsorship potential."},
        {"ManTech",
         {"MANTECH"},
         "https://www.mantech.com/small-business-program",
         "Focused on DoD/IC cyber, AI, and mission IT; actively seeks veteran-owned technical partners.",
         "High - veteran-friendly DoD cyber and AI prime."},
        {"Parsons Corporation",
         {"PARSONS"},
         "https://www.parsons.com/suppliers/small-business/",
         "Strong in DoD cyber, space, autonomous/counter-UAS, and critical infrastructure software.",
         "High - counter-UAS, cyber, and software modernization fit."},
        {"Accenture Federal Services",
         {"ACCENTURE FEDERAL", "ACCENTURE"},
         "https://www.accenture.com/us-en/about/accenture-federal-services/supplier-diversity",
         "WARM ALUMNI CHANNEL: Leverage prior Accenture Cloud Technical Architect public-sector reference "
         "architecture.",
         "Very High - warm alumni credibility plus large federal cloud, analytics, and procurement software "
         "portfolio."},
        {"BAE Systems",
         {"BAE SYSTEMS"},
         "https://www.baesystems.com/en-us/our-company/suppliers/small-business-programs",
         "Electronic Systems and Intelligence & Security sectors subcontract AI, cyber, and ruggedized edge systems.",
         "High - dual fit in defense electronics and Intel software."},
        {"KBR",
         {"KBR", "KELLOGG BROWN"},
         "https://www.kbr.com/en/doing-business-kbr/supplier-diversity",
         "DoD/NASA engineering, autonomous systems, and software integration prime.",
         "Medium-High - engineering services and defense R&D."},
        {"Sierra Nevada Corporation",
         {"SIERRA NEVADA"},
         "https://www.sncorp.com/company/suppliers/",
         "Agile defense aerospace, ISR, autonomy, and rapid hardware/software prototyping prime.",
         "High - rapid defense hardware and autonomous systems fit."},
        {"HII Mission Technologies",
         {"HUNTINGTON INGALLS", "HII MISSION", "ALION SCIENCE"},
         "https://hii.com/suppliers/",
         "C5ISR, cyber, unmanned systems, and AI mission software.",
         "High - unmanned/autonomous and C5ISR overlap."},
        {"Amentum",
         {"AMENTUM", "JACOBS CRITICAL MISSION"},
         "https://www.amentum.com/small-business/",
         "Large DoD/federal engineering, cyber, and mission software prime with active FAR 52.219-9 goals.",
         "High - major DoD modernization and subcontracting volume."},
        {"Deloitte",
         {"DELOITTE"},
         "https://www2.deloitte.com/us/en/pages/about-deloitte/articles/supplier-diversity.html",
         "Major federal cloud, IAM/FICAM, analytics, and modernization integrator with active SDVOSB teaming goals.",
         "High - direct match for IAM/FICAM, custom federal software, and modernization."},
        {"CGI Federal",
         {"CGI FEDERAL"},
         "https://www.cgi.com/us/en-us/federal/small-business",
         "Federal cybersecurity (CDM DEFEND), financial/procurement modernization, and cloud integrator.",
         "High - direct match for CDM cyber, procurement automation, and federal software."},
        {"Maximus Federal",
         {"MAXIMUS"},
         "https://maximus.com/suppliers",
         "Large federal civil/health/acquisition modernization integrator with active FAR 52.219-9 goals.",
         "High - focus on custom software, modernization, and analytics task orders."},
        {"ICF",
         {"ICF"},
         "https://www.icf.com/company/about/diversity-equity-inclusion/supplier-diversity",
         "Federal digital modernization, cloud, analytics, and domain software prime.",
         "High - direct match for federal modernization and analytics platforms."},
        {"ECS Federal",
         {"ECS FEDERAL"},
         "https://ecstech.com/about-us/partnerships/",
         "Defense and federal AI/ML, cybersecurity, and cloud engineering prime.",
         "Very High - direct overlap with AI engineering, cybersecurity, and cloud modernization."},
        {"Anduril Industries",
         {"ANDURIL"},
         "https://www.anduril.com/",
         "Defense prime winning large DoD autonomous, edge-AI, and C2 awards subject to FAR 52.219-9 goals.",
         "High - direct austere edge-AI, sensor, and autonomous hardware alignment."},
        {"Palantir Technologies",
         {"PALANTIR"},
         "https://www.palantir.com/offerings/fedstart/",
         "Approach strictly as B2B integration / sovereign edge-AI and security engineering partner.",
         "Selective - B2B partner and subcontractor lane only."},
        {"V2X",
         {"V2X", "VECTRUS", "VERTEX AEROSPACE"},
         "https://www.gov2x.com/suppliers/",
         "DoD mission systems, tactical software, and converged infrastructure prime.",
         "Medium-High - focus on software and architecture lanes only (no OSP labor)."},
        {"Guidehouse",
         {"GUIDEHOUSE"},
         "https://guidehouse.com/about/supplier-diversity",
         "Large federal cyber, IAM/FICAM, analytics, and modernization integrator with active SDVOSB goals.",
         "High - direct overlap in IAM/FICAM, AI/analytics, and federal transformation."},
        {"Noblis",
         {"NOBLIS"},
         "https://noblis.org/about/doing-business-with-noblis/",
         "Mission-focused federal science, AI, autonomy, and systems engineering prime.",
         "High - strong alignment with high-assurance engineering and AI/autonomy."},
        {"REI Systems",
         {"REI SYSTEMS", "ADG-REI"},
         "https://www.reisystems.com/partners/",
         "Federal DevSecOps, software verification, and grant/acquisition modernization prime.",
         "High - direct fit for deterministic software factories, verification, and modernization."}};
    return kEntries;
}

lastelle::JsonArray to_json_array(const std::vector<std::string>& items) {
    lastelle::JsonArray arr;
    arr.reserve(items.size());
    for (const auto& s : items) {
        arr.emplace_back(s);
    }
    return arr;
}

struct CodeFieldQuery {
    const char* primary_key = nullptr;
    const char* fallback_key = nullptr;
};

std::string extract_code_field(const lastelle::JsonValue& row, const CodeFieldQuery& query) {
    auto read_key = [&](const char* key) -> std::string {
        if (key == nullptr) return "";
        const lastelle::JsonValue* val = row.get(key);
        if (val == nullptr) return "";
        if (val->is_string()) return trim_ascii(val->as_string());
        if (val->is_object()) return trim_ascii(val->get_string("code"));
        return "";
    };
    std::string out = read_key(query.primary_key);
    if (out.empty()) {
        out = read_key(query.fallback_key);
    }
    return out;
}

struct UsaQuerySpec {
    SimpleDate start_dt;
    SimpleDate end_dt;
    bool new_awards_only = false;
    bool idv_parents = false;
    std::string sort_field;
    int limit = 50;
};

std::string build_usaspending_payload(const TargetingConfig& targeting, const UsaQuerySpec& spec) {
    lastelle::JsonObject period;
    period["start_date"] = format_iso_date(spec.start_dt);
    period["end_date"] = format_iso_date(spec.end_dt);
    if (spec.new_awards_only) {
        period["date_type"] = "new_awards_only";
    }

    lastelle::JsonObject filters;
    filters["time_period"] = lastelle::JsonArray{lastelle::JsonValue(std::move(period))};
    if (spec.idv_parents) {
        filters["award_type_codes"] = lastelle::JsonArray{"IDV_A", "IDV_B", "IDV_B_A", "IDV_B_B", "IDV_B_C", "IDV_E"};
    } else {
        filters["award_type_codes"] = lastelle::JsonArray{"A", "B", "C", "D"};
        lastelle::JsonObject amt_obj;
        amt_obj["lower_bound"] = targeting.prime_min_award_amount;
        if (targeting.prime_max_award_amount > 0.0) {
            amt_obj["upper_bound"] = targeting.prime_max_award_amount;
        }
        filters["award_amounts"] = lastelle::JsonArray{lastelle::JsonValue(std::move(amt_obj))};
    }
    if (!targeting.naics_codes.empty()) {
        filters["naics_codes"] = to_json_array(targeting.naics_codes);
    }
    if (!targeting.psc_codes.empty()) {
        filters["psc_codes"] = to_json_array(targeting.psc_codes);
    }

    int bounded_limit = std::clamp(spec.limit, 1, 100);
    lastelle::JsonObject payload;
    payload["filters"] = lastelle::JsonValue(std::move(filters));
    payload["fields"] = lastelle::JsonArray{"Award ID",
                                            "Recipient Name",
                                            "Start Date",
                                            "End Date",
                                            "Award Amount",
                                            "Contract Award Type",
                                            "Awarding Agency",
                                            "Description",
                                            "Awarding Sub Agency",
                                            "NAICS",
                                            "PSC",
                                            "generated_internal_id"};
    payload["page"] = 1;
    payload["limit"] = bounded_limit;
    payload["sort"] = spec.sort_field;
    payload["order"] = "desc";
    return lastelle::JsonValue(std::move(payload)).dump();
}

}

std::string normalize_entity_name(const std::string& raw_name) {
    static const std::set<std::string> kLegalSuffixes = {
        "INC", "INCORPORATED", "LLC", "LLP", "CORP", "CO", "CORPORATION", "LTD", "LP", "PLC", "USA", "US", "GROUP"};
    std::string upper = to_upper_ascii(raw_name);
    for (char& ch : upper) {
        if (std::isalnum(static_cast<unsigned char>(ch)) == 0) ch = ' ';
    }
    std::istringstream iss(upper);
    std::string tok;
    std::string out;
    while (iss >> tok) {
        if (kLegalSuffixes.count(tok) > 0) continue;
        if (!out.empty()) out.push_back(' ');
        out += tok;
    }
    return out;
}

std::optional<PrimeSbloEntry> lookup_prime_sblo(const std::string& recipient_name) {
    std::string norm = normalize_entity_name(recipient_name);
    if (norm.empty()) return std::nullopt;
    std::string padded = " " + norm + " ";
    for (const auto& entry : sblo_directory()) {
        for (const auto& alias : entry.aliases) {
            std::string norm_alias = normalize_entity_name(alias);
            if (norm_alias.empty()) continue;
            if (padded.find(" " + norm_alias + " ") != std::string::npos) {
                return entry;
            }
        }
    }
    return std::nullopt;
}

std::vector<PrimeRecord> fetch_recent_prime_awards(const TargetingConfig& targeting, const PrimeFetchOptions& options,
                                                   const HttpTransportFn& transport) {
    SimpleDate end_dt = options.has_anchor_date ? options.anchor_date : today_utc_date();
    int days = options.lookback_days > 0 ? options.lookback_days : targeting.usaspending_lookback_days;
    SimpleDate start_dt = subtract_days(end_dt, days);

    std::vector<UsaQuerySpec> queries = {{start_dt, end_dt, true, false, "Start Date", options.limit},
                                         {start_dt, end_dt, false, false, "Award Amount", options.limit},
                                         {start_dt, end_dt, true, true, "Start Date", options.limit}};

    std::set<std::string> seen_ids;
    std::vector<PrimeRecord> out;
    std::string last_error;
    bool any_ok = false;

    for (const auto& q : queries) {
        HttpRequest req;
        req.method = "POST";
        req.url = kUsaSpendingSearchUrl;
        req.headers = {{"Content-Type", "application/json"},
                       {"Accept", "application/json"},
                       {"User-Agent", "LastelleAI-DailyBrief/2.0 (https://lastelle.ai)"}};
        req.body = build_usaspending_payload(targeting, q);
        req.timeout_seconds = options.timeout_seconds;

        HttpResponse resp = transport ? transport(req) : perform_http_request(req);
        if (!resp.ok) {
            last_error = resp.error;
            continue;
        }
        any_ok = true;

        lastelle::JsonValue doc = lastelle::JsonValue::parse(resp.body);
        const lastelle::JsonValue* results = doc.get("results");
        if (results == nullptr || !results->is_array()) {
            continue;
        }

        for (const auto& row : results->as_array()) {
            if (!row.is_object()) continue;
            PrimeRecord rec;
            rec.award_id = trim_ascii(row.get_string("Award ID"));
            rec.internal_id = trim_ascii(row.get_string("generated_internal_id"));
            rec.record_id = "PRIME-" + (!rec.award_id.empty() ? rec.award_id : rec.internal_id);
            if (rec.record_id == "PRIME-" || seen_ids.count(rec.record_id) > 0) continue;
            seen_ids.insert(rec.record_id);

            rec.recipient_name = trim_ascii(row.get_string("Recipient Name"));
            rec.award_amount = json_get_number(row, "Award Amount", 0.0);
            rec.start_date = trim_ascii(row.get_string("Start Date"));
            rec.end_date = trim_ascii(row.get_string("End Date"));
            rec.awarding_agency = trim_ascii(row.get_string("Awarding Agency"));
            rec.awarding_sub_agency = trim_ascii(row.get_string("Awarding Sub Agency"));
            rec.naics_code = extract_code_field(row, {"NAICS", "NAICS Code"});
            rec.psc_code = to_upper_ascii(extract_code_field(row, {"PSC", nullptr}));
            rec.contract_type = trim_ascii(row.get_string("Contract Award Type"));
            rec.is_idv_parent = q.idv_parents;
            rec.description = trim_ascii(row.get_string("Description"));
            rec.url = !rec.internal_id.empty() ? ("https://www.usaspending.gov/award/" + rec.internal_id)
                                               : "https://www.usaspending.gov/search";

            std::optional<PrimeSbloEntry> sblo = lookup_prime_sblo(rec.recipient_name);
            if (sblo.has_value()) {
                rec.sblo_prime_name = sblo->canonical_name;
                rec.sblo_portal_url = sblo->portal_url;
                rec.sblo_notes = sblo->sblo_notes;
                rec.sdvosb_priority = sblo->sdvosb_priority;
            } else {
                rec.sblo_notes =
                    "Locate prime or subprime SBLO and pitch immediate Day-1 engineering execution to close "
                    "open FAR 52.219-9 veteran quotas.";
                rec.sdvosb_priority = "Verify Large Business / FAR 52.219-9 subcontracting mandate (>= $750K).";
            }
            out.push_back(std::move(rec));
        }
    }
    if (!any_ok && !last_error.empty()) {
        throw std::runtime_error("USAspending query failed: " + last_error);
    }
    return out;
}

}
