#include "sam_radar.hpp"

#include "json.hpp"

#include <algorithm>
#include <map>
#include <set>
#include <stdexcept>

namespace brief {

namespace {

constexpr const char* kSamSearchUrl = "https://api.sam.gov/opportunities/v2/search";

std::string ptype_label(const std::string& raw_ptype) {
    static const std::map<std::string, std::string> kLabels = {
        {"r", "Sources Sought"},     {"p", "Presolicitation"},
        {"o", "Solicitation"},       {"k", "Combined Synopsis/Solicitation"},
        {"a", "Award Notice"},       {"s", "Special Notice"},
        {"u", "Justification (J&A)"}};
    std::string low = to_lower_ascii(trim_ascii(raw_ptype));
    auto it = kLabels.find(low);
    if (it != kLabels.end()) return it->second;
    return trim_ascii(raw_ptype);
}

std::string join_csv(const std::vector<std::string>& items) {
    std::string out;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) out.push_back(',');
        out += items[i];
    }
    return out;
}

std::string build_query_url(const std::vector<HttpHeader>& params) {
    std::string url = std::string(kSamSearchUrl) + "?";
    for (size_t i = 0; i < params.size(); ++i) {
        if (i > 0) url.push_back('&');
        url += url_encode_component(params[i].name) + "=" + url_encode_component(params[i].value);
    }
    return url;
}

}

std::vector<SamRecord> fetch_sam_opportunities(const TargetingConfig& targeting, const SamFetchOptions& options,
                                               const HttpTransportFn& transport) {
    std::string key = trim_ascii(options.api_key);
    if (key.empty()) return {};

    SimpleDate end_dt = options.has_anchor_date ? options.anchor_date : today_utc_date();
    int days = options.lookback_days > 0 ? options.lookback_days : targeting.sam_lookback_days;
    SimpleDate start_dt = subtract_days(end_dt, days);

    std::string ptypes =
        targeting.sam_procurement_types.empty() ? "r,p,k,o,s,a" : join_csv(targeting.sam_procurement_types);
    std::string ccode = join_csv(targeting.psc_codes);
    std::string limit_str = std::to_string(std::clamp(options.limit_per_naics, 1, 100));

    std::set<std::string> seen_ids;
    std::vector<SamRecord> out;

    for (const auto& naics : targeting.naics_codes) {
        std::vector<HttpHeader> params = {{"api_key", key},
                                          {"postedFrom", format_us_date(start_dt)},
                                          {"postedTo", format_us_date(end_dt)},
                                          {"ncode", naics},
                                          {"ptype", ptypes},
                                          {"limit", limit_str},
                                          {"offset", "0"}};
        if (!ccode.empty()) {
            params.push_back({"ccode", ccode});
        }

        HttpRequest req;
        req.method = "GET";
        req.url = build_query_url(params);
        req.headers = {{"Accept", "application/json"},
                       {"User-Agent", "LastelleAI-DailyBrief/2.0 (https://lastelle.ai)"}};
        req.timeout_seconds = options.timeout_seconds;

        HttpResponse resp = transport ? transport(req) : perform_http_request(req);
        if (!resp.ok) {
            throw std::runtime_error("SAM.gov query failed for NAICS " + naics + ": " + resp.error);
        }

        lastelle::JsonValue doc = lastelle::JsonValue::parse(resp.body);
        const lastelle::JsonValue* opps = doc.get("opportunitiesData");
        if (opps == nullptr || !opps->is_array()) continue;

        for (const auto& opp : opps->as_array()) {
            if (!opp.is_object()) continue;
            std::string notice_id = trim_ascii(opp.get_string("noticeId"));
            if (notice_id.empty() || seen_ids.count(notice_id) > 0) continue;
            seen_ids.insert(notice_id);

            SamRecord rec;
            rec.record_id = "SAM-" + notice_id;
            rec.notice_id = notice_id;
            rec.solicitation_number = trim_ascii(opp.get_string("solicitationNumber"));
            rec.title = trim_ascii(opp.get_string("title"));
            std::string full_parent = trim_ascii(opp.get_string("fullParentPathName"));
            rec.agency = !full_parent.empty() ? full_parent : trim_ascii(opp.get_string("department"));
            std::string opp_naics = trim_ascii(opp.get_string("naicsCode"));
            rec.naics_code = !opp_naics.empty() ? opp_naics : naics;
            rec.psc_code = to_upper_ascii(trim_ascii(opp.get_string("classificationCode")));

            std::string raw_ptype = trim_ascii(opp.get_string("type"));
            if (raw_ptype.empty()) raw_ptype = trim_ascii(opp.get_string("baseType"));
            rec.procurement_type = ptype_label(raw_ptype);

            rec.set_aside_code = trim_ascii(opp.get_string("typeOfSetAside"));
            rec.set_aside_desc = trim_ascii(opp.get_string("typeOfSetAsideDescription"));
            rec.posted_date = trim_ascii(opp.get_string("postedDate"));
            rec.response_deadline = trim_ascii(opp.get_string("responseDeadLine"));
            rec.description = trim_ascii(opp.get_string("description"));
            std::string ui_link = trim_ascii(opp.get_string("uiLink"));
            rec.url = !ui_link.empty() ? ui_link : ("https://sam.gov/opp/" + notice_id + "/view");

            if (const lastelle::JsonValue* pocs = opp.get("pointOfContact");
                pocs != nullptr && pocs->is_array() && !pocs->as_array().empty()) {
                const auto& first = pocs->as_array().front();
                if (first.is_object()) {
                    rec.poc_name = trim_ascii(first.get_string("fullName"));
                    rec.poc_email = trim_ascii(first.get_string("email"));
                }
            }

            if (const lastelle::JsonValue* award = opp.get("award"); award != nullptr && award->is_object()) {
                rec.award_amount = json_get_number(*award, "amount", 0.0);
                if (const lastelle::JsonValue* awardee = award->get("awardee");
                    awardee != nullptr && awardee->is_object()) {
                    rec.awardee_name = trim_ascii(awardee->get_string("name"));
                }
            }

            out.push_back(std::move(rec));
        }
    }

    return out;
}

}
