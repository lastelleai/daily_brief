#include "federal_radar.hpp"

#include "json.hpp"

#include <algorithm>
#include <cctype>
#include <set>
#include <stdexcept>
#include <string>

namespace brief {

namespace {

constexpr const char* kDiuOpenUrl = "https://www.diu.mil/work-with-us/open-solicitations";
constexpr const char* kGrantsSearchUrl = "https://api.grants.gov/v1/api/search2";

std::string decode_html_entities(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    size_t i = 0;
    while (i < raw.size()) {
        if (raw[i] == '&') {
            size_t semi = raw.find(';', i + 1);
            if (semi != std::string::npos && semi - i <= 10) {
                std::string ent = raw.substr(i + 1, semi - i - 1);
                if (ent == "amp") {
                    out.push_back('&');
                    i = semi + 1;
                    continue;
                }
                if (ent == "lt") {
                    out.push_back('<');
                    i = semi + 1;
                    continue;
                }
                if (ent == "gt") {
                    out.push_back('>');
                    i = semi + 1;
                    continue;
                }
                if (ent == "quot") {
                    out.push_back('"');
                    i = semi + 1;
                    continue;
                }
                if (ent == "#39" || ent == "#x27" || ent == "apos") {
                    out.push_back('\'');
                    i = semi + 1;
                    continue;
                }
                if (ent == "ndash" || ent == "mdash") {
                    out.push_back('-');
                    i = semi + 1;
                    continue;
                }
                if (ent == "nbsp") {
                    out.push_back(' ');
                    i = semi + 1;
                    continue;
                }
            }
        }
        out.push_back(raw[i]);
        ++i;
    }
    return out;
}

std::string strip_html_tags(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    bool in_tag = false;
    for (char ch : raw) {
        if (ch == '<') {
            in_tag = true;
            continue;
        }
        if (ch == '>') {
            in_tag = false;
            continue;
        }
        if (!in_tag) out.push_back(ch);
    }
    return trim_ascii(decode_html_entities(out));
}

std::string normalize_grants_date(const std::string& raw) {
    std::string t = trim_ascii(raw);
    if (t.empty()) return "";
    if (auto parsed = parse_flexible_date(t); parsed.has_value()) {
        if (parsed->year > 2040) return "";
        return format_iso_date(*parsed);
    }
    return "";
}

std::string extract_iso_date_prefix(const std::string& text) {
    for (size_t i = 0; i + 10 <= text.size(); ++i) {
        if (std::isdigit(static_cast<unsigned char>(text[i])) != 0 &&
            std::isdigit(static_cast<unsigned char>(text[i + 1])) != 0 &&
            std::isdigit(static_cast<unsigned char>(text[i + 2])) != 0 &&
            std::isdigit(static_cast<unsigned char>(text[i + 3])) != 0 && text[i + 4] == '-' &&
            std::isdigit(static_cast<unsigned char>(text[i + 5])) != 0 &&
            std::isdigit(static_cast<unsigned char>(text[i + 6])) != 0 && text[i + 7] == '-' &&
            std::isdigit(static_cast<unsigned char>(text[i + 8])) != 0 &&
            std::isdigit(static_cast<unsigned char>(text[i + 9])) != 0) {
            return text.substr(i, 10);
        }
    }
    return "";
}

struct TagExtractSpec {
    const std::string& html;
    size_t start_pos = 0;
    const char* open_prefix = nullptr;
    const char* close_tag = nullptr;
};

std::string extract_tag_inner(const TagExtractSpec& spec, size_t& next_pos) {
    if (spec.open_prefix == nullptr || spec.close_tag == nullptr) return "";
    size_t open = spec.html.find(spec.open_prefix, spec.start_pos);
    if (open == std::string::npos) return "";
    size_t gt = spec.html.find('>', open);
    if (gt == std::string::npos) return "";
    size_t close = spec.html.find(spec.close_tag, gt + 1);
    if (close == std::string::npos) return "";
    next_pos = close + std::char_traits<char>::length(spec.close_tag);
    return strip_html_tags(spec.html.substr(gt + 1, close - (gt + 1)));
}

}

std::vector<SamRecord> fetch_diu_solicitations(const FederalFetchOptions& options, const HttpTransportFn& transport) {
    HttpRequest req;
    req.method = "GET";
    req.url = kDiuOpenUrl;
    req.headers = {{"Accept", "text/html"}, {"User-Agent", "LastelleAI-DailyBrief/2.0 (https://lastelle.ai)"}};
    req.timeout_seconds = options.timeout_seconds;

    HttpResponse resp = transport ? transport(req) : perform_http_request(req);
    if (!resp.ok) {
        throw std::runtime_error("DIU CSO query failed: " + resp.error);
    }

    const std::string marker = "href=\"/work-with-us/submit-solution/";
    std::set<std::string> seen_ids;
    std::vector<SamRecord> out;

    size_t pos = 0;
    while ((pos = resp.body.find(marker, pos)) != std::string::npos) {
        size_t id_start = pos + marker.size();
        size_t id_end = resp.body.find('"', id_start);
        if (id_end == std::string::npos || id_end <= id_start) {
            pos = id_start;
            continue;
        }
        std::string proj_id = trim_ascii(resp.body.substr(id_start, id_end - id_start));
        size_t anchor_close = resp.body.find("</a>", id_end);
        if (anchor_close == std::string::npos) break;
        std::string inner = resp.body.substr(id_end, anchor_close - id_end);
        pos = anchor_close + 4;

        if (proj_id.empty() || seen_ids.count(proj_id) > 0) continue;
        seen_ids.insert(proj_id);

        size_t cur = 0;
        std::string portfolio = extract_tag_inner({inner, cur, "<h6", "</h6>"}, cur);
        size_t p_cur = 0;
        std::string title = extract_tag_inner({inner, p_cur, "<p", "</p>"}, p_cur);
        std::string closing_line = extract_tag_inner({inner, p_cur, "<p", "</p>"}, p_cur);
        if (title.empty()) continue;

        SamRecord rec;
        rec.record_id = "DIU-" + proj_id;
        rec.notice_id = proj_id;
        rec.solicitation_number = proj_id;
        if (!portfolio.empty()) {
            rec.title = "DIU ";
            rec.title += portfolio;
            rec.title += ": ";
            rec.title += title;
        } else {
            rec.title = "DIU CSO: ";
            rec.title += title;
        }
        rec.agency = "Defense Innovation Unit (DoD)";
        rec.naics_code = "541715";
        rec.psc_code = "AC12";
        rec.procurement_type = "DIU Commercial Solutions Opening (CSO)";
        rec.set_aside_desc = "Commercial Solutions Opening (OTA)";
        rec.response_deadline = extract_iso_date_prefix(closing_line);
        rec.description = "Defense Innovation Unit Commercial Solutions Opening rapid prototyping OTA. Portfolio: ";
        rec.description += portfolio;
        rec.description += ". Scope: ";
        rec.description += title;
        rec.description += ". ";
        rec.description += closing_line;
        rec.url = "https://www.diu.mil/work-with-us/submit-solution/" + proj_id;
        rec.poc_name = "DIU Solution Submission Portal";
        rec.poc_email = rec.url;
        out.push_back(std::move(rec));
    }

    return out;
}

std::vector<SamRecord> fetch_grants_gov_opportunities(const FederalFetchOptions& options,
                                                      const HttpTransportFn& transport) {
    int rows = std::clamp(options.limit, 1, 100);

    lastelle::JsonObject st_query;
    st_query["rows"] = rows;
    st_query["fundingCategories"] = "ST";
    st_query["eligibilities"] = "23|22|99";
    st_query["oppStatuses"] = "posted|forecasted";
    st_query["sortBy"] = "openDate|desc";

    lastelle::JsonObject kw_query;
    kw_query["rows"] = std::min(rows, 25);
    kw_query["keyword"] = "cybersecurity";
    kw_query["eligibilities"] = "23|22|99";
    kw_query["oppStatuses"] = "posted";
    kw_query["sortBy"] = "openDate|desc";

    std::vector<std::string> payloads = {lastelle::JsonValue(std::move(st_query)).dump(),
                                         lastelle::JsonValue(std::move(kw_query)).dump()};

    std::set<std::string> seen_ids;
    std::vector<SamRecord> out;
    std::string last_error;
    bool any_ok = false;

    for (const auto& body : payloads) {
        HttpRequest req;
        req.method = "POST";
        req.url = kGrantsSearchUrl;
        req.headers = {{"Content-Type", "application/json"},
                       {"Accept", "application/json"},
                       {"User-Agent", "LastelleAI-DailyBrief/2.0 (https://lastelle.ai)"}};
        req.body = body;
        req.timeout_seconds = options.timeout_seconds;

        HttpResponse resp = transport ? transport(req) : perform_http_request(req);
        if (!resp.ok) {
            last_error = resp.error;
            continue;
        }
        any_ok = true;

        lastelle::JsonValue doc = lastelle::JsonValue::parse(resp.body);
        const lastelle::JsonValue* data = doc.get("data");
        if (data == nullptr || !data->is_object()) continue;
        const lastelle::JsonValue* hits = data->get("oppHits");
        if (hits == nullptr || !hits->is_array()) continue;

        for (const auto& hit : hits->as_array()) {
            if (!hit.is_object()) continue;
            std::string opp_id = trim_ascii(hit.get_string("id"));
            if (opp_id.empty() || seen_ids.count(opp_id) > 0) continue;
            seen_ids.insert(opp_id);

            std::string title = trim_ascii(decode_html_entities(hit.get_string("title")));
            if (title.empty()) continue;

            std::string agency = trim_ascii(decode_html_entities(hit.get_string("agency")));
            std::string agency_code = trim_ascii(hit.get_string("agencyCode"));
            if (agency.empty()) agency = agency_code;

            std::string opp_num = trim_ascii(hit.get_string("number"));
            std::string opp_status = trim_ascii(hit.get_string("oppStatus"));

            SamRecord rec;
            rec.record_id = "GRANT-" + opp_id;
            rec.notice_id = opp_id;
            rec.solicitation_number = opp_num;
            rec.title = title;
            rec.agency = agency;
            rec.naics_code = "541715";
            rec.procurement_type =
                (opp_status == "forecasted") ? "Forecasted Federal R&D Grant / BAA" : "Federal BAA / R&D Opportunity";
            rec.set_aside_desc = "Small Business / For-Profit R&D Eligible";
            rec.posted_date = normalize_grants_date(hit.get_string("openDate"));
            rec.response_deadline = normalize_grants_date(hit.get_string("closeDate"));
            rec.description = title;
            rec.description += " (";
            rec.description += agency;
            rec.description += ", ";
            rec.description += agency_code;
            rec.description += ", ";
            rec.description += opp_num;
            rec.description += ", federal R&D broad agency announcement / small business eligible).";
            rec.url = "https://www.grants.gov/search-results-detail/" + opp_id;
            rec.poc_name = "Grants.gov Program Office";
            rec.poc_email = rec.url;
            out.push_back(std::move(rec));
        }
    }

    if (!any_ok && !last_error.empty()) {
        throw std::runtime_error("Grants.gov query failed: " + last_error);
    }

    return out;
}

}
