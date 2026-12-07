#include "domain.hpp"

#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace brief {

namespace {

int64_t days_from_civil(const SimpleDate& d) {
    int64_t y = d.year - (d.month <= 2 ? 1 : 0);
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t m = d.month;
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d.day - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

SimpleDate civil_from_days(int64_t z) {
    int64_t shifted = z + 719468;
    int64_t era = (shifted >= 0 ? shifted : shifted - 146096) / 146097;
    int64_t doe = shifted - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = yoe + era * 400;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    int64_t day = doy - (153 * mp + 2) / 5 + 1;
    int64_t month = mp + (mp < 10 ? 3 : -9);
    y += (month <= 2 ? 1 : 0);
    return {static_cast<int>(y), static_cast<int>(month), static_cast<int>(day)};
}

std::string format_with_commas(int64_t value) {
    bool neg = value < 0;
    uint64_t mag = neg ? static_cast<uint64_t>(-(value + 1)) + 1U : static_cast<uint64_t>(value);
    std::string raw = std::to_string(mag);
    std::string out;
    size_t len = raw.size();
    for (size_t i = 0; i < len; ++i) {
        if (i > 0 && (len - i) % 3 == 0) out.push_back(',');
        out.push_back(raw[i]);
    }
    return neg ? ("-" + out) : out;
}

bool valid_civil_date(const SimpleDate& d) {
    if (d.year < 1900 || d.year > 2200 || d.month < 1 || d.month > 12 || d.day < 1 || d.day > 31) return false;
    SimpleDate roundtrip = civil_from_days(days_from_civil(d));
    return roundtrip.year == d.year && roundtrip.month == d.month && roundtrip.day == d.day;
}

lastelle::JsonArray to_json_string_array(const std::vector<std::string>& items) {
    lastelle::JsonArray arr;
    arr.reserve(items.size());
    for (const auto& item : items) {
        arr.emplace_back(item);
    }
    return arr;
}

}

std::string to_lower_ascii(const std::string& input) {
    std::string out = input;
    for (char& ch : out) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return out;
}

std::string to_upper_ascii(const std::string& input) {
    std::string out = input;
    for (char& ch : out) {
        ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    }
    return out;
}

std::string trim_ascii(const std::string& input) {
    size_t start = 0;
    while (start < input.size() && std::isspace(static_cast<unsigned char>(input[start])) != 0) {
        ++start;
    }
    size_t end = input.size();
    while (end > start && std::isspace(static_cast<unsigned char>(input[end - 1])) != 0) {
        --end;
    }
    return input.substr(start, end - start);
}

std::string html_escape(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 16);
    for (char ch : input) {
        switch (ch) {
        case '&':
            out += "&amp;";
            break;
        case '<':
            out += "&lt;";
            break;
        case '>':
            out += "&gt;";
            break;
        case '"':
            out += "&quot;";
            break;
        case '\'':
            out += "&#x27;";
            break;
        default:
            out.push_back(ch);
            break;
        }
    }
    return out;
}

std::string base64_encode(const std::string& bytes) {
    static constexpr const char* kAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((bytes.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 2 < bytes.size()) {
        uint32_t triple = (static_cast<uint32_t>(static_cast<unsigned char>(bytes[i])) << 16U) |
                          (static_cast<uint32_t>(static_cast<unsigned char>(bytes[i + 1])) << 8U) |
                          static_cast<uint32_t>(static_cast<unsigned char>(bytes[i + 2]));
        out.push_back(kAlphabet[(triple >> 18U) & 0x3FU]);
        out.push_back(kAlphabet[(triple >> 12U) & 0x3FU]);
        out.push_back(kAlphabet[(triple >> 6U) & 0x3FU]);
        out.push_back(kAlphabet[triple & 0x3FU]);
        i += 3;
    }
    size_t rem = bytes.size() - i;
    if (rem == 1) {
        uint32_t triple = static_cast<uint32_t>(static_cast<unsigned char>(bytes[i])) << 16U;
        out.push_back(kAlphabet[(triple >> 18U) & 0x3FU]);
        out.push_back(kAlphabet[(triple >> 12U) & 0x3FU]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        uint32_t triple = (static_cast<uint32_t>(static_cast<unsigned char>(bytes[i])) << 16U) |
                          (static_cast<uint32_t>(static_cast<unsigned char>(bytes[i + 1])) << 8U);
        out.push_back(kAlphabet[(triple >> 18U) & 0x3FU]);
        out.push_back(kAlphabet[(triple >> 12U) & 0x3FU]);
        out.push_back(kAlphabet[(triple >> 6U) & 0x3FU]);
        out.push_back('=');
    }
    return out;
}

std::string format_money_short(double amount) {
    if (!std::isfinite(amount) || amount <= 0.0) return "Undisclosed";
    std::ostringstream oss;
    oss << std::fixed;
    if (amount >= 1000000000.0) {
        oss << "$" << std::setprecision(2) << (amount / 1000000000.0) << "B";
        return oss.str();
    }
    if (amount >= 1000000.0) {
        oss << "$" << std::setprecision(1) << (amount / 1000000.0) << "M";
        return oss.str();
    }
    return "$" + format_with_commas(static_cast<int64_t>(std::llround(amount)));
}

std::string format_money_prose(double amount) {
    if (!std::isfinite(amount) || amount <= 0.0) return "an undisclosed sum";
    std::ostringstream oss;
    oss << std::fixed;
    if (amount >= 1000000000.0) {
        oss << "$" << std::setprecision(2) << (amount / 1000000000.0) << " billion";
        return oss.str();
    }
    if (amount >= 1000000.0) {
        oss << "$" << std::setprecision(1) << (amount / 1000000.0) << " million";
        return oss.str();
    }
    return "$" + format_with_commas(static_cast<int64_t>(std::llround(amount)));
}

std::string format_money_exact(double amount) {
    if (!std::isfinite(amount) || amount <= 0.0) return "Undisclosed";
    return "$" + format_with_commas(static_cast<int64_t>(std::llround(amount)));
}

SimpleDate today_utc_date() {
    std::time_t now = std::time(nullptr);
    std::tm utc{};
    gmtime_r(&now, &utc);
    return {utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday};
}

std::string format_iso_date(const SimpleDate& d) {
    std::array<char, 16> buf{};
    std::snprintf(buf.data(), buf.size(), "%04d-%02d-%02d", d.year, d.month, d.day);
    return std::string(buf.data());
}

std::string format_us_date(const SimpleDate& d) {
    std::array<char, 16> buf{};
    std::snprintf(buf.data(), buf.size(), "%02d/%02d/%04d", d.month, d.day, d.year);
    return std::string(buf.data());
}

std::string format_dateline(const SimpleDate& d) {
    static constexpr std::array<const char*, 7> kWeekdays = {"Sunday",   "Monday", "Tuesday", "Wednesday",
                                                             "Thursday", "Friday", "Saturday"};
    static constexpr std::array<const char*, 12> kMonths = {"January",   "February", "March",    "April",
                                                            "May",       "June",     "July",     "August",
                                                            "September", "October",  "November", "December"};
    int64_t z = days_from_civil(d);
    int64_t wd = (z + 4) % 7;
    if (wd < 0) wd += 7;
    size_t month_idx = (d.month >= 1 && d.month <= 12) ? static_cast<size_t>(d.month - 1) : size_t{0};
    return std::string(kWeekdays[static_cast<size_t>(wd)]) + ", " + kMonths[month_idx] + " " + std::to_string(d.day) +
           ", " + std::to_string(d.year);
}

int day_of_year(const SimpleDate& d) {
    int64_t start = days_from_civil({d.year, 1, 1});
    return static_cast<int>(days_from_civil(d) - start + 1);
}

SimpleDate subtract_days(const SimpleDate& d, int days) {
    return civil_from_days(days_from_civil(d) - static_cast<int64_t>(days));
}

std::optional<SimpleDate> parse_flexible_date(const std::string& raw) {
    std::string cleaned = trim_ascii(raw);
    if (cleaned.size() >= 10 && cleaned[4] == '-' && cleaned[7] == '-') {
        int y = 0;
        int m = 0;
        int day = 0;
        if (std::sscanf(cleaned.c_str(), "%4d-%2d-%2d", &y, &m, &day) == 3) {
            SimpleDate parsed{y, m, day};
            if (valid_civil_date(parsed)) return parsed;
        }
    }
    if (cleaned.size() >= 10 && cleaned[2] == '/' && cleaned[5] == '/') {
        int m = 0;
        int day = 0;
        int y = 0;
        if (std::sscanf(cleaned.c_str(), "%2d/%2d/%4d", &m, &day, &y) == 3) {
            SimpleDate parsed{y, m, day};
            if (valid_civil_date(parsed)) return parsed;
        }
    }
    return std::nullopt;
}

int days_between(const DateDeltaSpec& spec) {
    return static_cast<int>(days_from_civil(spec.to) - days_from_civil(spec.from));
}

double json_get_number(const lastelle::JsonValue& obj, const std::string& key, double fallback) {
    const lastelle::JsonValue* val = obj.get(key);
    if (val == nullptr) return fallback;
    if (val->is_double()) {
        double d = std::get<double>(val->data);
        return std::isfinite(d) ? d : fallback;
    }
    if (val->is_int()) return static_cast<double>(std::get<int64_t>(val->data));
    if (val->is_string()) {
        try {
            double d = std::stod(val->as_string());
            return std::isfinite(d) ? d : fallback;
        } catch (const std::exception&) {
            return fallback;
        }
    }
    return fallback;
}

lastelle::JsonValue sam_record_to_json(const SamRecord& rec) {
    lastelle::JsonObject obj;
    obj["record_id"] = rec.record_id;
    obj["notice_id"] = rec.notice_id;
    obj["solicitation_number"] = rec.solicitation_number;
    obj["title"] = rec.title;
    obj["agency"] = rec.agency;
    obj["naics_code"] = rec.naics_code;
    obj["psc_code"] = rec.psc_code;
    obj["procurement_type"] = rec.procurement_type;
    obj["set_aside_code"] = rec.set_aside_code;
    obj["set_aside_desc"] = rec.set_aside_desc;
    obj["posted_date"] = rec.posted_date;
    obj["response_deadline"] = rec.response_deadline;
    obj["poc_name"] = rec.poc_name;
    obj["poc_email"] = rec.poc_email;
    obj["awardee_name"] = rec.awardee_name;
    obj["award_amount"] = rec.award_amount;
    obj["description"] = rec.description;
    obj["url"] = rec.url;
    obj["vet_pathway"] = rec.vet_pathway;
    obj["vet_speed"] = rec.vet_speed;
    obj["vet_lanes"] = to_json_string_array(rec.vet_lanes);
    obj["match_provenance"] = to_json_string_array(rec.match_provenance);
    return lastelle::JsonValue(std::move(obj));
}

lastelle::JsonValue prime_record_to_json(const PrimeRecord& rec) {
    lastelle::JsonObject obj;
    obj["record_id"] = rec.record_id;
    obj["award_id"] = rec.award_id;
    obj["internal_id"] = rec.internal_id;
    obj["recipient_name"] = rec.recipient_name;
    obj["award_amount"] = rec.award_amount;
    obj["start_date"] = rec.start_date;
    obj["end_date"] = rec.end_date;
    obj["awarding_agency"] = rec.awarding_agency;
    obj["awarding_sub_agency"] = rec.awarding_sub_agency;
    obj["naics_code"] = rec.naics_code;
    obj["psc_code"] = rec.psc_code;
    obj["contract_type"] = rec.contract_type;
    obj["is_idv_parent"] = rec.is_idv_parent;
    obj["description"] = rec.description;
    obj["url"] = rec.url;
    obj["sblo_prime_name"] = rec.sblo_prime_name;
    obj["sblo_portal_url"] = rec.sblo_portal_url;
    obj["sblo_notes"] = rec.sblo_notes;
    obj["sdvosb_priority"] = rec.sdvosb_priority;
    obj["vet_pathway"] = rec.vet_pathway;
    obj["vet_speed"] = rec.vet_speed;
    obj["vet_lanes"] = to_json_string_array(rec.vet_lanes);
    obj["match_provenance"] = to_json_string_array(rec.match_provenance);
    return lastelle::JsonValue(std::move(obj));
}

}
