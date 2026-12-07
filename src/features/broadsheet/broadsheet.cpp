#include "broadsheet.hpp"

#include "audit_ledger.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <filesystem>
#include <map>
#include <sstream>

namespace brief {

namespace {

constexpr const char* kSerifFont = "'Baskerville', 'Georgia', 'Times New Roman', Times, serif";
constexpr const char* kSansFont = "'Helvetica Neue', -apple-system, BlinkMacSystemFont, Arial, sans-serif";

struct AssetSpec {
    const char* filename;
    const char* cid;
};

std::string load_asset_src(const std::string& assets_dir, const AssetSpec& spec, bool use_cid) {
    std::filesystem::path p = std::filesystem::path(assets_dir) / spec.filename;
    lastelle::FileReadResult file = lastelle::read_regular_file_bytes(p.string());
    if (!file.ok || file.content.empty()) return "";
    if (use_cid) return std::string("cid:") + spec.cid;
    return "data:image/png;base64," + base64_encode(file.content);
}

std::string number_word(size_t n, bool capitalize) {
    static constexpr std::array<const char*, 10> kWords = {"zero", "one", "two",   "three", "four",
                                                           "five", "six", "seven", "eight", "nine"};
    std::string word = (n < kWords.size()) ? std::string(kWords[n]) : std::to_string(n);
    if (capitalize && !word.empty() && word[0] >= 'a' && word[0] <= 'z') {
        word[0] = static_cast<char>(word[0] - ('a' - 'A'));
    }
    return word;
}

std::string join_names(const std::vector<std::string>& names) {
    if (names.empty()) return "";
    if (names.size() == 1) return names[0];
    if (names.size() == 2) return names[0] + " and " + names[1];
    std::string out;
    for (size_t i = 0; i + 1 < names.size(); ++i) {
        if (i > 0) out += ", ";
        out += names[i];
    }
    out += ", and " + names.back();
    return out;
}

std::string clean_prime_name(const TrackedRecord& item) {
    std::string name = trim_ascii(item.payload.get_string("sblo_prime_name"));
    if (name.empty()) name = trim_ascii(item.payload.get_string("recipient_name"));
    if (name.empty()) name = trim_ascii(item.recipient_or_set_aside);
    if (name.empty()) name = "Federal Prime";
    return name;
}

std::string clean_snippet(const std::string& raw, size_t max_len) {
    std::istringstream iss(raw);
    std::string word;
    std::string out;
    while (iss >> word) {
        if (!out.empty()) out.push_back(' ');
        out += word;
    }
    if (out.empty()) return "Technical modernization and mission systems support.";
    if (out.size() > max_len) {
        out = out.substr(0, max_len);
        size_t sp = out.rfind(' ');
        if (sp != std::string::npos && sp > 20) out = out.substr(0, sp);
        while (!out.empty() && (out.back() == ',' || out.back() == ';' || out.back() == ':')) {
            out.pop_back();
        }
        out.push_back('.');
    } else if (out.back() != '.') {
        out.push_back('.');
    }
    return out;
}

std::string short_lanes(const lastelle::JsonValue& payload) {
    static const std::map<std::string, std::string> kLaneNames = {
        {"PQC_CRYPTO_ASSURANCE", "PQC & Software Assurance"},
        {"AUSTERE_EDGE_AUTONOMY", "Austere Edge & Autonomy"},
        {"AI_SECURITY_AGENTIC", "AI & MCP Security"},
        {"HYBRID_CLOUD_GOVDATA", "Hybrid Gov Cloud & IAM"},
        {"CUSTOM_GOV_SOFTWARE", "Custom Gov & Procurement SW"}};
    auto lanes = payload.get_string_array("vet_lanes");
    if (lanes.empty()) return "Core Lastelle AI Engineering";
    std::string out;
    for (size_t i = 0; i < lanes.size(); ++i) {
        if (i > 0) out += " · ";
        auto it = kLaneNames.find(lanes[i]);
        out += (it != kLaneNames.end()) ? it->second : lanes[i];
    }
    return out;
}

std::string deadline_badge(const std::string& raw, const SimpleDate& today) {
    static constexpr std::array<const char*, 12> kShortMonths = {"Jan.", "Feb.", "Mar.", "Apr.", "May",  "Jun.",
                                                                 "Jul.", "Aug.", "Sep.", "Oct.", "Nov.", "Dec."};
    auto dt = parse_flexible_date(raw);
    if (!dt.has_value()) return "Open";
    int delta = days_between({today, *dt});
    size_t m_idx = (dt->month >= 1 && dt->month <= 12) ? static_cast<size_t>(dt->month - 1) : size_t{0};
    std::string nice = std::string(kShortMonths[m_idx]) + " " + std::to_string(dt->day);
    if (delta < 0) return nice + " (Closed)";
    if (delta == 0) return nice + " (Today)";
    if (delta == 1) return nice + " (1 Day)";
    return nice + " (" + std::to_string(delta) + " Days)";
}

std::string days_ago_short(const std::string& raw, const SimpleDate& today) {
    auto dt = parse_flexible_date(raw);
    if (!dt.has_value()) return "Recent";
    int delta = days_between({*dt, today});
    if (delta <= 0) return "Today";
    if (delta == 1) return "1 day ago";
    return std::to_string(delta) + " days ago";
}

std::string strip_dept_prefix(const std::string& agency) {
    const std::string prefix = "Department of the ";
    if (agency.rfind(prefix, 0) == 0) return agency.substr(prefix.size());
    return agency.empty() ? "Federal" : agency;
}

std::string format_prime_amount_short(const TrackedRecord& item) {
    if (item.amount > 0.0) return format_money_short(item.amount);
    std::string ctype = trim_ascii(item.payload.get_string("contract_type"));
    if (!ctype.empty() && ctype.size() <= 16) return ctype + " Parent";
    return "IDIQ/GWAC Parent";
}

std::string format_prime_amount_prose(const TrackedRecord& item) {
    if (item.amount > 0.0) return format_money_prose(item.amount);
    return "new multi-year IDIQ/GWAC parent";
}

struct HeadlineDeck {
    std::string headline;
    std::string deck;
};

HeadlineDeck build_headline_deck(const std::vector<TrackedRecord>& sam_items,
                                 const std::vector<TrackedRecord>& prime_items, int rejected_total) {
    std::vector<std::string> prime_names;
    double total_val = 0.0;
    for (const auto& item : prime_items) {
        total_val += item.amount;
        std::string name = clean_prime_name(item);
        if (std::find(prime_names.begin(), prime_names.end(), name) == prime_names.end()) {
            prime_names.push_back(name);
        }
    }
    std::vector<std::string> top_two;
    for (size_t i = 0; i < std::min<size_t>(prime_names.size(), 2); ++i) {
        top_two.push_back(prime_names[i]);
    }

    if (!prime_items.empty() && !sam_items.empty()) {
        return {"Defense Awards Put " + join_names(top_two) + " on Veteran Quota Watch",
                number_word(prime_items.size(), true) + " prime contracts totaling " + format_money_prose(total_val) +
                    " and " + number_word(sam_items.size(), false) + " vetted federal opportunit" +
                    (sam_items.size() == 1 ? "y" : "ies") + " open immediate lanes for Lastelle AI."};
    }
    if (!prime_items.empty()) {
        return {"Fresh Awards Open Veteran Subcontracting Windows at " + join_names(top_two),
                number_word(prime_items.size(), true) + " contracts worth " + format_money_prose(total_val) +
                    " trigger FAR 52.219-9 subcontracting goals."};
    }
    if (!sam_items.empty()) {
        std::string plural = sam_items.size() == 1 ? "" : "s";
        return {number_word(sam_items.size(), true) + " Federal Filing" + plural + " Clear Lastelle AI Scope Gates",
                "Vetting stripped out " + std::to_string(rejected_total) +
                    " off-scope, outside-plant, and reseller notices overnight."};
    }
    return {"Quiet Federal Tape Keeps Focus on Active Prime Introductions",
            std::to_string(rejected_total) +
                " unrelated, outside-plant, or slow-burn postings were discarded overnight; follow up on open SBLO "
                "threads."};
}

std::string render_bar_figure(const std::vector<TrackedRecord>& prime_items,
                              const std::vector<TrackedRecord>& sam_items, int rejected_total) {
    std::ostringstream rows;
    std::string title;
    std::string caption;

    if (!prime_items.empty()) {
        size_t count = std::min<size_t>(prime_items.size(), 4);
        double max_amt = 1.0;
        for (size_t i = 0; i < count; ++i) {
            if (prime_items[i].amount > max_amt) max_amt = prime_items[i].amount;
        }
        for (size_t i = 0; i < count; ++i) {
            const auto& item = prime_items[i];
            int pct = std::clamp(static_cast<int>(std::llround((item.amount / max_amt) * 100.0)), 14, 100);
            rows << "<tr>"
                 << "<td style=\"padding:5px 0 2px 0;font-family:" << kSansFont
                 << ";font-size:11px;font-weight:700;color:#111111;\">" << html_escape(clean_prime_name(item))
                 << " <span style=\"font-weight:400;color:#555555;\">(" << html_escape(strip_dept_prefix(item.agency))
                 << ")</span></td>"
                 << "<td align=\"right\" style=\"padding:5px 0 2px 8px;font-family:" << kSansFont
                 << ";font-size:11px;font-weight:700;color:#111111;white-space:nowrap;"
                    "font-variant-numeric:tabular-nums;\">"
                 << html_escape(format_prime_amount_short(item)) << "</td></tr>"
                 << "<tr><td colspan=\"2\" style=\"padding:0 0 6px 0;\">"
                 << "<table width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" bgcolor=\"#e7e1d4\" "
                    "style=\"background-color:#e7e1d4;height:8px;\"><tr>"
                 << "<td width=\"" << pct
                 << "%\" bgcolor=\"#111111\" "
                    "style=\"background-color:#111111;height:8px;font-size:1px;line-height:1px;\">&nbsp;</td>"
                 << "<td width=\"" << (100 - pct) << "%\" style=\"height:8px;font-size:1px;line-height:1px;\">&nbsp;"
                 << "</td></tr></table></td></tr>";
        }
        title = "Newly Awarded Prime Subcontracting Targets";
        caption = "Source: USAspending.gov · FAR 52.219-9 threshold >= $750K · " + std::to_string(rejected_total) +
                  " off-scope notices filtered out.";
    } else {
        int total = static_cast<int>(sam_items.size()) + rejected_total;
        int kept_pct = std::clamp(
            static_cast<int>(std::llround((static_cast<double>(sam_items.size()) / std::max(1, total)) * 100.0)), 6,
            100);
        rows << "<tr><td style=\"padding:4px 0;font-family:" << kSansFont
             << ";font-size:11px;font-weight:700;color:#111111;\">Cleared Vetting (" << sam_items.size() << ")</td>"
             << "<td align=\"right\" style=\"padding:4px 0;font-family:" << kSansFont
             << ";font-size:11px;color:#555555;\">Filtered Out (" << rejected_total << ")</td></tr>"
             << "<tr><td colspan=\"2\" style=\"padding:2px 0 6px 0;\">"
             << "<table width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" bgcolor=\"#e7e1d4\" "
                "style=\"background-color:#e7e1d4;height:10px;\"><tr>"
             << "<td width=\"" << kept_pct
             << "%\" bgcolor=\"#111111\" style=\"background-color:#111111;height:10px;font-size:1px;\">&nbsp;</td>"
             << "<td width=\"" << (100 - kept_pct) << "%\" style=\"height:10px;font-size:1px;\">&nbsp;</td>"
             << "</tr></table></td></tr>";
        title = "Overnight Federal Vetting Funnel";
        caption = "Source: SAM.gov & USAspending deterministic vetting gate.";
    }

    std::ostringstream out;
    out << "<table class=\"wsj-box\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" "
           "bgcolor=\"#f1ece1\" style=\"background-color:#f1ece1;border-top:2px solid #111111;"
           "border-bottom:1px solid #111111;margin:14px 0 16px 0;\"><tr><td style=\"padding:11px 13px 10px 13px;\">"
        << "<div style=\"font-family:" << kSansFont
        << ";font-size:9.5px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;color:#444444;"
           "margin-bottom:2px;\">By the Numbers</div>"
        << "<div style=\"font-family:" << kSerifFont
        << ";font-size:14.5px;font-weight:700;color:#111111;margin-bottom:8px;\">" << html_escape(title) << "</div>"
        << "<table width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\">" << rows.str() << "</table>"
        << "<div style=\"font-family:" << kSansFont
        << ";font-size:9.5px;color:#555555;padding-top:4px;border-top:1px solid #d5cec0;\">" << html_escape(caption)
        << "</div></td></tr></table>";
    return out.str();
}

std::string render_plain_text(const BroadsheetInput& input, const HeadlineDeck& hd, int rejected_total) {
    std::string dateline = format_dateline(input.edition_date);
    std::ostringstream out;
    out << "LASTELLE AI - INTERNAL INTELLIGENCE DISPATCH\n"
        << "CAELVM · SVSPICE · STELLIS · DVCIBVS\n"
        << "Federal Capture & Defense Procurement  |  " << dateline << "\n"
        << "Revenue Goal: " << format_money_short(input.revenue_goals.annual_target_usd) << "/yr ("
        << format_money_short(input.revenue_goals.quarterly_target_usd) << "/qtr · Target Subcontract Slice "
        << format_money_short(input.revenue_goals.ideal_subcontract_slice_usd) << ")\n"
        << "========================================================================\n\n"
        << hd.headline << "\n"
        << hd.deck << "\n"
        << "By The Lastelle Capture Desk\n\n"
        << "WASHINGTON - " << input.prime_items.size() << " prime subcontracting opening(s) and "
        << input.sam_items.size()
        << " vetted SAM.gov notice(s) cleared Lastelle AI's technical filters this morning after " << rejected_total
        << " off-scope, outside-plant, reseller, and slow-burn filings were discarded.\n\n"
        << "WHAT'S NEWS - CONTRACTS WITHIN SCOPE\n";

    if (input.sam_items.empty()) {
        out << "- No new SAM.gov solicitations cleared vetting today.\n";
    } else {
        for (const auto& item : input.sam_items) {
            std::string ptype = item.payload.get_string("procurement_type", {"Notice"});
            std::string dl = deadline_badge(item.payload.get_string("response_deadline"), input.edition_date);
            std::string desc = clean_snippet(item.payload.get_string("description"), 150);
            out << "- " << item.title << " (" << item.agency << " · " << ptype << " · " << item.recipient_or_set_aside
                << " · Due " << dl << "): " << desc << " [" << item.url << "]\n";
        }
    }

    out << "\nTIMELINES & DEADLINES\n";
    for (const auto& item : input.sam_items) {
        std::string dl = deadline_badge(item.payload.get_string("response_deadline"), input.edition_date);
        out << "- " << dl << ": " << item.title << " (" << item.agency << ")\n";
    }
    for (const auto& item : input.prime_items) {
        std::string ago = days_ago_short(item.payload.get_string("start_date"), input.edition_date);
        out << "- Open Now (awarded " << ago << "): " << clean_prime_name(item) << " - "
            << format_prime_amount_short(item) << " subcontract window\n";
    }

    out << "\nPRIMES UNDER QUOTA REVIEW (FAR 52.219-9)\n";
    if (input.prime_items.empty()) {
        out << "- No new prime awards matched core lanes today.\n";
    } else {
        for (const auto& item : input.prime_items) {
            std::string award_id = item.payload.get_string("award_id", {item.record_id});
            std::string portal = item.payload.get_string("sblo_portal_url", {item.url});
            out << "- " << clean_prime_name(item) << " (" << format_prime_amount_short(item) << ", " << item.agency
                << ", Award " << award_id << "): " << clean_snippet(item.payload.get_string("description"), 150)
                << " Portal: " << portal << "\n";
        }
    }

    out << "\nWHO TO INTRODUCE YOURSELF TO TODAY\n";
    for (const auto& item : input.prime_items) {
        std::string award_id = item.payload.get_string("award_id", {item.record_id});
        std::string portal = item.payload.get_string("sblo_portal_url", {item.url});
        out << "- " << clean_prime_name(item) << " SBLO & Capture Lead (Award " << award_id
            << "): Pitch Day-1 principal engineering execution for open FAR 52.219-9 veteran quotas. (" << portal
            << ")\n";
    }
    for (const auto& item : input.sam_items) {
        std::string poc = item.payload.get_string("poc_name", {"Contracting Officer"});
        std::string poc_email = item.payload.get_string("poc_email", {item.url});
        std::string sol_num = item.payload.get_string("solicitation_number", {item.record_id});
        out << "- " << poc << ", " << item.agency << " (" << poc_email << "): Send Capability Brief for " << sol_num
            << ".\n";
    }

    if (!input.notes.empty()) {
        out << "\nEDITOR'S NOTE: ";
        for (size_t i = 0; i < input.notes.size(); ++i) {
            if (i > 0) out << " ";
            out << input.notes[i];
        }
        out << "\n";
    }

    out << "\n------------------------------------------------------------------------\n"
        << "LASTELLE AI INTERNAL DISPATCH · " << input.recipient_email << " · " << rejected_total
        << " noisy listings filtered out.\n";
    return out.str();
}

}

BroadsheetOutput render_broadsheet(const BroadsheetInput& input) {
    int rejected_total = input.vet_stats.prime_rejected + input.vet_stats.sam_rejected;
    int total_screened = static_cast<int>(input.sam_items.size() + input.prime_items.size()) + rejected_total;
    HeadlineDeck hd = build_headline_deck(input.sam_items, input.prime_items, rejected_total);
    std::string dateline = format_dateline(input.edition_date);
    int issue_num = day_of_year(input.edition_date);

    std::string plain = render_plain_text(input, hd, rejected_total);
    std::string edition_digest = lastelle::sha3_512_hex(plain);

    std::string wordmark_src =
        load_asset_src(input.assets_dir, {"lastelle-wordmark-black.png", "lastelle-wordmark"}, input.use_cid);
    std::string seal_src =
        load_asset_src(input.assets_dir, {"lastelle-seal-black.png", "lastelle-seal"}, input.use_cid);
    std::string standalone_src =
        load_asset_src(input.assets_dir, {"lastelle-standalone-black.png", "lastelle-standalone"}, input.use_cid);
    std::string favicon_src = load_asset_src(input.assets_dir, {"lastelle-favicon.png", "lastelle-favicon"}, false);

    std::string favicon_tag =
        !favicon_src.empty() ? ("<link rel=\"icon\" type=\"image/png\" href=\"" + favicon_src + "\">") : "";
    std::string wordmark_html =
        !wordmark_src.empty()
            ? ("<img src=\"" + wordmark_src +
               "\" alt=\"LASTELLE AI\" height=\"58\" "
               "style=\"display:block;margin:0 auto;height:58px;width:auto;max-width:100%;border:0;\">")
            : ("<div style=\"font-family:" + std::string(kSerifFont) +
               ";font-size:42px;font-weight:700;letter-spacing:0.08em;color:#111111;\">LASTELLE AI</div>");
    std::string seal_html = !seal_src.empty()
                                ? ("<img src=\"" + seal_src +
                                   "\" alt=\"Lastelle AI Seal\" width=\"38\" height=\"38\" "
                                   "style=\"display:block;margin:0 auto 4px auto;width:38px;height:38px;border:0;\">")
                                : "";
    std::string standalone_html =
        !standalone_src.empty()
            ? ("<img src=\"" + standalone_src +
               "\" alt=\"Lastelle AI Star Emblem\" height=\"58\" "
               "style=\"display:block;margin:0 auto;height:58px;width:auto;border:0;opacity:0.9;\">")
            : "<span style=\"font-size:14px;letter-spacing:0.4em;color:#111111;\">&#10022;</span>";

    std::ostringstream scope_html;
    if (input.sam_items.empty()) {
        scope_html << "<p style=\"font-family:" << kSerifFont
                   << ";font-size:13.5px;line-height:1.5;color:#222222;margin:0 0 10px 0;\">"
                   << "No new SAM.gov solicitations cleared today&#8217;s technical and speed-to-revenue filters.</p>";
    } else {
        for (size_t i = 0; i < input.sam_items.size(); ++i) {
            const auto& item = input.sam_items[i];
            std::string top_rule = i > 0 ? "border-top:1px solid #d5cfc2;padding-top:9px;margin-top:9px;" : "";
            std::string ptype = item.payload.get_string("procurement_type", {"Notice"});
            std::string sol_num = item.payload.get_string("solicitation_number", {item.record_id});
            std::string snippet = clean_snippet(item.payload.get_string("description"), 135);
            scope_html << "<div style=\"" << top_rule << "\"><div style=\"font-family:" << kSerifFont
                       << ";font-size:13.5px;line-height:1.45;color:#111111;\">"
                       << "<span style=\"font-size:10px;color:#111111;\">&#9670;</span> "
                       << "<strong style=\"color:#111111;\"><a href=\"" << html_escape(item.url)
                       << "\" style=\"color:#111111;text-decoration:underline;text-decoration-color:#999999;\">"
                       << html_escape(item.title) << "</a></strong> &mdash; " << html_escape(item.agency) << " ("
                       << html_escape(ptype) << ", " << html_escape(item.recipient_or_set_aside) << ", "
                       << html_escape(sol_num) << "). " << html_escape(snippet) << "</div></div>";
        }
    }

    std::ostringstream timeline_html;
    for (const auto& item : input.sam_items) {
        std::string dl = deadline_badge(item.payload.get_string("response_deadline"), input.edition_date);
        std::string short_title = item.title.size() > 62 ? item.title.substr(0, 62) : item.title;
        timeline_html << "<div style=\"padding:6px 0;border-bottom:1px dotted #c9c3b6;font-family:" << kSerifFont
                      << ";font-size:13px;line-height:1.4;color:#111111;\">"
                      << "<strong style=\"font-family:" << kSansFont
                      << ";font-size:11px;letter-spacing:0.03em;text-transform:uppercase;color:#7a1c1c;\">"
                      << html_escape(dl) << "</strong><br><a href=\"" << html_escape(item.url)
                      << "\" style=\"color:#111111;text-decoration:none;\">" << html_escape(short_title)
                      << "</a></div>";
    }
    for (const auto& item : input.prime_items) {
        std::string ago = days_ago_short(item.payload.get_string("start_date"), input.edition_date);
        std::string portal = item.payload.get_string("sblo_portal_url", {item.url});
        timeline_html << "<div style=\"padding:6px 0;border-bottom:1px dotted #c9c3b6;font-family:" << kSerifFont
                      << ";font-size:13px;line-height:1.4;color:#111111;\">"
                      << "<strong style=\"font-family:" << kSansFont
                      << ";font-size:11px;letter-spacing:0.03em;text-transform:uppercase;color:#111111;\">"
                      << "Open Now &middot; " << html_escape(ago) << "</strong><br><a href=\"" << html_escape(portal)
                      << "\" style=\"color:#111111;text-decoration:none;\">" << html_escape(clean_prime_name(item))
                      << " (" << html_escape(format_prime_amount_short(item)) << ") staffing window</a></div>";
    }
    if (input.sam_items.empty() && input.prime_items.empty()) {
        timeline_html << "<div style=\"font-family:" << kSerifFont
                      << ";font-size:13px;color:#444444;\">No active closing dates today.</div>";
    }

    std::ostringstream lead_p1;
    lead_p1 << "<span style=\"float:left;font-family:" << kSerifFont
            << ";font-size:44px;line-height:0.84;font-weight:700;color:#111111;padding:3px 7px 0 0;\">W</span>"
            << "<span style=\"font-family:" << kSansFont
            << ";font-size:11px;font-weight:700;letter-spacing:0.08em;color:#111111;\">ASHINGTON</span> &mdash; ";
    if (!input.prime_items.empty()) {
        const auto& top = input.prime_items.front();
        lead_p1 << "Fresh federal contract awards led by <strong>" << html_escape(clean_prime_name(top))
                << "</strong>&#8217;s " << html_escape(format_prime_amount_prose(top)) << " " << html_escape(top.agency)
                << " win have triggered mandatory veteran subcontracting goals this cycle, opening Lastelle "
                   "AI&#8217;s fastest lane to billable defense and public-sector engineering.";
    } else if (!input.sam_items.empty()) {
        std::string plural = input.sam_items.size() == 1 ? "" : "s";
        lead_p1 << number_word(input.sam_items.size(), true) << " vetted federal notice" << plural
                << " cleared Lastelle AI&#8217;s strict technical filters this morning, opening direct early-stage "
                   "entry without chasing wired mega-IDIQs or outside-plant labor.";
    } else {
        lead_p1 << "Federal procurement feeds held quiet across Lastelle AI&#8217;s five engineering lanes overnight, "
                   "after "
                << rejected_total << " off-scope, outside-plant, and reseller postings were discarded automatically.";
    }

    std::ostringstream prime_html;
    if (input.prime_items.empty()) {
        prime_html << "<p style=\"font-family:" << kSerifFont
                   << ";font-size:13.5px;line-height:1.5;color:#222222;margin:0;\">"
                   << "No new $750K&ndash;$150M prime awards matched Lastelle AI&#8217;s core lanes today.</p>";
    } else {
        for (size_t i = 0; i < input.prime_items.size(); ++i) {
            const auto& item = input.prime_items[i];
            std::string award_id = item.payload.get_string("award_id", {item.record_id});
            if (i > 0) {
                prime_html << "<div style=\"width:42px;border-top:1px solid #111111;margin:12px auto;\"></div>";
            }
            prime_html << "<div style=\"font-family:" << kSansFont
                       << ";font-size:9.5px;font-weight:700;letter-spacing:0.1em;text-transform:uppercase;"
                          "color:#555555;margin-bottom:3px;\">"
                       << html_escape(strip_dept_prefix(item.agency)) << " &middot; " << html_escape(award_id)
                       << "</div><h3 style=\"font-family:" << kSerifFont
                       << ";font-size:16px;line-height:1.22;font-weight:700;color:#111111;margin:0 0 5px 0;\">"
                       << "<a href=\"" << html_escape(item.url) << "\" style=\"color:#111111;text-decoration:none;\">"
                       << html_escape(clean_prime_name(item)) << " Takes "
                       << html_escape(format_prime_amount_short(item))
                       << " Award</a></h3><p style=\"font-family:" << kSerifFont
                       << ";font-size:13.5px;line-height:1.48;color:#222222;margin:0 0 4px 0;\">"
                       << html_escape(clean_snippet(item.payload.get_string("description"), 130))
                       << "</p><div style=\"font-family:" << kSansFont << ";font-size:10.5px;color:#444444;\">"
                       << "<strong>Fit:</strong> " << html_escape(short_lanes(item.payload)) << " &middot; <a href=\""
                       << html_escape(item.url) << "\" style=\"color:#111111;text-decoration:underline;\">Award "
                       << "&rarr;</a></div>";
        }
    }

    std::ostringstream intro_html;
    for (const auto& item : input.prime_items) {
        std::string award_id = item.payload.get_string("award_id", {item.record_id});
        std::string portal = item.payload.get_string("sblo_portal_url", {item.url});
        intro_html << "<div style=\"padding:7px 0;border-bottom:1px solid #d5cfc2;font-family:" << kSerifFont
                   << ";font-size:13px;line-height:1.42;color:#111111;\"><strong>"
                   << html_escape(clean_prime_name(item)) << " SBLO &amp; Capture Lead</strong><br>"
                   << "<span style=\"font-family:" << kSansFont << ";font-size:10.5px;color:#444444;\">Award "
                   << html_escape(award_id) << " &middot; <a href=\"" << html_escape(portal)
                   << "\" style=\"color:#111111;font-weight:700;text-decoration:underline;\">SBLO Portal &rarr;</a>"
                   << "</span><br>Pitch Day-1 engineering execution to close open veteran quotas.</div>";
    }
    for (const auto& item : input.sam_items) {
        std::string poc = item.payload.get_string("poc_name", {"Contracting Officer"});
        std::string poc_email = trim_ascii(item.payload.get_string("poc_email"));
        std::string sol_num = item.payload.get_string("solicitation_number", {item.record_id});
        std::string href = !poc_email.empty() ? ("mailto:" + poc_email) : item.url;
        std::string label = !poc_email.empty() ? poc_email : "View POC on SAM.gov";
        intro_html << "<div style=\"padding:7px 0;border-bottom:1px solid #d5cfc2;font-family:" << kSerifFont
                   << ";font-size:13px;line-height:1.42;color:#111111;\"><strong>" << html_escape(poc) << "</strong> ("
                   << html_escape(item.agency) << ")<br><span style=\"font-family:" << kSansFont
                   << ";font-size:10.5px;color:#444444;\">" << html_escape(sol_num) << " &middot; <a href=\""
                   << html_escape(href) << "\" style=\"color:#111111;font-weight:700;text-decoration:underline;\">"
                   << html_escape(label) << "</a></span><br>Send 1-page Capability Brief + offer live demo.</div>";
    }
    if (input.prime_items.empty() && input.sam_items.empty()) {
        intro_html
            << "<div style=\"font-family:" << kSerifFont
            << ";font-size:13px;color:#333333;\">Follow up on open prime SBLO threads from prior editions.</div>";
    }

    std::string notes_html;
    if (!input.notes.empty()) {
        std::string joined;
        for (size_t i = 0; i < input.notes.size(); ++i) {
            if (i > 0) joined += " ";
            joined += input.notes[i];
        }
        notes_html = "<p style=\"font-family:" + std::string(kSansFont) +
                     ";font-size:11px;line-height:1.45;color:#555555;border-top:1px solid #d5cfc2;padding-top:8px;"
                     "margin:10px 0 0 0;\"><strong>Editor&#8217;s Note:</strong> " +
                     html_escape(joined) + "</p>";
    }

    std::string bar_figure = render_bar_figure(input.prime_items, input.sam_items, rejected_total);
    std::string short_digest = edition_digest.substr(0, 16);

    std::ostringstream html_doc;
    html_doc
        << "<!DOCTYPE html>\n<html lang=\"en\" style=\"color-scheme:light only;background-color:#ddd7ca;\">\n<head>\n"
        << "  <meta charset=\"utf-8\">\n"
        << "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n"
        << "  <meta name=\"color-scheme\" content=\"light only\">\n"
        << "  <meta name=\"supported-color-schemes\" content=\"light only\">\n"
        << "  " << favicon_tag << "\n"
        << "  <title>LASTELLE AI &mdash; Internal Federal Dispatch (" << html_escape(dateline) << ")</title>\n"
        << "  <style>\n"
        << "    :root { color-scheme: light only; }\n"
        << "    html, body { background-color: #ddd7ca !important; color: #111111 !important; margin: 0; padding: 0; "
           "}\n"
        << "    .wsj-sheet { background-color: #f8f5ee !important; color: #111111 !important; }\n"
        << "    @media (prefers-color-scheme: dark) {\n"
        << "      html, body { background-color: #ddd7ca !important; color: #111111 !important; }\n"
        << "      .wsj-sheet, .wsj-sheet td { background-color: #f8f5ee !important; color: #111111 !important; }\n"
        << "      .wsj-box, .wsj-box td { background-color: #f1ece1 !important; color: #111111 !important; }\n"
        << "    }\n"
        << "    @media only screen and (max-width: 760px) {\n"
        << "      .wsj-sheet { padding: 18px 14px !important; }\n"
        << "      .wsj-ear { display: none !important; }\n"
        << "      .wsj-col { display: block !important; width: 100% !important; padding: 14px 0 !important; "
           "border-left: none !important; border-right: none !important; border-bottom: 1px solid #111111 !important; "
           "}\n"
        << "      .wsj-h1 { font-size: 26px !important; }\n"
        << "    }\n"
        << "  </style>\n</head>\n"
        << "<body bgcolor=\"#ddd7ca\" "
           "style=\"margin:0;padding:24px 12px;background-color:#ddd7ca;color:#111111;color-scheme:light only;\">\n"
        << "<table class=\"wsj-sheet\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" "
           "bgcolor=\"#f8f5ee\" style=\"max-width:960px;margin:0 auto;background-color:#f8f5ee;border:1px solid "
           "#bfb8a8;color:#111111;\"><tr><td style=\"padding:26px 34px 26px 34px;\">\n"
        << "<table width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"margin-bottom:10px;\">"
        << "<tr valign=\"middle\">"
        << "<td class=\"wsj-ear\" width=\"21%\" align=\"center\" style=\"border:1px solid #c9c3b6;padding:8px 10px;\">"
        << seal_html << "<div style=\"font-family:" << kSansFont
        << ";font-size:9px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;color:#222222;"
           "line-height:1.35;\">Internal Dispatch<br>Goal: "
        << html_escape(format_money_short(input.revenue_goals.annual_target_usd)) << "/yr</div></td>"
        << "<td width=\"58%\" align=\"center\" style=\"padding:2px 16px;\">" << wordmark_html
        << "<div style=\"font-family:" << kSansFont
        << ";font-size:10px;font-weight:700;letter-spacing:0.22em;text-transform:uppercase;color:#111111;"
           "margin-top:8px;\">INTERNAL INTELLIGENCE JOURNAL</div>"
        << "<div style=\"font-family:" << kSansFont
        << ";font-size:9.5px;font-weight:600;letter-spacing:0.16em;text-transform:uppercase;color:#555555;"
           "margin-top:4px;white-space:nowrap;\">CAELVM &middot; SVSPICE &middot; STELLIS &middot; DVCIBVS</div></td>"
        << "<td class=\"wsj-ear\" width=\"21%\" align=\"center\" style=\"border:1px solid #c9c3b6;padding:8px 10px;"
           "font-family:"
        << kSansFont
        << ";font-size:9.5px;line-height:1.5;color:#222222;letter-spacing:0.06em;text-transform:uppercase;"
           "font-variant-numeric:tabular-nums;\"><strong>Morning Edition</strong><br>"
        << total_screened << " Screened &middot; " << (input.prime_items.size() + input.sam_items.size())
        << " Cleared<br><span style=\"color:#7a1c1c;font-weight:700;\">Proprietary &middot; Internal</span></td>"
        << "</tr></table>\n"
        << "<table width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" "
           "style=\"border-top:2.5px solid #111111;border-bottom:1px solid #111111;\"><tr>"
        << "<td width=\"30%\" align=\"left\" style=\"padding:6px 0;font-family:" << kSansFont
        << ";font-size:10px;font-weight:600;letter-spacing:0.08em;text-transform:uppercase;color:#222222;"
           "font-variant-numeric:tabular-nums;\">Vol. I &nbsp;&middot;&nbsp; No. "
        << issue_num << "</td>"
        << "<td width=\"40%\" align=\"center\" style=\"padding:6px 0;font-family:" << kSansFont
        << ";font-size:10.5px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:#111111;\">"
        << html_escape(dateline) << "</td>"
        << "<td width=\"30%\" align=\"right\" style=\"padding:6px 0;font-family:" << kSansFont
        << ";font-size:10px;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;color:#222222;\">"
        << html_escape(input.recipient_email) << "</td></tr></table>\n"
        << "<table width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" "
           "style=\"margin-top:18px;border-bottom:2px solid #111111;\"><tr valign=\"top\">"
        << "<td class=\"wsj-col\" width=\"27%\" style=\"padding:0 18px 20px 0;border-right:1px solid #c4bdb0;"
           "vertical-align:top;\">"
        << "<div style=\"border-top:3px solid #111111;border-bottom:1px solid #111111;padding:5px 0;"
           "margin-bottom:10px;\"><span style=\"font-family:"
        << kSerifFont
        << ";font-size:19px;font-weight:700;font-style:italic;color:#111111;\">What&#8217;s News&mdash;</span></div>"
        << "<div style=\"font-family:" << kSansFont
        << ";font-size:10px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;color:#7a1c1c;"
           "margin-bottom:8px;\">Contracts Within Scope</div>"
        << scope_html.str() << "<div style=\"border-top:2px solid #111111;margin-top:18px;padding-top:9px;\">"
        << "<div style=\"font-family:" << kSansFont
        << ";font-size:10px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;color:#111111;"
           "margin-bottom:6px;\">Timelines &amp; Deadlines</div>"
        << timeline_html.str() << "</div></td>"
        << "<td class=\"wsj-col\" width=\"44%\" style=\"padding:0 20px 20px 20px;border-right:1px solid #c4bdb0;"
           "vertical-align:top;\">"
        << "<div style=\"font-family:" << kSansFont
        << ";font-size:10px;font-weight:700;letter-spacing:0.14em;text-transform:uppercase;color:#7a1c1c;"
           "margin-bottom:6px;\">Morning Intelligence Debrief</div>"
        << "<h1 class=\"wsj-h1\" style=\"font-family:" << kSerifFont
        << ";font-size:31px;line-height:1.12;font-weight:700;color:#111111;margin:0 0 10px 0;"
           "letter-spacing:-0.015em;\">"
        << html_escape(hd.headline) << "</h1>"
        << "<p style=\"font-family:" << kSerifFont
        << ";font-size:15.5px;line-height:1.42;font-style:italic;color:#333333;margin:0 0 12px 0;\">"
        << html_escape(hd.deck) << "</p>"
        << "<div style=\"font-family:" << kSansFont
        << ";font-size:10.5px;font-weight:700;letter-spacing:0.05em;text-transform:uppercase;color:#444444;"
           "padding-bottom:10px;margin-bottom:12px;border-bottom:1px solid #d5cfc2;\">"
        << "By The Lastelle Capture Desk &middot; Target Slice "
        << html_escape(format_money_short(input.revenue_goals.ideal_subcontract_slice_usd)) << "</div>"
        << "<p style=\"font-family:" << kSerifFont
        << ";font-size:15px;line-height:1.62;color:#111111;margin:0 0 12px 0;text-align:justify;\">" << lead_p1.str()
        << "</p>" << bar_figure << "<p style=\"font-family:" << kSerifFont
        << ";font-size:15px;line-height:1.62;color:#111111;margin:0 0 12px 0;text-align:justify;text-indent:1.1em;\">"
        << "Under FAR 52.219-9, large primes winning contracts above $750,000 must execute Small Business "
           "Subcontracting Plans with hard veteran and SDVOSB targets. Primes also sponsor clearance reactivation "
           "for principal engineers with prior DoD classified delivery who can ship immediately."
        << "</p><p style=\"font-family:" << kSerifFont
        << ";font-size:15px;line-height:1.62;color:#111111;margin:0;text-align:justify;text-indent:1.1em;\">"
        << "Lastelle AI&#8217;s play today is focused: skip cold multi-year IDIQs and outside-plant labor, engage "
           "SBLOs while subcontract budgets are unassigned, and target custom federal procurement software, PQC "
           "assurance, hybrid cloud architecture, and austere edge-AI prototyping."
        << "</p>" << notes_html << "</td>"
        << "<td class=\"wsj-col\" width=\"29%\" style=\"padding:0 0 20px 18px;vertical-align:top;\">"
        << "<div style=\"border-top:3px solid #111111;border-bottom:1px solid #111111;padding:5px 0;"
           "margin-bottom:10px;\"><span style=\"font-family:"
        << kSansFont
        << ";font-size:10.5px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;color:#111111;\">"
           "Primes Under Quota Review</span></div>"
        << prime_html.str()
        << "<table class=\"wsj-box\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" "
           "bgcolor=\"#f1ece1\" style=\"background-color:#f1ece1;border:1.5px solid #111111;margin-top:18px;\"><tr>"
        << "<td style=\"padding:11px 12px;\"><div style=\"font-family:" << kSansFont
        << ";font-size:10px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;color:#111111;"
           "padding-bottom:6px;border-bottom:1.5px solid #111111;margin-bottom:4px;\">"
           "Who to Introduce Yourself To</div>"
        << intro_html.str() << "</td></tr></table></td></tr></table>\n"
        << "<table width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"margin-top:16px;\">"
        << "<tr><td align=\"center\" style=\"padding-bottom:8px;\">" << standalone_html << "</td></tr>"
        << "<tr><td align=\"center\" style=\"font-family:" << kSansFont
        << ";font-size:10px;line-height:1.6;color:#444444;letter-spacing:0.06em;\">"
        << "<strong style=\"color:#111111;letter-spacing:0.12em;\">LASTELLE AI</strong> &nbsp;&middot;&nbsp; "
           "INTERNAL FEDERAL CAPTURE JOURNAL &nbsp;&middot;&nbsp; "
        << html_escape(to_upper_ascii(input.recipient_email)) << "<br>" << rejected_total
        << " off-scope, outside-plant, or slow-burn filings screened out &nbsp;&middot;&nbsp; SHA3-512 "
        << html_escape(short_digest)
        << " &nbsp;&middot;&nbsp; Copyright &copy; 2026 Lastelle AI &mdash; All Rights "
           "Reserved</td></tr></table>\n"
        << "</td></tr></table>\n</body>\n</html>\n";

    std::string subject = "The Lastelle Brief - " + std::to_string(input.prime_items.size()) +
                          " Prime Quota Openings, " + std::to_string(input.sam_items.size()) + " In-Scope Contracts (" +
                          format_iso_date(input.edition_date) + ")";

    return {std::move(subject), std::move(plain), html_doc.str(), std::move(edition_digest)};
}

}
