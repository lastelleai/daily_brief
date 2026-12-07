#include "audit_ledger.hpp"
#include "broadsheet.hpp"
#include "config.hpp"
#include "domain.hpp"
#include "federal_radar.hpp"
#include "mailer.hpp"
#include "pitch_builder.hpp"
#include "prime_radar.hpp"
#include "sam_radar.hpp"
#include "storage.hpp"
#include "vetting_engine.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>

namespace {

struct ScanArgs {
    bool send_email = false;
    bool prime_only = false;
    bool sam_only = false;
    bool include_seen = false;
    bool include_slow = false;
    bool send_if_empty = false;
    int prime_days = 0;
    int sam_days = 0;
    int min_score = -1;
    int limit = 50;
    std::string recipient_override;
    std::string config_path = "config.json";
    std::string db_path = "data/tracker.db";
    std::string reports_dir = "reports";
    std::string assets_dir = "assets";
    std::string audit_log_path;
};

void write_file_strict(const std::filesystem::path& path, const std::string& content) {
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path());
    }
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        throw std::runtime_error("Unable to open output file: " + path.string());
    }
    ofs << content;
    if (!ofs.good()) {
        throw std::runtime_error("Failed writing output file: " + path.string());
    }
}

void print_usage() {
    std::cout << "Lastelle AI - Daily Federal Capture Brief (C++20 / Governed)\n"
              << "Usage:\n"
              << "  lastelle-brief scan [--email] [--to <addr>] [--prime-only] [--sam-only]\n"
              << "                      [--prime-days <N>] [--sam-days <N>] [--min-score <N>]\n"
              << "                      [--limit <N>] [--include-seen] [--include-slow] [--send-if-empty]\n"
              << "                      [--config <path>] [--db <path>] [--reports <dir>] [--audit-log <jsonl>]\n"
              << "  lastelle-brief preview [--config <path>] [--reports <dir>]\n"
              << "  lastelle-brief list [--type all|sam|prime] [--min-score <N>] [--limit <N>] [--db <path>]\n"
              << "  lastelle-brief pitch <record_id> [--config <path>] [--db <path>] [--packages <dir>]\n"
              << "  lastelle-brief status <record_id> <new|reviewing|pitch_built|contacted|passed> [--db <path>]\n";
}

int parse_int_arg(const std::string& raw, int fallback) {
    try {
        return std::stoi(raw);
    } catch (const std::exception&) {
        return fallback;
    }
}

int cmd_scan(const std::vector<std::string>& args) {
    ScanArgs opt;
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        if (a == "--email") {
            opt.send_email = true;
        } else if (a == "--prime-only") {
            opt.prime_only = true;
        } else if (a == "--sam-only") {
            opt.sam_only = true;
        } else if (a == "--include-seen") {
            opt.include_seen = true;
        } else if (a == "--include-slow") {
            opt.include_slow = true;
        } else if (a == "--send-if-empty") {
            opt.send_if_empty = true;
        } else if (a == "--to" && i + 1 < args.size()) {
            opt.recipient_override = args[++i];
        } else if (a == "--prime-days" && i + 1 < args.size()) {
            opt.prime_days = parse_int_arg(args[++i], 0);
        } else if (a == "--sam-days" && i + 1 < args.size()) {
            opt.sam_days = parse_int_arg(args[++i], 0);
        } else if (a == "--min-score" && i + 1 < args.size()) {
            opt.min_score = parse_int_arg(args[++i], -1);
        } else if (a == "--limit" && i + 1 < args.size()) {
            opt.limit = parse_int_arg(args[++i], 50);
        } else if (a == "--config" && i + 1 < args.size()) {
            opt.config_path = args[++i];
        } else if (a == "--db" && i + 1 < args.size()) {
            opt.db_path = args[++i];
        } else if (a == "--reports" && i + 1 < args.size()) {
            opt.reports_dir = args[++i];
        } else if (a == "--assets" && i + 1 < args.size()) {
            opt.assets_dir = args[++i];
        } else if (a == "--audit-log" && i + 1 < args.size()) {
            opt.audit_log_path = args[++i];
        }
    }

    brief::AppConfig cfg = brief::load_app_config(opt.config_path);
    if (opt.include_slow) cfg.alerts.exclude_slow_burn_by_default = false;

    int min_score = opt.min_score >= 0 ? opt.min_score : cfg.alerts.min_score_for_email;
    std::string recipient = !opt.recipient_override.empty()
                                ? opt.recipient_override
                                : brief::read_runtime_env("ALERT_EMAIL", {cfg.alerts.recipient_email});
    brief::SimpleDate today = brief::today_utc_date();
    std::string today_iso = brief::format_iso_date(today);

    brief::TrackerStore store(opt.db_path);
    brief::VetStats stats;
    std::vector<std::string> notes;
    std::map<std::string, int> rejection_counts;
    int prime_new = 0;
    int sam_new = 0;

    if (!opt.sam_only) {
        try {
            brief::PrimeFetchOptions p_opt;
            p_opt.lookback_days = opt.prime_days > 0 ? opt.prime_days : cfg.targeting.usaspending_lookback_days;
            p_opt.limit = opt.limit;
            p_opt.anchor_date = today;
            p_opt.has_anchor_date = true;
            auto rows = brief::fetch_recent_prime_awards(cfg.targeting, p_opt);
            stats.prime_fetched = static_cast<int>(rows.size());
            for (auto& row : rows) {
                brief::ScoreResult res = brief::evaluate_prime_award(row, cfg);
                if (res.excluded) {
                    ++stats.prime_rejected;
                    size_t colon = res.rejection_reason.find(':');
                    std::string key =
                        colon != std::string::npos ? res.rejection_reason.substr(0, colon) : res.rejection_reason;
                    ++rejection_counts[key];
                    continue;
                }
                row.vet_pathway = res.pathway;
                row.vet_speed = res.speed;
                row.vet_lanes = res.lanes;
                row.match_provenance = res.match_provenance;

                brief::UpsertInput up;
                up.record_id = row.record_id;
                up.record_type = "prime";
                up.title = row.recipient_name + " - " + row.description.substr(0, 120);
                up.agency = !row.awarding_sub_agency.empty() ? row.awarding_sub_agency : row.awarding_agency;
                up.naics_code = row.naics_code;
                up.amount = row.award_amount;
                up.recipient_or_set_aside = row.recipient_name;
                up.deadline_or_date = row.start_date;
                up.url = row.url;
                up.score = res.score;
                up.tier = res.tier;
                up.reasons = res.reasons;
                up.payload = brief::prime_record_to_json(row);
                bool is_new = store.upsert_record(up);
                if (is_new && res.score >= min_score) ++prime_new;
            }
        } catch (const std::exception& ex) {
            notes.push_back(std::string("USAspending Prime Radar warning: ") + ex.what());
        }
    }

    if (!opt.prime_only) {
        std::vector<brief::SamRecord> direct_rows;

        std::string sam_key = brief::read_runtime_env("SAM_API_KEY");
        if (sam_key.empty()) {
            notes.push_back("SAM_API_KEY not set in runtime environment - skipped live SAM.gov notices.");
        } else {
            try {
                brief::SamFetchOptions s_opt;
                s_opt.api_key = sam_key;
                s_opt.lookback_days = opt.sam_days > 0 ? opt.sam_days : cfg.targeting.sam_lookback_days;
                s_opt.limit_per_naics = opt.limit;
                s_opt.anchor_date = today;
                s_opt.has_anchor_date = true;
                auto sam_rows = brief::fetch_sam_opportunities(cfg.targeting, s_opt);
                direct_rows.insert(direct_rows.end(), std::make_move_iterator(sam_rows.begin()),
                                   std::make_move_iterator(sam_rows.end()));
            } catch (const std::exception& ex) {
                notes.push_back(std::string("SAM.gov Opportunities warning: ") + ex.what());
            }
        }

        try {
            brief::FederalFetchOptions f_opt;
            f_opt.limit = opt.limit;
            auto diu_rows = brief::fetch_diu_solicitations(f_opt);
            direct_rows.insert(direct_rows.end(), std::make_move_iterator(diu_rows.begin()),
                               std::make_move_iterator(diu_rows.end()));
        } catch (const std::exception& ex) {
            notes.push_back(std::string("DIU Open CSO warning: ") + ex.what());
        }

        try {
            brief::FederalFetchOptions f_opt;
            f_opt.limit = opt.limit;
            auto grant_rows = brief::fetch_grants_gov_opportunities(f_opt);
            direct_rows.insert(direct_rows.end(), std::make_move_iterator(grant_rows.begin()),
                               std::make_move_iterator(grant_rows.end()));
        } catch (const std::exception& ex) {
            notes.push_back(std::string("Grants.gov R&D BAA warning: ") + ex.what());
        }

        stats.sam_fetched = static_cast<int>(direct_rows.size());
        for (auto& row : direct_rows) {
            brief::ScoreResult res = brief::evaluate_sam_opportunity(row, cfg, today);
            if (res.excluded) {
                ++stats.sam_rejected;
                size_t colon = res.rejection_reason.find(':');
                std::string key =
                    colon != std::string::npos ? res.rejection_reason.substr(0, colon) : res.rejection_reason;
                ++rejection_counts[key];
                continue;
            }
            row.vet_pathway = res.pathway;
            row.vet_speed = res.speed;
            row.vet_lanes = res.lanes;
            row.match_provenance = res.match_provenance;

            brief::UpsertInput up;
            up.record_id = row.record_id;
            up.record_type = "sam";
            up.title = row.title;
            up.agency = row.agency;
            up.naics_code = row.naics_code;
            up.amount = row.award_amount;
            up.recipient_or_set_aside = !row.set_aside_desc.empty()
                                            ? row.set_aside_desc
                                            : (!row.set_aside_code.empty() ? row.set_aside_code : "Open");
            up.deadline_or_date = !row.response_deadline.empty() ? row.response_deadline : row.posted_date;
            up.url = row.url;
            up.score = res.score;
            up.tier = res.tier;
            up.reasons = res.reasons;
            up.payload = brief::sam_record_to_json(row);
            bool is_new = store.upsert_record(up);
            if (is_new && res.score >= min_score) ++sam_new;
        }
    }

    auto sam_digest = store.list_records({"sam", min_score, !opt.include_seen, cfg.alerts.max_items_per_section});
    auto prime_digest = store.list_records({"prime", min_score, !opt.include_seen, cfg.alerts.max_items_per_section});

    brief::BroadsheetInput bs_in;
    bs_in.sam_items = sam_digest;
    bs_in.prime_items = prime_digest;
    bs_in.edition_date = today;
    bs_in.notes = notes;
    bs_in.vet_stats = stats;
    bs_in.revenue_goals = cfg.revenue_goals;
    bs_in.recipient_email = recipient;
    bs_in.assets_dir = opt.assets_dir;
    bs_in.use_cid = false;
    brief::BroadsheetOutput edition = brief::render_broadsheet(bs_in);

    std::filesystem::path txt_path = std::filesystem::path(opt.reports_dir) / ("digest_" + today_iso + ".txt");
    std::filesystem::path html_path = std::filesystem::path(opt.reports_dir) / ("digest_" + today_iso + ".html");
    write_file_strict(txt_path, edition.plain_text);
    write_file_strict(html_path, edition.html);

    std::cout << "Vetted Scan Complete (" << today_iso << ")\n"
              << "  USAspending Primes: fetched=" << stats.prime_fetched << " | rejected_noise=" << stats.prime_rejected
              << " | new_qualified=" << prime_new << "\n"
              << "  SAM.gov Notices:    fetched=" << stats.sam_fetched << " | rejected_noise=" << stats.sam_rejected
              << " | new_qualified=" << sam_new << "\n"
              << "  Edition SHA3-512:   " << edition.edition_sha3_512.substr(0, 32) << "...\n"
              << "  Text digest saved:  " << txt_path.string() << "\n"
              << "  HTML digest saved:  " << html_path.string() << "\n";
    for (const auto& note : notes) {
        std::cout << "  [!] " << note << "\n";
    }

    bool email_sent = false;
    bool email_attempted = false;
    if (opt.send_email) {
        if (sam_digest.empty() && prime_digest.empty() && !opt.send_if_empty) {
            std::cout << "  Email skipped: zero new vetted high-signal leads.\n";
        } else {
            email_attempted = true;
            brief::EmailDispatchInput mail_in;
            mail_in.recipient = recipient;
            mail_in.subject = edition.subject;
            mail_in.plain_body = edition.plain_text;
            mail_in.html_body = edition.html;
            mail_in.assets_dir = opt.assets_dir;
            mail_in.edition_sha3_512 = edition.edition_sha3_512;
            mail_in.credentials = brief::load_mail_credentials_from_env();
            mail_in.audit_log_path = opt.audit_log_path;
            mail_in.audit_key_file = brief::read_runtime_env("LASTELLE_AUDIT_KEY_FILE");

            brief::EmailDispatchResult mail_res = brief::dispatch_email_edition(mail_in);
            email_sent = mail_res.ok;
            std::cout << "  Email status: " << mail_res.message << "\n";
            if (mail_res.ok) {
                std::vector<std::string> ids;
                ids.reserve(sam_digest.size() + prime_digest.size());
                for (const auto& r : sam_digest)
                    ids.push_back(r.record_id);
                for (const auto& r : prime_digest)
                    ids.push_back(r.record_id);
                store.mark_emailed(ids);
            }
        }
    }

    std::string joined_notes;
    for (size_t i = 0; i < notes.size(); ++i) {
        if (i > 0) joined_notes += " | ";
        joined_notes += notes[i];
    }
    store.log_run({stats.sam_fetched, sam_new, stats.prime_fetched, prime_new, email_sent, joined_notes});

    if (!opt.audit_log_path.empty()) {
        lastelle::AuditSinkConfig sink{opt.audit_log_path, brief::read_runtime_env("LASTELLE_AUDIT_KEY_FILE")};
        lastelle::AuditRecordInput audit;
        audit.actor = "lastelle-brief";
        audit.tool = "scan";
        audit.action = "daily_scan";
        audit.decision = "ALLOW";
        audit.target = recipient;
        audit.gov_ids = {"GOV-014"};
        audit.detail = "primes=" + std::to_string(prime_digest.size()) + " sam=" + std::to_string(sam_digest.size()) +
                       " sha3=" + edition.edition_sha3_512.substr(0, 16);
        lastelle::append_audit_record(sink, audit);
    }

    if (email_attempted && !email_sent) {
        return 1;
    }
    return 0;
}

int cmd_preview(const std::vector<std::string>& args) {
    std::string config_path = "config.json";
    std::string reports_dir = "reports";
    std::string assets_dir = "assets";
    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--config" && i + 1 < args.size()) config_path = args[++i];
        if (args[i] == "--reports" && i + 1 < args.size()) reports_dir = args[++i];
        if (args[i] == "--assets" && i + 1 < args.size()) assets_dir = args[++i];
    }

    brief::AppConfig cfg = brief::load_app_config(config_path);
    brief::SimpleDate today = brief::today_utc_date();

    brief::PrimeRecord sample_prime;
    sample_prime.record_id = "PRIME-W911QX26C0042";
    sample_prime.award_id = "W911QX26C0042";
    sample_prime.recipient_name = "GENERAL DYNAMICS INFORMATION TECHNOLOGY INC";
    sample_prime.award_amount = 42500000.0;
    sample_prime.start_date = brief::format_iso_date(brief::subtract_days(today, 3));
    sample_prime.awarding_agency = "Department of the Army";
    sample_prime.naics_code = "541512";
    sample_prime.psc_code = "DJ01";
    sample_prime.description =
        "Post-quantum cryptographic modernization, zero trust network segmentation, and austere tactical edge AI "
        "integration for Army mission networks.";
    sample_prime.url = "https://www.usaspending.gov/search";
    sample_prime.sblo_prime_name = "General Dynamics IT";
    sample_prime.sblo_portal_url = "https://www.gdit.com/about-gdit/suppliers/small-business/";
    brief::ScoreResult p_res = brief::evaluate_prime_award(sample_prime, cfg);
    sample_prime.vet_pathway = p_res.pathway;
    sample_prime.vet_speed = p_res.speed;
    sample_prime.vet_lanes = p_res.lanes;

    brief::TrackedRecord p_tracked;
    p_tracked.record_id = sample_prime.record_id;
    p_tracked.record_type = "prime";
    p_tracked.title = sample_prime.recipient_name;
    p_tracked.agency = sample_prime.awarding_agency;
    p_tracked.naics_code = sample_prime.naics_code;
    p_tracked.amount = sample_prime.award_amount;
    p_tracked.recipient_or_set_aside = sample_prime.recipient_name;
    p_tracked.url = sample_prime.url;
    p_tracked.score = p_res.score;
    p_tracked.tier = p_res.tier;
    p_tracked.payload = brief::prime_record_to_json(sample_prime);

    brief::SamRecord sample_sam;
    sample_sam.record_id = "SAM-LASTELLE-DEMO-01";
    sample_sam.notice_id = "LASTELLE-DEMO-01";
    sample_sam.solicitation_number = "FA8750-26-R-0109";
    sample_sam.title = "Custom Acquisition Workflow Software & PQC Provenance Prototype";
    sample_sam.agency = "Department of the Air Force";
    sample_sam.naics_code = "541511";
    sample_sam.psc_code = "DA01";
    sample_sam.procurement_type = "Sources Sought";
    sample_sam.set_aside_code = "SDVOSBC";
    sample_sam.set_aside_desc = "Service-Disabled Veteran-Owned Small Business";
    sample_sam.response_deadline = brief::format_iso_date(brief::subtract_days(today, -14));
    sample_sam.poc_name = "Contracting Officer";
    sample_sam.poc_email = "contracting@example.gov";
    sample_sam.description =
        "Sources sought for custom procurement software, post-quantum audit trails, and hardened MCP agentic gateway.";
    sample_sam.url = "https://sam.gov/";
    brief::ScoreResult s_res = brief::evaluate_sam_opportunity(sample_sam, cfg, today);
    sample_sam.vet_pathway = s_res.pathway;
    sample_sam.vet_speed = s_res.speed;
    sample_sam.vet_lanes = s_res.lanes;

    brief::TrackedRecord s_tracked;
    s_tracked.record_id = sample_sam.record_id;
    s_tracked.record_type = "sam";
    s_tracked.title = sample_sam.title;
    s_tracked.agency = sample_sam.agency;
    s_tracked.naics_code = sample_sam.naics_code;
    s_tracked.recipient_or_set_aside = sample_sam.set_aside_desc;
    s_tracked.url = sample_sam.url;
    s_tracked.score = s_res.score;
    s_tracked.tier = s_res.tier;
    s_tracked.payload = brief::sam_record_to_json(sample_sam);

    brief::BroadsheetInput bs_in;
    bs_in.sam_items = {s_tracked};
    bs_in.prime_items = {p_tracked};
    bs_in.edition_date = today;
    bs_in.vet_stats = {25, 24, 18, 17};
    bs_in.revenue_goals = cfg.revenue_goals;
    bs_in.recipient_email = cfg.alerts.recipient_email;
    bs_in.assets_dir = assets_dir;
    brief::BroadsheetOutput out = brief::render_broadsheet(bs_in);

    std::filesystem::path html_path = std::filesystem::path(reports_dir) / "preview_lastelle_brief.html";
    std::filesystem::path txt_path = std::filesystem::path(reports_dir) / "preview_lastelle_brief.txt";
    write_file_strict(html_path, out.html);
    write_file_strict(txt_path, out.plain_text);
    std::cout << "Preview generated:\n  HTML: " << html_path.string() << "\n  Text: " << txt_path.string()
              << "\n  SHA3-512: " << out.edition_sha3_512.substr(0, 32) << "...\n";
    return 0;
}

int cmd_list(const std::vector<std::string>& args) {
    brief::ListQuery q;
    std::string db_path = "data/tracker.db";
    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--type" && i + 1 < args.size()) q.record_type = args[++i];
        if (args[i] == "--min-score" && i + 1 < args.size()) q.min_score = parse_int_arg(args[++i], 0);
        if (args[i] == "--limit" && i + 1 < args.size()) q.limit = parse_int_arg(args[++i], 40);
        if (args[i] == "--db" && i + 1 < args.size()) db_path = args[++i];
    }

    brief::TrackerStore store(db_path);
    auto rows = store.list_records(q);
    if (rows.empty()) {
        std::cout << "No matching tracked records yet. Run `lastelle-brief scan` first.\n";
        return 0;
    }
    for (const auto& row : rows) {
        std::string pathway = row.payload.get_string("vet_pathway", {"N/A"});
        std::string speed = row.payload.get_string("vet_speed", {"N/A"});
        std::cout << "[" << row.tier << " " << row.score << "] " << row.record_id << " | " << pathway << " | " << speed
                  << " | NAICS " << row.naics_code << " | " << brief::format_money_short(row.amount) << " | "
                  << row.title.substr(0, 64) << "\n";
    }
    return 0;
}

int cmd_pitch(const std::vector<std::string>& args) {
    if (args.empty()) {
        std::cerr << "Missing <record_id> argument.\n";
        return 2;
    }
    std::string record_id = args[0];
    std::string config_path = "config.json";
    std::string db_path = "data/tracker.db";
    std::string packages_dir = "packages";
    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "--config" && i + 1 < args.size()) config_path = args[++i];
        if (args[i] == "--db" && i + 1 < args.size()) db_path = args[++i];
        if (args[i] == "--packages" && i + 1 < args.size()) packages_dir = args[++i];
    }

    brief::AppConfig cfg = brief::load_app_config(config_path);
    brief::TrackerStore store(db_path);
    auto rec = store.get_record(record_id);
    if (!rec.has_value()) {
        std::cerr << "Record not found: " << record_id << "\n";
        return 1;
    }

    brief::PitchRequest preq{*rec, cfg.company, cfg.revenue_goals, packages_dir, brief::today_utc_date()};
    brief::PitchPackageResult pkg = brief::generate_pitch_package(preq);
    store.update_status({record_id, "pitch_built"});
    std::cout << "Pitch package generated: " << pkg.package_dir << "\n"
              << "  - " << pkg.brief_path << "\n"
              << "  - " << pkg.outreach_path << "\n";
    return 0;
}

int cmd_status(const std::vector<std::string>& args) {
    if (args.size() < 2) {
        std::cerr << "Usage: lastelle-brief status <record_id> <status> [--db <path>]\n";
        return 2;
    }
    std::string record_id = args[0];
    std::string status = args[1];
    std::string db_path = "data/tracker.db";
    for (size_t i = 2; i < args.size(); ++i) {
        if (args[i] == "--db" && i + 1 < args.size()) db_path = args[++i];
    }
    brief::TrackerStore store(db_path);
    if (!store.update_status({record_id, status})) {
        std::cerr << "Record not found: " << record_id << "\n";
        return 1;
    }
    std::cout << "Updated " << record_id << " -> " << status << "\n";
    return 0;
}

}

int main(int argc, char** argv) {
    try {
        if (argc < 2) {
            print_usage();
            return 2;
        }
        std::string cmd = argv[1];
        std::vector<std::string> rest;
        for (int i = 2; i < argc; ++i) {
            rest.emplace_back(argv[i]);
        }
        if (cmd == "--help" || cmd == "-h") {
            print_usage();
            return 0;
        }
        if (cmd == "scan") return cmd_scan(rest);
        if (cmd == "preview") return cmd_preview(rest);
        if (cmd == "list") return cmd_list(rest);
        if (cmd == "pitch") return cmd_pitch(rest);
        if (cmd == "status") return cmd_status(rest);
        std::cerr << "Unknown command: " << cmd << "\n";
        print_usage();
        return 2;
    } catch (const std::exception& ex) {
        std::cerr << "Fatal error: " << ex.what() << "\n";
        return 1;
    }
}
