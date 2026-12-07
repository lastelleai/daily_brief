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

#include <unistd.h>

#include <cassert>
#include <filesystem>
#include <iostream>

namespace {

class ScopedTestDir {
  public:
    ScopedTestDir() {
        std::filesystem::path base = std::filesystem::temp_directory_path();
        path_ = base / ("lastelle_daily_brief_test_" + std::to_string(getpid()));
        std::filesystem::remove_all(path_);
        std::filesystem::create_directories(path_);
    }
    ~ScopedTestDir() {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }
    ScopedTestDir(const ScopedTestDir&) = delete;
    ScopedTestDir& operator=(const ScopedTestDir&) = delete;

    const std::filesystem::path& path() const { return path_; }

  private:
    std::filesystem::path path_;
};

void test_token_boundary_and_fuzzy_matching() {
    auto false_hits =
        brief::find_phrase_matches({"William reviewed total storage strategy persuasion epoch rotary average in Miami.",
                                    {"rag", "iam", "ota", "uas", "poc", "c2", "mcp"}});
    assert(false_hits.empty());

    auto true_hits = brief::find_phrase_matches(
        {"Deploy post quantum cryptograpic modernization and austere air gapped MCP gateway.",
         {"post-quantum", "cryptographic modernization", "air-gapped", "mcp"}});
    assert(true_hits.size() == 4);
}

void test_vetting_gates_and_lanes(const brief::AppConfig& cfg) {
    brief::SimpleDate today{2026, 12, 7};

    brief::SamRecord osp;
    osp.record_id = "SAM-OSP-1";
    osp.title = "Underground Fiber Trenching and Outside Plant Structured Cabling";
    osp.description = "Install Cat6 horizontal cabling, conduit, and security camera installation for SCIF.";
    osp.agency = "Department of the Army";
    osp.naics_code = "541512";
    osp.psc_code = "DF01";
    osp.procurement_type = "Sources Sought";
    osp.response_deadline = "2026-12-28";
    brief::ScoreResult osp_res = brief::evaluate_sam_opportunity(osp, cfg, today);
    assert(osp_res.excluded);
    assert(osp_res.rejection_reason.find("Excluded scope") != std::string::npos);

    brief::SamRecord cots;
    cots.record_id = "SAM-COTS-1";
    cots.title = "Annual Cisco SmartNet License Renewal";
    cots.description = "Brand name or equal software renewal.";
    cots.naics_code = "541519";
    cots.psc_code = "7A21";
    cots.procurement_type = "Solicitation";
    cots.response_deadline = "2026-12-30";
    assert(brief::evaluate_sam_opportunity(cots, cfg, today).excluded);

    brief::SamRecord bad_sa;
    bad_sa.record_id = "SAM-8A-1";
    bad_sa.title = "Post-Quantum Cryptography Modernization";
    bad_sa.description = "Deploy ML-KEM and ML-DSA.";
    bad_sa.naics_code = "541511";
    bad_sa.psc_code = "DJ01";
    bad_sa.set_aside_code = "8A";
    bad_sa.procurement_type = "Sources Sought";
    bad_sa.response_deadline = "2026-12-30";
    assert(brief::evaluate_sam_opportunity(bad_sa, cfg, today).excluded);

    brief::SamRecord proc_sw;
    proc_sw.record_id = "SAM-PROC-1";
    proc_sw.title = "Custom Procurement Software & Acquisition Workflow Automation";
    proc_sw.description =
        "Build custom acquisition software with post quantum SHA-3 provenance and REST API integration.";
    proc_sw.agency = "General Services Administration";
    proc_sw.naics_code = "541511";
    proc_sw.psc_code = "DA01";
    proc_sw.procurement_type = "Sources Sought";
    proc_sw.set_aside_code = "SDVOSBC";
    proc_sw.set_aside_desc = "SDVOSB Set-Aside";
    proc_sw.response_deadline = "2026-12-28";
    brief::ScoreResult proc_res = brief::evaluate_sam_opportunity(proc_sw, cfg, today);
    assert(!proc_res.excluded);
    assert(proc_res.pathway == "SHAPE_RFI");
    assert(proc_res.speed == "FAST_TRACK");
    assert(proc_res.score >= 75);
    assert(proc_res.tier == "HOT");

    brief::SamRecord fcl_sam = proc_sw;
    fcl_sam.record_id = "SAM-FCL-1";
    fcl_sam.procurement_type = "Solicitation";
    fcl_sam.description += " Contractor must possess a facility clearance (Top Secret Facility Clearance).";
    brief::ScoreResult fcl_res = brief::evaluate_sam_opportunity(fcl_sam, cfg, today);
    assert(!fcl_res.excluded);
    assert(fcl_res.pathway == "SUBCONTRACT_ONLY");

    brief::SamRecord locked_sam = proc_sw;
    locked_sam.record_id = "SAM-LOCKED-1";
    locked_sam.procurement_type = "Solicitation";
    locked_sam.description += " Restricted to OASIS+ IDIQ holders only.";
    brief::ScoreResult locked_res = brief::evaluate_sam_opportunity(locked_sam, cfg, today);
    assert(!locked_res.excluded);
    assert(locked_res.pathway == "TEAMING_ONLY");

    brief::PrimeRecord prime;
    prime.record_id = "PRIME-TEST-1";
    prime.award_id = "W911QX26C0099";
    prime.recipient_name = "GENERAL DYNAMICS INFORMATION TECHNOLOGY, INC.";
    prime.award_amount = 28000000.0;
    prime.awarding_agency = "Department of Defense";
    prime.awarding_sub_agency = "Department of the Army";
    prime.naics_code = "541512";
    prime.psc_code = "DJ01";
    prime.description = "Austere DDIL edge-AI software assurance and post-quantum zero trust modernization.";
    prime.sblo_prime_name = "General Dynamics IT";
    prime.sblo_portal_url = "https://www.gdit.com/about-gdit/suppliers/small-business/";
    brief::ScoreResult prime_res = brief::evaluate_prime_award(prime, cfg);
    assert(!prime_res.excluded);
    assert(prime_res.pathway == "SUBCONTRACT_ONLY");
    assert(prime_res.speed == "FAST_TRACK");
    assert(prime_res.score >= 75);

    brief::PrimeRecord small_prime = prime;
    small_prime.award_amount = 200000.0;
    assert(brief::evaluate_prime_award(small_prime, cfg).excluded);

    brief::PrimeRecord mega_prime = prime;
    mega_prime.award_amount = 250000000.0;
    brief::ScoreResult mega_res = brief::evaluate_prime_award(mega_prime, cfg);
    assert(!mega_res.excluded);
    assert(mega_res.pathway == "SUBCONTRACT_ONLY");
    assert(mega_res.score >= 70);

    brief::PrimeRecord idv_parent = prime;
    idv_parent.award_amount = 0.0;
    idv_parent.is_idv_parent = true;
    idv_parent.contract_type = "GWAC";
    idv_parent.description = "THE GSA ALLIANT 3 GWAC PROVIDES IT SERVICES-BASED SOLUTIONS";
    brief::ScoreResult idv_res = brief::evaluate_prime_award(idv_parent, cfg);
    assert(!idv_res.excluded);
    assert(idv_res.pathway == "SUBCONTRACT_ONLY");
    assert(idv_res.score >= 50);
}

void test_radars_and_entity_matching(const brief::AppConfig& cfg) {
    auto gdit = brief::lookup_prime_sblo("GENERAL DYNAMICS INFORMATION TECHNOLOGY, INC.");
    assert(gdit.has_value());
    assert(gdit->canonical_name == "General Dynamics IT");

    auto leidos = brief::lookup_prime_sblo("DYNETICS, LLC");
    assert(leidos.has_value());
    assert(leidos->canonical_name == "Leidos");

    auto lm = brief::lookup_prime_sblo("Sikorsky Aircraft Corporation");
    assert(lm.has_value());
    assert(lm->canonical_name == "Lockheed Martin");

    int prime_queries = 0;
    brief::HttpTransportFn mock_prime_http = [&](const brief::HttpRequest& req) {
        ++prime_queries;
        assert(req.method == "POST");
        lastelle::JsonValue body = lastelle::JsonValue::parse(req.body);
        const lastelle::JsonValue* filters = body.get("filters");
        assert(filters != nullptr && filters->is_object());
        const lastelle::JsonValue* naics = filters->get("naics_codes");
        assert(naics != nullptr && naics->is_array() && !naics->as_array().empty());
        brief::HttpResponse resp;
        resp.ok = true;
        resp.status_code = 200;
        resp.body =
            R"({"results":[{"Award ID":"W12345","Recipient Name":"BOOZ ALLEN HAMILTON INC","Start Date":"2026-12-01","End Date":"2028-12-01","Award Amount":18500000,"Awarding Agency":"Department of Defense","Awarding Sub Agency":"Department of the Army","Description":"AI security and post-quantum modernization","NAICS":{"code":"541512","description":"COMPUTER SYSTEMS DESIGN SERVICES"},"PSC":{"code":"DJ01","description":"IT AND TELECOM"},"generated_internal_id":"CONT_AWD_W12345"}]})";
        return resp;
    };
    brief::PrimeFetchOptions p_opt;
    p_opt.anchor_date = {2026, 12, 7};
    p_opt.has_anchor_date = true;
    auto primes = brief::fetch_recent_prime_awards(cfg.targeting, p_opt, mock_prime_http);
    assert(prime_queries == 3);
    assert(primes.size() == 1);
    assert(primes[0].sblo_prime_name == "Booz Allen Hamilton");
    assert(primes[0].record_id == "PRIME-W12345");
    assert(primes[0].naics_code == "541512");
    assert(primes[0].psc_code == "DJ01");

    brief::HttpTransportFn mock_diu_http = [](const brief::HttpRequest& req) {
        assert(req.method == "GET");
        brief::HttpResponse resp;
        resp.ok = true;
        resp.status_code = 200;
        resp.body = R"(<div class="pathway"><a href="/work-with-us/submit-solution/PROJ00667" class="opportunity">)"
                    R"(<h6 class="mono">Super Intelligence</h6><p>Gambit (Resource Optimized Compute)</p>)"
                    R"(<p class="mono">Closing: 2026-12-15 23:59:59 US/Eastern Time</p></a></div>)";
        return resp;
    };
    auto diu = brief::fetch_diu_solicitations({}, mock_diu_http);
    assert(diu.size() == 1);
    assert(diu[0].record_id == "DIU-PROJ00667");
    assert(diu[0].response_deadline == "2026-12-15");
    brief::ScoreResult diu_res = brief::evaluate_sam_opportunity(diu[0], cfg, {2026, 12, 7});
    assert(!diu_res.excluded);
    assert(diu_res.score >= 50);

    brief::HttpTransportFn mock_grants_http = [](const brief::HttpRequest& req) {
        assert(req.method == "POST");
        brief::HttpResponse resp;
        resp.ok = true;
        resp.status_code = 200;
        resp.body =
            R"({"data":{"hitCount":1,"oppHits":[{"id":"999001","number":"DE-FOA-0003612","title":"The Genesis Mission: Transforming Science &amp; Energy with AI","agencyCode":"PAMS-SC","agency":"Department of Energy","openDate":"03/17/2026","closeDate":"12/17/2026","oppStatus":"posted"}]}})";
        return resp;
    };
    auto grants = brief::fetch_grants_gov_opportunities({}, mock_grants_http);
    assert(grants.size() == 1);
    assert(grants[0].record_id == "GRANT-999001");
    assert(grants[0].response_deadline == "2026-12-17");
    assert(grants[0].title.find("&amp;") == std::string::npos);

    brief::HttpTransportFn mock_sam_http = [](const brief::HttpRequest& req) {
        assert(req.method == "GET");
        assert(req.url.find("ccode=") == std::string::npos);
        brief::HttpResponse resp;
        resp.ok = true;
        resp.status_code = 200;
        resp.body =
            R"({"opportunitiesData":[{"noticeId":"N-777","solicitationNumber":"SOL-777","title":"Custom Procurement Software <script>alert(1)</script>","fullParentPathName":"General Services Administration","naicsCode":"541511","classificationCode":"DA01","type":"r","typeOfSetAside":"SDVOSBC","typeOfSetAsideDescription":"SDVOSB","postedDate":"2026-12-05","responseDeadLine":"2026-12-28","description":"Custom procurement software and workflow automation.","pointOfContact":[{"fullName":"Jane Doe","email":"jane@gsa.gov"}]}]})";
        return resp;
    };
    brief::SamFetchOptions s_opt;
    s_opt.api_key = "test-key";
    s_opt.anchor_date = {2026, 12, 7};
    s_opt.has_anchor_date = true;
    auto sams = brief::fetch_sam_opportunities(cfg.targeting, s_opt, mock_sam_http);
    assert(sams.size() == 1);
    assert(sams[0].record_id == "SAM-N-777");
    assert(sams[0].poc_email == "jane@gsa.gov");
}

void test_storage_broadsheet_mailer_and_pitch(const brief::AppConfig& cfg) {
    ScopedTestDir tmp;
    std::string db_path = (tmp.path() / "tracker.db").string();
    std::string audit_path = (tmp.path() / "audit.jsonl").string();

    brief::TrackedRecord sam_rec;
    brief::TrackedRecord prime_rec;
    {
        brief::TrackerStore store(db_path);

        brief::UpsertInput u_prime;
        u_prime.record_id = "PRIME-W12345";
        u_prime.record_type = "prime";
        u_prime.title = "Booz Allen Hamilton - PQC Modernization";
        u_prime.agency = "Department of the Army";
        u_prime.naics_code = "541512";
        u_prime.amount = 18500000.0;
        u_prime.recipient_or_set_aside = "BOOZ ALLEN HAMILTON INC";
        u_prime.deadline_or_date = "2026-12-01";
        u_prime.url = "https://www.usaspending.gov/award/CONT_AWD_W12345";
        u_prime.score = 88;
        u_prime.tier = "HOT";
        u_prime.reasons = {"Prime Quota Sweet Spot"};
        lastelle::JsonObject p_obj;
        p_obj["award_id"] = "W12345";
        p_obj["sblo_prime_name"] = "Booz Allen Hamilton";
        p_obj["sblo_portal_url"] = "https://www.boozallen.com/about/doing-business-with-us/small-business.html";
        p_obj["description"] = "Post-quantum cryptography and AI security.";
        p_obj["start_date"] = "2026-12-01";
        p_obj["vet_lanes"] = lastelle::JsonArray{"PQC_CRYPTO_ASSURANCE", "AI_SECURITY_AGENTIC"};
        u_prime.payload = lastelle::JsonValue(std::move(p_obj));

        assert(store.upsert_record(u_prime));
        assert(!store.upsert_record(u_prime));

        brief::UpsertInput u_sam;
        u_sam.record_id = "SAM-N-777";
        u_sam.record_type = "sam";
        u_sam.title = "Custom Procurement Software <script>alert(1)</script>";
        u_sam.agency = "General Services Administration";
        u_sam.naics_code = "541511";
        u_sam.recipient_or_set_aside = "SDVOSB";
        u_sam.deadline_or_date = "2026-12-28";
        u_sam.url = "https://sam.gov/opp/N-777/view";
        u_sam.score = 84;
        u_sam.tier = "HOT";
        u_sam.reasons = {"FAST_TRACK vehicle/timeline"};
        lastelle::JsonObject s_obj;
        s_obj["solicitation_number"] = "SOL-777";
        s_obj["procurement_type"] = "Sources Sought";
        s_obj["response_deadline"] = "2026-12-28";
        s_obj["description"] = "Custom procurement software with SHA3 provenance.";
        s_obj["poc_name"] = "Jane Doe";
        s_obj["poc_email"] = "jane@gsa.gov";
        s_obj["vet_lanes"] = lastelle::JsonArray{"CUSTOM_GOV_SOFTWARE"};
        u_sam.payload = lastelle::JsonValue(std::move(s_obj));
        assert(store.upsert_record(u_sam));

        auto unemailed = store.list_records({"all", 50, true, 10});
        assert(unemailed.size() == 2);
        auto fetched_prime = store.get_record("PRIME-W12345");
        auto fetched_sam = store.get_record("SAM-N-777");
        assert(fetched_prime.has_value());
        assert(fetched_sam.has_value());
        prime_rec = *fetched_prime;
        sam_rec = *fetched_sam;

        store.mark_emailed({"PRIME-W12345"});
        assert(store.list_records({"all", 50, true, 10}).size() == 1);
        assert(store.update_status({"PRIME-W12345", "contacted"}));
        store.log_run({1, 1, 1, 1, true, "ok"});
    }

    brief::BroadsheetInput bs_in;
    bs_in.sam_items = {sam_rec};
    bs_in.prime_items = {prime_rec};
    bs_in.edition_date = {2026, 12, 7};
    bs_in.vet_stats = {20, 19, 10, 9};
    bs_in.revenue_goals = cfg.revenue_goals;
    bs_in.recipient_email = "damien@lastelle.ai";
    bs_in.assets_dir = "assets";
    brief::BroadsheetOutput edition = brief::render_broadsheet(bs_in);
    assert(edition.edition_sha3_512.size() == 128);
    assert(edition.html.find("<script>alert(1)</script>") == std::string::npos);
    assert(edition.html.find("&lt;script&gt;alert(1)&lt;/script&gt;") != std::string::npos);
    assert(edition.html.find("CAELVM") != std::string::npos);
    assert(edition.html.find("SHA3-512") != std::string::npos);

    bool smtp_called = false;
    brief::EmailDispatchInput mail_in;
    mail_in.recipient = "damien@lastelle.ai";
    mail_in.subject = edition.subject;
    mail_in.plain_body = edition.plain_text;
    mail_in.html_body = edition.html;
    mail_in.assets_dir = "assets";
    mail_in.edition_sha3_512 = edition.edition_sha3_512;
    mail_in.credentials.smtp_host = "smtp.gmail.com";
    mail_in.credentials.smtp_port = 587;
    mail_in.credentials.smtp_user = "damien@lastelle.ai";
    mail_in.credentials.smtp_pass = "test-token";
    mail_in.credentials.smtp_from = "Lastelle AI <damien@lastelle.ai>";
    mail_in.audit_log_path = audit_path;

    brief::MailTransportBundle transports;
    transports.smtp_transport = [&](const brief::SmtpRequest& req) {
        smtp_called = true;
        assert(req.rcpt_to == "damien@lastelle.ai");
        assert(req.mime_payload.find("Content-ID: <lastelle-wordmark>") != std::string::npos);
        assert(req.mime_payload.find("X-Lastelle-Edition-SHA3-512:") != std::string::npos);
        return brief::SmtpResponse{true, "Mock SMTP accepted"};
    };
    brief::EmailDispatchResult mail_res = brief::dispatch_email_edition(mail_in, transports);
    assert(smtp_called);
    assert(mail_res.ok);

    lastelle::AuditVerifyResult audit_res = lastelle::verify_audit_ledger({audit_path, ""});
    assert(audit_res.valid);
    assert(audit_res.entry_count == 1);

    brief::PitchPackageResult p_pkg = brief::generate_pitch_package(
        {prime_rec, cfg.company, cfg.revenue_goals, (tmp.path() / "packages").string(), {2026, 12, 7}});
    assert(std::filesystem::exists(p_pkg.brief_path));
    assert(std::filesystem::exists(p_pkg.outreach_path));

    brief::PitchPackageResult s_pkg = brief::generate_pitch_package(
        {sam_rec, cfg.company, cfg.revenue_goals, (tmp.path() / "packages").string(), {2026, 12, 7}});
    assert(std::filesystem::exists(s_pkg.brief_path));
    assert(std::filesystem::exists(s_pkg.outreach_path));
}

}

int main() {
    try {
        brief::AppConfig cfg = brief::load_app_config("config.json");
        assert(cfg.capability_lanes.size() == 5);
        assert(!cfg.company.holds_active_fcl);
        assert(cfg.company.prior_clearance_sponsorship_eligible);

        test_token_boundary_and_fuzzy_matching();
        test_vetting_gates_and_lanes(cfg);
        test_radars_and_entity_matching(cfg);
        test_storage_broadsheet_mailer_and_pitch(cfg);

        std::cout << "ALL_DAILY_BRIEF_TESTS_PASSED\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "Test failure: " << ex.what() << "\n";
        return 1;
    }
}
