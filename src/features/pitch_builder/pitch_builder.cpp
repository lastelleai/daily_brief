#include "pitch_builder.hpp"

#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace brief {

namespace {

std::string slugify(const std::string& raw) {
    std::string out;
    bool prev_dash = false;
    for (char ch : raw) {
        auto uch = static_cast<unsigned char>(ch);
        if (std::isalnum(uch) != 0) {
            out.push_back(static_cast<char>(std::tolower(uch)));
            prev_dash = false;
        } else if (!out.empty() && !prev_dash) {
            out.push_back('-');
            prev_dash = true;
        }
        if (out.size() >= 60) break;
    }
    while (!out.empty() && out.back() == '-') {
        out.pop_back();
    }
    return out.empty() ? "opportunity" : out;
}

std::string join_strings(const std::vector<std::string>& items, const std::string& sep) {
    std::string out;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) out += sep;
        out += items[i];
    }
    return out;
}

void write_text_file(const std::filesystem::path& path, const std::string& content) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        throw std::runtime_error("Unable to write pitch artifact: " + path.string());
    }
    ofs << content;
    if (!ofs.good()) {
        throw std::runtime_error("Failed writing pitch artifact: " + path.string());
    }
}

}

PitchPackageResult generate_pitch_package(const PitchRequest& request) {
    const auto& rec = request.record;
    const auto& co = request.company;
    bool is_prime = (rec.record_type == "prime");

    std::string slug_seed =
        rec.record_id + "-" + (!rec.recipient_or_set_aside.empty() ? rec.recipient_or_set_aside : rec.title);
    std::filesystem::path pkg_dir = std::filesystem::path(request.output_root) / slugify(slug_seed);
    std::filesystem::create_directories(pkg_dir);

    std::string date_str = format_iso_date(request.generated_date);
    std::string lanes = join_strings(rec.payload.get_string_array("vet_lanes"), ", ");
    if (lanes.empty()) lanes = "Core Lastelle AI Engineering";
    std::string psc = rec.payload.get_string("psc_code", {"N/A"});
    std::string pathway = rec.payload.get_string("vet_pathway", {is_prime ? "SUBCONTRACT_ONLY" : "BID_PRIME"});

    std::ostringstream brief_txt;
    std::ostringstream outreach_txt;

    if (is_prime) {
        std::string prime_name = rec.payload.get_string("recipient_name", {rec.recipient_or_set_aside});
        std::string agency = !rec.agency.empty() ? rec.agency : rec.payload.get_string("awarding_agency", {"Federal"});
        std::string award_id = rec.payload.get_string("award_id", {rec.record_id});
        std::string portal = rec.payload.get_string("sblo_portal_url", {"[Locate Prime SBLO Portal]"});
        std::string sblo_notes = rec.payload.get_string("sblo_notes");
        std::string scope = rec.payload.get_string("description", {"Technical modernization and mission support"});

        brief_txt << "LASTELLE AI - PRIME TEAMING & SUBCONTRACTING BRIEF\n"
                  << "==================================================\n"
                  << "Generated: " << date_str << "\n"
                  << "Target Prime: " << prime_name << "\n"
                  << "Award ID: " << award_id << " (" << format_money_exact(rec.amount) << ")\n"
                  << "Agency: " << agency << "\n"
                  << "NAICS / PSC: " << rec.naics_code << " / " << psc << "\n"
                  << "Matched Lanes: " << lanes << "\n"
                  << "Fit Score: " << rec.score << "/100 (" << rec.tier << ")\n"
                  << "Target Subcontract Slice: "
                  << format_money_short(request.revenue_goals.ideal_subcontract_slice_usd)
                  << " (Annual Goal: " << format_money_short(request.revenue_goals.annual_target_usd) << ")\n"
                  << "Award Link: " << rec.url << "\n"
                  << "Prime SBLO Portal: " << portal << "\n\n"
                  << "1. QUOTA & CLEARANCE POSTURE\n"
                  << "- FAR 52.219-9 mandates explicit small-business and veteran/SDVOSB subcontracting quotas.\n"
                  << "- Clearance posture: Principal previously held clearance and delivered DoD classified network "
                     "architecture; requires prime sponsorship for reactivation where needed.\n"
                  << "- Scope boundary: Engineering, architecture, PQC, custom software, and edge-AI prototyping only "
                     "(no outside-plant cabling or physical installation labor).\n"
                  << "- Vetted Signals: " << join_strings(rec.reasons, "; ") << "\n"
                  << "- SBLO Action Notes: " << sblo_notes << "\n\n"
                  << "2. AWARD SCOPE SUMMARY\n"
                  << scope << "\n\n"
                  << "3. VERIFIED LASTELLE AI PROOF POINTS\n"
                  << "- Post-Quantum & Deterministic Software Assurance: Hardened C++20/C systems, FIPS 202 SHA3-512 "
                     "& KMAC256-512 verification, formal methods, and austere/DDIL reliability.\n"
                  << "- AI Systems & MCP Security: Agentic orchestration, RAG provenance, hardened MCP gateway "
                     "proxies, classical ML anomaly-detection ETL, and red-/blue-team AI countermeasures.\n"
                  << "- Public-Sector Cloud & Custom Software: Led first-ever production enterprise analytics rollout "
                     "for state government at Accenture (reference architecture, hybrid on-prem/cloud data layers, "
                     "IAM/RBAC, network segmentation, REST APIs, and procurement/reporting automation).\n";

        outreach_txt << "Subject: Veteran-Owned Principal Engineering Partner for " << agency << " (" << award_id
                     << ")\n\n"
                     << "Hello " << prime_name << " Small Business Liaison & Capture Team,\n\n"
                     << "Congratulations on the " << agency << " award (" << award_id << ", NAICS " << rec.naics_code
                     << ", PSC " << psc << ").\n\n"
                     << "I'm " << co.ceo << ", Founder and Principal AI Systems Architect at " << co.name << " ("
                     << co.website
                     << ") - a U.S. Army Infantry veteran-owned engineering firm (SAM.gov active; UEI: " << co.uei
                     << "; CAGE: " << co.cage_code << "; SBA VetCert SDVOSB in progress).\n\n"
                     << "Large primes carry strict FAR 52.219-9 veteran subcontracting goals, and finding a small "
                        "technical shop that delivers production code and hardened architecture on Day 1 is rare. "
                        "We are a principal-led engineering workshop, not a staffing pass-through:\n\n"
                     << "- Post-Quantum & High-Assurance Systems: Hardened C++20/C, FIPS 202 SHA3-512/KMAC256-512 "
                        "audit pipelines, deterministic verification, and austere/DDIL edge-AI hardware prototyping.\n"
                     << "- Secure AI & Agentic Hardening: Production LLM/RAG provenance, MCP gateway proxy hardening, "
                        "ML anomaly-detection ETL, and red-/blue-team AI security.\n"
                     << "- Public-Sector Hybrid Cloud & Custom Procurement Software: Led the first-ever production "
                        "enterprise analytics deployment for state government as a Cloud Technical Architect at "
                        "Accenture (hybrid on-prem/cloud data layers, IAM/RBAC, network segmentation, and custom "
                        "automation).\n\n"
                     << "I have previously held a security clearance with DoD classified delivery experience and am "
                        "ready for prime sponsorship where a task order requires active clearance.\n\n"
                     << "If your team is filling veteran subcontracting scope on " << award_id
                     << ", let's schedule a 15-minute working call this week.\n\n"
                     << "Respectfully,\n"
                     << co.ceo << "\n"
                     << "CEO & Principal AI Systems Architect | " << co.name << "\n"
                     << co.email << " | " << co.website << "\n";
    } else {
        std::string sol_num = rec.payload.get_string("solicitation_number", {rec.record_id});
        std::string ptype = rec.payload.get_string("procurement_type", {"Federal Notice"});
        std::string deadline = rec.payload.get_string("response_deadline", {"See SAM.gov notice"});
        std::string poc_name = rec.payload.get_string("poc_name", {"Contracting Officer"});
        std::string poc_email = rec.payload.get_string("poc_email", {"[See SAM.gov Notice]"});

        brief_txt << "LASTELLE AI - SAM.GOV CAPTURE & RESPONSE BRIEF\n"
                  << "==============================================\n"
                  << "Generated: " << date_str << "\n"
                  << "Notice Title: " << rec.title << "\n"
                  << "Solicitation / Notice ID: " << sol_num << " (" << rec.record_id << ")\n"
                  << "Notice Type: " << ptype << " | Pathway: " << pathway << "\n"
                  << "Set-Aside: " << rec.recipient_or_set_aside << "\n"
                  << "Agency: " << rec.agency << "\n"
                  << "NAICS / PSC: " << rec.naics_code << " / " << psc << "\n"
                  << "Matched Lanes: " << lanes << "\n"
                  << "Response Deadline: " << deadline << "\n"
                  << "Government POC: " << poc_name << " (" << poc_email << ")\n"
                  << "SAM.gov Link: " << rec.url << "\n"
                  << "Fit Score: " << rec.score << "/100 (" << rec.tier << ")\n\n"
                  << "1. VETTED SIGNALS\n"
                  << "- " << join_strings(rec.reasons, "; ") << "\n\n"
                  << "2. EXECUTION STRATEGY\n"
                  << "- SHAPE_RFI: Submit a sharp 2-page capability response before " << deadline
                  << " requesting SDVOSB / Small Business consideration.\n"
                  << "- SUBCONTRACT_ONLY / TEAMING_ONLY: Engage cleared or vehicle-holding primes immediately for "
                     "teaming and clearance sponsorship.\n"
                  << "- BID_PRIME: Deliver a crisp technical volume paired with a live working prototype.\n";

        outreach_txt << "To: " << poc_email << "\n"
                     << "Subject: Lastelle AI Capability Response - " << rec.title << " (" << sol_num << ")\n\n"
                     << "Dear " << poc_name << ",\n\n"
                     << co.name << " (" << co.website << ") submits this capability response for " << ptype << ": "
                     << rec.title << " (" << sol_num << ", NAICS " << rec.naics_code << ", PSC " << psc << ").\n\n"
                     << "Company Profile:\n"
                     << "- Legal Name: " << co.name << " (" << co.website << ")\n"
                     << "- UEI / CAGE: " << co.uei << " / " << co.cage_code << " (SAM.gov Active)\n"
                     << "- Socio-Economic Status: U.S. Army Infantry Veteran-Owned Small Business (SBA VetCert SDVOSB "
                        "in progress)\n"
                     << "- Primary POC: " << co.ceo << " (" << co.email << ")\n\n"
                     << "Core Execution Capabilities:\n"
                     << "1. Post-Quantum Cryptography & High-Assurance Systems (C++20/C, FIPS 202/203/204, austere "
                        "DDIL edge hardware & deterministic verification).\n"
                     << "2. Secure AI, Agentic Orchestration, RAG Provenance & Hardened MCP Gateways.\n"
                     << "3. Public-Sector Hybrid Cloud, IAM/RBAC, Enterprise Analytics & Custom Procurement Software "
                        "(Accenture state-gov reference architecture track record).\n\n"
                     << "Respectfully,\n"
                     << co.ceo << "\n"
                     << "CEO & Principal AI Systems Architect | " << co.name << "\n"
                     << co.email << " | " << co.website << "\n";
    }

    std::filesystem::path brief_path = pkg_dir / "pitch_brief.txt";
    std::filesystem::path outreach_path = pkg_dir / "outreach_email.txt";
    write_text_file(brief_path, brief_txt.str());
    write_text_file(outreach_path, outreach_txt.str());
    return {pkg_dir.string(), brief_path.string(), outreach_path.string()};
}

}
