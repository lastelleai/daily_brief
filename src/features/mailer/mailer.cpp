#include "mailer.hpp"

#include "audit_ledger.hpp"
#include "config.hpp"
#include "domain.hpp"
#include "json.hpp"

#include <array>
#include <filesystem>
#include <sstream>

namespace brief {

namespace {

struct InlineAsset {
    const char* filename;
    const char* cid;
};

std::string wrap_base64_76(const std::string& b64) {
    std::string out;
    out.reserve(b64.size() + (b64.size() / 76) * 2 + 4);
    for (size_t i = 0; i < b64.size(); i += 76) {
        out.append(b64, i, 76);
        out += "\r\n";
    }
    return out;
}

std::string sanitize_header_value(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (char ch : raw) {
        if (ch == '\r' || ch == '\n') continue;
        out.push_back(ch);
    }
    return out;
}

std::string extract_envelope_addr(const std::string& from_header, const std::string& fallback_addr) {
    size_t lt = from_header.find('<');
    size_t gt = from_header.find('>');
    if (lt != std::string::npos && gt != std::string::npos && gt > lt + 1) {
        return trim_ascii(from_header.substr(lt + 1, gt - lt - 1));
    }
    return !fallback_addr.empty() ? fallback_addr : trim_ascii(from_header);
}

void record_dispatch_audit(const EmailDispatchInput& input, const EmailDispatchResult& res) {
    if (input.audit_log_path.empty()) return;
    lastelle::AuditSinkConfig sink{input.audit_log_path, input.audit_key_file};
    lastelle::AuditRecordInput rec;
    rec.actor = "lastelle-brief";
    rec.tool = "mailer";
    rec.action = "dispatch_email";
    rec.decision = res.ok ? "ALLOW" : "DENY";
    rec.target = input.recipient;
    rec.gov_ids = {"GOV-014"};
    rec.detail = res.message + " | sha3_512=" + input.edition_sha3_512.substr(0, 16);
    lastelle::append_audit_record(sink, rec);
}

}

MailCredentials load_mail_credentials_from_env() {
    MailCredentials creds;
    creds.resend_api_key = read_runtime_env("RESEND_API_KEY");
    creds.resend_from = read_runtime_env("RESEND_FROM", {"Lastelle AI Internal Journal <brief@lastelle.ai>"});
    creds.smtp_host = read_runtime_env("SMTP_HOST");
    std::string port_str = read_runtime_env("SMTP_PORT", {"587"});
    try {
        int parsed = std::stoi(port_str);
        if (parsed > 0 && parsed <= 65535) creds.smtp_port = parsed;
    } catch (const std::exception&) {
        creds.smtp_port = 587;
    }
    creds.smtp_user = read_runtime_env("SMTP_USER");
    creds.smtp_pass = read_runtime_env("SMTP_PASS");
    std::string default_from =
        !creds.smtp_user.empty() ? ("Lastelle AI Internal Journal <" + creds.smtp_user + ">") : "";
    creds.smtp_from = read_runtime_env("SMTP_FROM", {default_from});
    return creds;
}

std::string build_mime_message(const EmailDispatchInput& input) {
    std::string digest_tag =
        input.edition_sha3_512.size() >= 16 ? input.edition_sha3_512.substr(0, 16) : "lastelle00000001";
    std::string alt_boundary = "lastelle_alt_" + digest_tag;
    std::string rel_boundary = "lastelle_rel_" + digest_tag;

    std::string from_hdr = sanitize_header_value(
        !input.credentials.smtp_from.empty() ? input.credentials.smtp_from
                                             : ("Lastelle AI Internal Journal <" + input.credentials.smtp_user + ">"));

    std::string html_cid = input.html_body;
    static constexpr std::array<InlineAsset, 3> kAssets = {{{"lastelle-wordmark-black.png", "lastelle-wordmark"},
                                                            {"lastelle-seal-black.png", "lastelle-seal"},
                                                            {"lastelle-standalone-black.png", "lastelle-standalone"}}};

    struct LoadedAttachment {
        const char* filename;
        const char* cid;
        std::string b64;
    };
    std::vector<LoadedAttachment> attachments;
    for (const auto& asset : kAssets) {
        std::filesystem::path p = std::filesystem::path(input.assets_dir) / asset.filename;
        lastelle::FileReadResult file = lastelle::read_regular_file_bytes(p.string());
        if (!file.ok || file.content.empty()) continue;
        std::string b64 = base64_encode(file.content);
        std::string data_uri = "data:image/png;base64," + b64;
        std::string cid_ref = std::string("cid:") + asset.cid;
        bool replaced = false;
        size_t pos = 0;
        while ((pos = html_cid.find(data_uri, pos)) != std::string::npos) {
            html_cid.replace(pos, data_uri.size(), cid_ref);
            pos += cid_ref.size();
            replaced = true;
        }
        if (replaced || html_cid.find(cid_ref) != std::string::npos) {
            attachments.push_back({asset.filename, asset.cid, std::move(b64)});
        }
    }

    std::ostringstream mime;
    mime << "From: " << from_hdr << "\r\n"
         << "To: " << sanitize_header_value(input.recipient) << "\r\n"
         << "Subject: " << sanitize_header_value(input.subject) << "\r\n"
         << "MIME-Version: 1.0\r\n"
         << "X-Lastelle-Edition-SHA3-512: " << sanitize_header_value(input.edition_sha3_512) << "\r\n"
         << "Content-Type: multipart/alternative; boundary=\"" << alt_boundary << "\"\r\n\r\n"
         << "--" << alt_boundary << "\r\n"
         << "Content-Type: text/plain; charset=\"utf-8\"\r\n"
         << "Content-Transfer-Encoding: base64\r\n\r\n"
         << wrap_base64_76(base64_encode(input.plain_body)) << "\r\n"
         << "--" << alt_boundary << "\r\n"
         << "Content-Type: multipart/related; boundary=\"" << rel_boundary << "\"\r\n\r\n"
         << "--" << rel_boundary << "\r\n"
         << "Content-Type: text/html; charset=\"utf-8\"\r\n"
         << "Content-Transfer-Encoding: base64\r\n\r\n"
         << wrap_base64_76(base64_encode(html_cid)) << "\r\n";

    for (const auto& att : attachments) {
        mime << "--" << rel_boundary << "\r\n"
             << "Content-Type: image/png; name=\"" << att.filename << "\"\r\n"
             << "Content-Transfer-Encoding: base64\r\n"
             << "Content-ID: <" << att.cid << ">\r\n"
             << "Content-Disposition: inline; filename=\"" << att.filename << "\"\r\n\r\n"
             << wrap_base64_76(att.b64) << "\r\n";
    }

    mime << "--" << rel_boundary << "--\r\n"
         << "--" << alt_boundary << "--\r\n";
    return mime.str();
}

EmailDispatchResult dispatch_email_edition(const EmailDispatchInput& input, const MailTransportBundle& transports) {
    EmailDispatchResult result;

    if (!input.credentials.resend_api_key.empty()) {
        std::string sender = !input.credentials.resend_from.empty()
                                 ? input.credentials.resend_from
                                 : "Lastelle AI Internal Journal <brief@lastelle.ai>";
        lastelle::JsonObject payload;
        payload["from"] = sender;
        payload["to"] = lastelle::JsonArray{input.recipient};
        payload["subject"] = input.subject;
        payload["text"] = input.plain_body;
        payload["html"] = input.html_body;

        HttpRequest req;
        req.method = "POST";
        req.url = "https://api.resend.com/emails";
        req.headers = {{"Authorization", "Bearer " + input.credentials.resend_api_key},
                       {"Content-Type", "application/json"},
                       {"User-Agent", "LastelleAI-DailyBrief/2.0 (https://lastelle.ai)"}};
        req.body = lastelle::JsonValue(std::move(payload)).dump();
        req.timeout_seconds = input.timeout_seconds;

        HttpResponse resp = transports.http_transport ? transports.http_transport(req) : perform_http_request(req);
        result.ok = resp.ok;
        result.message = resp.ok ? ("Sent via Resend to " + input.recipient) : ("Resend delivery error: " + resp.error);
        record_dispatch_audit(input, result);
        return result;
    }

    if (!input.credentials.smtp_host.empty() && !input.credentials.smtp_user.empty() &&
        !input.credentials.smtp_pass.empty()) {
        SmtpRequest req;
        req.host = input.credentials.smtp_host;
        req.port = input.credentials.smtp_port;
        req.username = input.credentials.smtp_user;
        req.password = input.credentials.smtp_pass;
        req.mail_from = extract_envelope_addr(input.credentials.smtp_from, input.credentials.smtp_user);
        req.rcpt_to = input.recipient;
        req.mime_payload = build_mime_message(input);
        req.timeout_seconds = input.timeout_seconds;

        SmtpResponse resp = transports.smtp_transport ? transports.smtp_transport(req) : perform_smtp_delivery(req);
        result.ok = resp.ok;
        result.message = resp.message;
        record_dispatch_audit(input, result);
        return result;
    }

    result.ok = false;
    result.message =
        "No mail credentials set in runtime environment (set RESEND_API_KEY or SMTP_HOST/SMTP_USER/SMTP_PASS).";
    record_dispatch_audit(input, result);
    return result;
}

}
