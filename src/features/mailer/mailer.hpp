#pragma once

#include "http_client.hpp"

#include <string>

namespace brief {

struct MailCredentials {
    std::string resend_api_key;
    std::string resend_from;
    std::string smtp_host;
    int smtp_port = 587;
    std::string smtp_user;
    std::string smtp_pass;
    std::string smtp_from;
};

struct EmailDispatchInput {
    std::string recipient;
    std::string subject;
    std::string plain_body;
    std::string html_body;
    std::string assets_dir = "assets";
    std::string edition_sha3_512;
    MailCredentials credentials;
    std::string audit_log_path;
    std::string audit_key_file;
    long timeout_seconds = 30;
};

struct EmailDispatchResult {
    bool ok = false;
    std::string message;
};

struct MailTransportBundle {
    HttpTransportFn http_transport;
    SmtpTransportFn smtp_transport;
};

MailCredentials load_mail_credentials_from_env();
std::string build_mime_message(const EmailDispatchInput& input);
EmailDispatchResult dispatch_email_edition(const EmailDispatchInput& input, const MailTransportBundle& transports = {});

}
