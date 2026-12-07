#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace brief {

struct HttpHeader {
    std::string name;
    std::string value;
};

struct HttpRequest {
    std::string method = "GET";
    std::string url;
    std::vector<HttpHeader> headers;
    std::string body;
    long timeout_seconds = 30;
};

struct HttpResponse {
    bool ok = false;
    long status_code = 0;
    std::string body;
    std::string error;
};

struct SmtpRequest {
    std::string host;
    int port = 587;
    std::string username;
    std::string password;
    std::string mail_from;
    std::string rcpt_to;
    std::string mime_payload;
    long timeout_seconds = 30;
};

struct SmtpResponse {
    bool ok = false;
    std::string message;
};

using HttpTransportFn = std::function<HttpResponse(const HttpRequest&)>;
using SmtpTransportFn = std::function<SmtpResponse(const SmtpRequest&)>;

std::string url_encode_component(const std::string& raw);
HttpResponse perform_http_request(const HttpRequest& request);
SmtpResponse perform_smtp_delivery(const SmtpRequest& request);

}
