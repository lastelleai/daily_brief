#include "http_client.hpp"

#include <curl/curl.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <mutex>

namespace brief {

namespace {

constexpr size_t kMaxHttpResponseBytes = size_t{8} * 1024 * 1024;

void ensure_curl_initialized() {
    static std::once_flag init_flag;
    std::call_once(init_flag, []() { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

class CurlEasyGuard {
  public:
    CurlEasyGuard() : handle_(curl_easy_init()) {}
    ~CurlEasyGuard() {
        if (handle_ != nullptr) curl_easy_cleanup(handle_);
    }
    CurlEasyGuard(const CurlEasyGuard&) = delete;
    CurlEasyGuard& operator=(const CurlEasyGuard&) = delete;

    CURL* get() const { return handle_; }

  private:
    CURL* handle_ = nullptr;
};

class CurlSlistGuard {
  public:
    CurlSlistGuard() = default;
    ~CurlSlistGuard() {
        if (list_ != nullptr) curl_slist_free_all(list_);
    }
    CurlSlistGuard(const CurlSlistGuard&) = delete;
    CurlSlistGuard& operator=(const CurlSlistGuard&) = delete;

    void append(const std::string& item) {
        curl_slist* next = curl_slist_append(list_, item.c_str());
        if (next != nullptr) list_ = next;
    }

    curl_slist* get() const { return list_; }

  private:
    curl_slist* list_ = nullptr;
};

struct WriteBuffer {
    std::string data;
    bool overflow = false;
};

size_t write_body_callback(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* buf = static_cast<WriteBuffer*>(userdata);
    if (buf == nullptr || ptr == nullptr) return 0;
    if (size != 0 && nmemb > kMaxHttpResponseBytes / size) {
        buf->overflow = true;
        return 0;
    }
    size_t total = size * nmemb;
    if (buf->data.size() + total > kMaxHttpResponseBytes) {
        buf->overflow = true;
        return 0;
    }
    buf->data.append(ptr, total);
    return total;
}

struct PayloadReader {
    const std::string* payload = nullptr;
    size_t offset = 0;
};

size_t read_smtp_payload_callback(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* reader = static_cast<PayloadReader*>(userdata);
    if (reader == nullptr || reader->payload == nullptr || ptr == nullptr) return 0;
    if (reader->offset >= reader->payload->size()) return 0;
    size_t max_bytes = size * nmemb;
    if (max_bytes == 0) return 0;
    size_t remaining = reader->payload->size() - reader->offset;
    size_t to_copy = std::min(max_bytes, remaining);
    std::memcpy(ptr, reader->payload->data() + reader->offset, to_copy);
    reader->offset += to_copy;
    return to_copy;
}

}

std::string url_encode_component(const std::string& raw) {
    std::string out;
    out.reserve(raw.size() * 2);
    for (unsigned char ch : raw) {
        if (std::isalnum(ch) != 0 || ch == '-' || ch == '_' || ch == '.' || ch == '~') {
            out.push_back(static_cast<char>(ch));
        } else {
            std::array<char, 4> hex{};
            std::snprintf(hex.data(), hex.size(), "%%%02X", static_cast<unsigned int>(ch));
            out += hex.data();
        }
    }
    return out;
}

HttpResponse perform_http_request(const HttpRequest& request) {
    ensure_curl_initialized();
    HttpResponse resp;
    CurlEasyGuard curl;
    if (curl.get() == nullptr) {
        resp.error = "Unable to initialize libcurl handle";
        return resp;
    }

    WriteBuffer write_buf;
    CurlSlistGuard header_list;
    for (const auto& hdr : request.headers) {
        header_list.append(hdr.name + ": " + hdr.value);
    }

    curl_easy_setopt(curl.get(), CURLOPT_URL, request.url.c_str());
    curl_easy_setopt(curl.get(), CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl.get(), CURLOPT_MAXREDIRS, 5L);
    curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT, request.timeout_seconds);
    curl_easy_setopt(curl.get(), CURLOPT_CONNECTTIMEOUT, 15L);
    curl_easy_setopt(curl.get(), CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl.get(), CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, write_body_callback);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &write_buf);

    if (header_list.get() != nullptr) {
        curl_easy_setopt(curl.get(), CURLOPT_HTTPHEADER, header_list.get());
    }
    if (request.method == "POST") {
        curl_easy_setopt(curl.get(), CURLOPT_POST, 1L);
        curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDS, request.body.c_str());
        curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(request.body.size()));
    }

    CURLcode code = curl_easy_perform(curl.get());
    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &resp.status_code);
    resp.body = std::move(write_buf.data);

    if (write_buf.overflow) {
        resp.error = "HTTP response exceeded 8 MiB safety cap";
        return resp;
    }
    if (code != CURLE_OK) {
        resp.error = std::string("libcurl HTTP error: ") + curl_easy_strerror(code);
        return resp;
    }
    resp.ok = (resp.status_code >= 200 && resp.status_code < 300);
    if (!resp.ok) {
        resp.error = "HTTP " + std::to_string(resp.status_code) + ": " + resp.body.substr(0, 300);
    }
    return resp;
}

SmtpResponse perform_smtp_delivery(const SmtpRequest& request) {
    ensure_curl_initialized();
    SmtpResponse resp;
    CurlEasyGuard curl;
    if (curl.get() == nullptr) {
        resp.message = "Unable to initialize libcurl handle for SMTP";
        return resp;
    }

    bool implicit_tls = (request.port == 465);
    std::string url = (implicit_tls ? "smtps://" : "smtp://") + request.host + ":" + std::to_string(request.port);

    CurlSlistGuard recipients;
    recipients.append("<" + request.rcpt_to + ">");

    PayloadReader reader{&request.mime_payload, 0};

    curl_easy_setopt(curl.get(), CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl.get(), CURLOPT_USE_SSL, static_cast<long>(CURLUSESSL_ALL));
    curl_easy_setopt(curl.get(), CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl.get(), CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl.get(), CURLOPT_USERNAME, request.username.c_str());
    curl_easy_setopt(curl.get(), CURLOPT_PASSWORD, request.password.c_str());
    curl_easy_setopt(curl.get(), CURLOPT_MAIL_FROM, ("<" + request.mail_from + ">").c_str());
    curl_easy_setopt(curl.get(), CURLOPT_MAIL_RCPT, recipients.get());
    curl_easy_setopt(curl.get(), CURLOPT_READFUNCTION, read_smtp_payload_callback);
    curl_easy_setopt(curl.get(), CURLOPT_READDATA, &reader);
    curl_easy_setopt(curl.get(), CURLOPT_UPLOAD, 1L);
    curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT, request.timeout_seconds);
    curl_easy_setopt(curl.get(), CURLOPT_CONNECTTIMEOUT, 15L);

    CURLcode code = curl_easy_perform(curl.get());
    if (code != CURLE_OK) {
        resp.ok = false;
        resp.message = std::string("SMTP delivery error: ") + curl_easy_strerror(code);
        return resp;
    }
    resp.ok = true;
    resp.message = "Sent via SMTP (" + request.host + ") to " + request.rcpt_to;
    return resp;
}

}
