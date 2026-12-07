#include "json.hpp"

#include <array>
#include <cctype>
#include <charconv>
#include <clocale>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <string_view>

namespace lastelle {

namespace {

struct ClassicNumericLocale {
    locale_t loc = nullptr;
    ClassicNumericLocale() : loc(newlocale(LC_NUMERIC_MASK, "C", nullptr)) {}
    ~ClassicNumericLocale() {
        if (loc != nullptr) freelocale(loc);
    }
    ClassicNumericLocale(const ClassicNumericLocale&) = delete;
    ClassicNumericLocale& operator=(const ClassicNumericLocale&) = delete;
    ClassicNumericLocale(ClassicNumericLocale&&) = delete;
    ClassicNumericLocale& operator=(ClassicNumericLocale&&) = delete;
};

double parse_double_classic(const std::string& token) {
    static const ClassicNumericLocale kClassic;
    if (kClassic.loc == nullptr) {
        throw std::runtime_error("failed to initialize classic numeric locale");
    }
    char* endp = nullptr;
    double dv = strtod_l(token.c_str(), &endp, kClassic.loc);
    if (endp != token.c_str() + token.size() || !std::isfinite(dv)) {
        throw std::runtime_error("non-finite or invalid JSON number");
    }
    return dv;
}

class Parser {
  public:
    explicit Parser(const std::string& input) : s_(input), pos_(0), depth_(0) {}

    JsonValue parse_root() {
        skip_ws();
        JsonValue val = parse_value();
        skip_ws();
        if (pos_ != s_.size()) {
            throw std::runtime_error("unexpected trailing data in JSON");
        }
        return val;
    }

  private:
    static constexpr size_t kMaxDepth = 128;

    struct DepthGuard {
        size_t& depth;
        explicit DepthGuard(size_t& d) : depth(d) {
            if (depth >= kMaxDepth) throw std::runtime_error("JSON nesting depth exceeded");
            ++depth;
        }
        ~DepthGuard() { --depth; }
        DepthGuard(const DepthGuard&) = delete;
        DepthGuard& operator=(const DepthGuard&) = delete;
    };

    const std::string& s_;
    size_t pos_;
    size_t depth_;

    void skip_ws() {
        while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\n' || s_[pos_] == '\r')) {
            ++pos_;
        }
    }

    char peek() const {
        if (pos_ >= s_.size()) throw std::runtime_error("unexpected end of JSON input");
        return s_[pos_];
    }

    char advance() {
        char c = peek();
        ++pos_;
        return c;
    }

    JsonValue parse_value() {
        DepthGuard guard(depth_);
        skip_ws();
        char c = peek();
        if (c == '{') return parse_object();
        if (c == '[') return parse_array();
        if (c == '"') return JsonValue(parse_string());
        if (c == 't') return parse_literal("true", JsonValue(true));
        if (c == 'f') return parse_literal("false", JsonValue(false));
        if (c == 'n') return parse_literal("null", JsonValue(nullptr));
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) return parse_number();
        throw std::runtime_error(std::string("unexpected JSON token: ") + c);
    }

    JsonValue parse_literal(const char* lit, JsonValue val) {
        for (const char* p = lit; *p != '\0'; ++p) {
            if (advance() != *p) throw std::runtime_error(std::string("invalid literal, expected ") + lit);
        }
        return val;
    }

    static void append_utf8(std::string& out, uint32_t cp) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    uint32_t parse_hex4() {
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) {
            char c = advance();
            v <<= 4;
            if (c >= '0' && c <= '9')
                v |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f')
                v |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                v |= static_cast<uint32_t>(c - 'A' + 10);
            else
                throw std::runtime_error("invalid unicode escape in JSON string");
        }
        return v;
    }

    std::string parse_string() {
        if (advance() != '"') throw std::runtime_error("expected '\"'");
        std::string out;
        while (true) {
            char c = advance();
            if (c == '"') break;
            if (static_cast<unsigned char>(c) < 0x20) {
                throw std::runtime_error("unescaped control character in JSON string");
            }
            if (c == '\\') {
                char esc = advance();
                switch (esc) {
                case '"':
                    out.push_back('"');
                    break;
                case '\\':
                    out.push_back('\\');
                    break;
                case '/':
                    out.push_back('/');
                    break;
                case 'b':
                    out.push_back('\b');
                    break;
                case 'f':
                    out.push_back('\f');
                    break;
                case 'n':
                    out.push_back('\n');
                    break;
                case 'r':
                    out.push_back('\r');
                    break;
                case 't':
                    out.push_back('\t');
                    break;
                case 'u': {
                    uint32_t cp = parse_hex4();
                    if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 1 < s_.size() && s_[pos_] == '\\' &&
                        s_[pos_ + 1] == 'u') {
                        size_t saved_pos = pos_;
                        pos_ += 2;
                        uint32_t low = parse_hex4();
                        if (low >= 0xDC00 && low <= 0xDFFF) {
                            cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                        } else {
                            pos_ = saved_pos;
                        }
                    }
                    append_utf8(out, cp);
                    break;
                }
                default:
                    throw std::runtime_error("invalid escape in JSON string");
                }
            } else {
                out.push_back(c);
            }
        }
        return out;
    }

    JsonValue parse_number() {
        size_t start = pos_;
        if (s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
            throw std::runtime_error("invalid JSON number");
        }
        if (s_[pos_] == '0')
            ++pos_;
        else
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_])))
                ++pos_;
        bool is_float = false;
        if (pos_ < s_.size() && s_[pos_] == '.') {
            is_float = true;
            ++pos_;
            if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
                throw std::runtime_error("invalid JSON decimal");
            }
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_])))
                ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            is_float = true;
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
                throw std::runtime_error("invalid JSON exponent");
            }
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_])))
                ++pos_;
        }
        std::string token = s_.substr(start, pos_ - start);
        if (!is_float) {
            int64_t iv = 0;
            auto [ptr, ec] = std::from_chars(token.data(), token.data() + token.size(), iv);
            if (ec == std::errc{} && ptr == token.data() + token.size()) return JsonValue(iv);
            if (ec != std::errc::result_out_of_range) throw std::runtime_error("failed to parse JSON integer");
        }
        return JsonValue(parse_double_classic(token));
    }

    JsonValue parse_array() {
        advance();
        JsonArray arr;
        skip_ws();
        if (peek() == ']') {
            advance();
            return JsonValue(std::move(arr));
        }
        while (true) {
            arr.push_back(parse_value());
            skip_ws();
            char c = advance();
            if (c == ']') break;
            if (c != ',') throw std::runtime_error("expected ',' or ']' in JSON array");
        }
        return JsonValue(std::move(arr));
    }

    JsonValue parse_object() {
        advance();
        JsonObject obj;
        skip_ws();
        if (peek() == '}') {
            advance();
            return JsonValue(std::move(obj));
        }
        while (true) {
            skip_ws();
            std::string key = parse_string();
            skip_ws();
            if (advance() != ':') throw std::runtime_error("expected ':' in JSON object");
            JsonValue val = parse_value();
            if (!obj.emplace(std::move(key), std::move(val)).second) {
                throw std::runtime_error("duplicate key in JSON object");
            }
            skip_ws();
            char c = advance();
            if (c == '}') break;
            if (c != ',') throw std::runtime_error("expected ',' or '}' in JSON object");
        }
        return JsonValue(std::move(obj));
    }
};

void escape_string(std::ostringstream& os, const std::string& str) {
    os << '"';
    for (unsigned char c : str) {
        switch (c) {
        case '"':
            os << "\\\"";
            break;
        case '\\':
            os << "\\\\";
            break;
        case '\b':
            os << "\\b";
            break;
        case '\f':
            os << "\\f";
            break;
        case '\n':
            os << "\\n";
            break;
        case '\r':
            os << "\\r";
            break;
        case '\t':
            os << "\\t";
            break;
        default:
            if (c < 0x20) {
                char buf[7];
                std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                os << buf;
            } else {
                os << static_cast<char>(c);
            }
            break;
        }
    }
    os << '"';
}

void dump_int(std::ostringstream& os, int64_t iv) {
    std::array<char, 32> buf{};
    auto [ptr, ec] = std::to_chars(buf.data(), buf.data() + buf.size(), iv);
    if (ec != std::errc{}) throw std::runtime_error("failed to serialize JSON integer");
    os.write(buf.data(), static_cast<std::streamsize>(ptr - buf.data()));
}

void dump_double(std::ostringstream& os, double dv) {
    if (!std::isfinite(dv)) {
        os << "null";
        return;
    }
    std::array<char, 64> buf{};
    auto [ptr, ec] = std::to_chars(buf.data(), buf.data() + buf.size(), dv);
    if (ec != std::errc{}) {
        os << "null";
        return;
    }
    std::string_view sv(buf.data(), static_cast<size_t>(ptr - buf.data()));
    os << sv;
    if (sv.find('.') == std::string_view::npos && sv.find('e') == std::string_view::npos &&
        sv.find('E') == std::string_view::npos) {
        os << ".0";
    }
}

void dump_impl(std::ostringstream& os, const JsonValue& v) {
    if (v.is_null())
        os << "null";
    else if (v.is_bool())
        os << (v.as_bool() ? "true" : "false");
    else if (v.is_int())
        dump_int(os, v.as_int());
    else if (v.is_double()) {
        dump_double(os, std::get<double>(v.data));
    } else if (v.is_string())
        escape_string(os, v.as_string());
    else if (v.is_array()) {
        const auto& arr = v.as_array();
        os << '[';
        for (size_t i = 0; i < arr.size(); ++i) {
            if (i > 0) os << ',';
            dump_impl(os, arr[i]);
        }
        os << ']';
    } else if (v.is_object()) {
        const auto& obj = v.as_object();
        os << '{';
        bool first = true;
        for (const auto& [k, val] : obj) {
            if (!first) os << ',';
            first = false;
            escape_string(os, k);
            os << ':';
            dump_impl(os, val);
        }
        os << '}';
    }
}

}

const std::string& JsonValue::as_string() const {
    if (!is_string()) throw std::runtime_error("JSON value is not a string");
    return std::get<std::string>(data);
}

int64_t JsonValue::as_int() const {
    if (is_int()) return std::get<int64_t>(data);
    if (is_double()) {
        double dv = std::get<double>(data);
        constexpr double kMinI64 = -9223372036854775808.0;
        constexpr double kMaxI64Excl = 9223372036854775808.0;
        if (!std::isfinite(dv) || dv < kMinI64 || dv >= kMaxI64Excl) {
            throw std::runtime_error("JSON number out of int64 range");
        }
        return static_cast<int64_t>(dv);
    }
    throw std::runtime_error("JSON value is not an integer");
}

bool JsonValue::as_bool() const {
    if (!is_bool()) throw std::runtime_error("JSON value is not a bool");
    return std::get<bool>(data);
}

const JsonArray& JsonValue::as_array() const {
    if (!is_array()) throw std::runtime_error("JSON value is not an array");
    return std::get<JsonArray>(data);
}

const JsonObject& JsonValue::as_object() const {
    if (!is_object()) throw std::runtime_error("JSON value is not an object");
    return std::get<JsonObject>(data);
}

const JsonValue* JsonValue::get(const std::string& key) const {
    if (!is_object()) return nullptr;
    const auto& obj = std::get<JsonObject>(data);
    auto it = obj.find(key);
    return it == obj.end() ? nullptr : &it->second;
}

std::string JsonValue::get_string(const std::string& key, const TextFallback& fallback) const {
    const JsonValue* v = get(key);
    if (v && v->is_string()) return v->as_string();
    return fallback.value;
}

bool JsonValue::get_bool(const std::string& key, bool fallback) const {
    const JsonValue* v = get(key);
    if (v && v->is_bool()) return v->as_bool();
    return fallback;
}

int64_t JsonValue::get_int(const std::string& key, int64_t fallback) const {
    const JsonValue* v = get(key);
    if (v && v->is_int()) return v->as_int();
    if (v && v->is_double()) {
        double dv = std::get<double>(v->data);
        constexpr double kMinI64 = -9223372036854775808.0;
        constexpr double kMaxI64Excl = 9223372036854775808.0;
        if (std::isfinite(dv) && dv >= kMinI64 && dv < kMaxI64Excl) {
            return static_cast<int64_t>(dv);
        }
    }
    return fallback;
}

std::vector<std::string> JsonValue::get_string_array(const std::string& key) const {
    std::vector<std::string> out;
    const JsonValue* v = get(key);
    if (!v || !v->is_array()) return out;
    for (const auto& item : v->as_array()) {
        if (item.is_string()) out.push_back(item.as_string());
    }
    return out;
}

std::string JsonValue::dump() const {
    std::ostringstream os;
    dump_impl(os, *this);
    return os.str();
}

JsonValue JsonValue::parse(const std::string& input) {
    Parser p(input);
    return p.parse_root();
}

}
