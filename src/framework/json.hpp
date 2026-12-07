#pragma once

#include <cstdint>
#include <map>
#include <stdexcept>
#include <string>
#include <variant>
#include <vector>

namespace lastelle {

struct JsonValue;
using JsonArray = std::vector<JsonValue>;
using JsonObject = std::map<std::string, JsonValue>;

struct TextFallback {
    std::string value;
};

struct JsonValue {
    using Storage = std::variant<std::nullptr_t, bool, int64_t, double, std::string, JsonArray, JsonObject>;

    Storage data;

    JsonValue() : data(nullptr) {}
    JsonValue(std::nullptr_t) : data(nullptr) {}
    JsonValue(bool v) : data(v) {}
    JsonValue(int v) : data(static_cast<int64_t>(v)) {}
    JsonValue(int64_t v) : data(v) {}
    JsonValue(double v) : data(v) {}
    JsonValue(const char* v) : data(std::string(v ? v : "")) {}
    JsonValue(std::string v) : data(std::move(v)) {}
    JsonValue(JsonArray v) : data(std::move(v)) {}
    JsonValue(JsonObject v) : data(std::move(v)) {}

    bool is_null() const { return std::holds_alternative<std::nullptr_t>(data); }
    bool is_bool() const { return std::holds_alternative<bool>(data); }
    bool is_int() const { return std::holds_alternative<int64_t>(data); }
    bool is_double() const { return std::holds_alternative<double>(data); }
    bool is_string() const { return std::holds_alternative<std::string>(data); }
    bool is_array() const { return std::holds_alternative<JsonArray>(data); }
    bool is_object() const { return std::holds_alternative<JsonObject>(data); }

    const std::string& as_string() const;
    int64_t as_int() const;
    bool as_bool() const;
    const JsonArray& as_array() const;
    const JsonObject& as_object() const;

    const JsonValue* get(const std::string& key) const;
    std::string get_string(const std::string& key, const TextFallback& fallback = {}) const;
    bool get_bool(const std::string& key, bool fallback = false) const;
    int64_t get_int(const std::string& key, int64_t fallback = 0) const;
    std::vector<std::string> get_string_array(const std::string& key) const;

    std::string dump() const;
    static JsonValue parse(const std::string& input);
};

}
