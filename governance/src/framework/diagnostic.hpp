#pragma once

#include "json.hpp"

#include <string>

namespace lastelle {

struct Diagnostic {
    std::string control_id;
    std::string path;
    int line = 0;
    int column = 0;
    std::string message;
    std::string remediation;

    std::string format() const {
        std::string out = "[" + control_id + "] " + path;
        if (line > 0) {
            out += ":" + std::to_string(line);
            if (column > 0) out += ":" + std::to_string(column);
        }
        out += ": " + message + " Fix: " + remediation;
        return out;
    }

    JsonValue to_json() const {
        JsonObject obj;
        obj["control_id"] = control_id;
        obj["path"] = path;
        obj["line"] = static_cast<int64_t>(line);
        obj["column"] = static_cast<int64_t>(column);
        obj["message"] = message;
        obj["remediation"] = remediation;
        return JsonValue(std::move(obj));
    }
};

}
