#pragma once

#include "diagnostic.hpp"
#include "json.hpp"
#include "policy.hpp"

#include <string>
#include <vector>

namespace lastelle {

struct ModuleGraphReport {
    std::vector<Diagnostic> diagnostics;
    JsonValue graph_json;
};

ModuleGraphReport analyze_module_graph(const std::string& repo_root, const Policy& policy = Policy::defaults());

std::vector<Diagnostic> verify_object_symbol_isolation(const std::string& build_dir);

std::vector<Diagnostic> verify_repo_object_freshness(const std::string& repo_root, bool require_app_objs,
                                                     const std::string& build_dir);

bool repo_requires_symbol_verification(const std::string& repo_root);

}
