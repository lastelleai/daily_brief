#pragma once

#include "diagnostic.hpp"

#include <string>
#include <vector>

namespace lastelle {

struct StaticAnalysisOptions {
    std::string clang_bin;
    std::string clang_tidy_bin;
    std::string sdk_path;
    bool include_tests = true;
};

std::string canonical_clang_tidy_checks();

std::vector<Diagnostic> analyze_repo_static(const std::string& repo_root, const StaticAnalysisOptions& opts = {});

}
