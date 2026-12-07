#pragma once

#include "diagnostic.hpp"

#include <string>
#include <vector>

namespace lastelle {

struct FormatGateOptions {
    std::string clang_format_bin;
    bool include_tests = true;
};

std::string canonical_clang_format_style();

std::vector<Diagnostic> check_repo_formatting(const std::string& repo_root, const FormatGateOptions& opts = {});

}
