#pragma once

#include "diagnostic.hpp"
#include "policy.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace lastelle {

std::vector<Diagnostic> check_boundaries_in_text(const std::string& source, const std::filesystem::path& rel_path,
                                                 const Policy& policy);

}
