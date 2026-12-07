#pragma once

#include "diagnostic.hpp"
#include "policy.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace lastelle {

std::vector<Diagnostic> check_abstractions_in_text(const std::string& source, const std::filesystem::path& path,
                                                   const Policy& policy);

}
