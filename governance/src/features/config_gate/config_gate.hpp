#pragma once

#include "diagnostic.hpp"

#include <string>
#include <vector>

namespace lastelle {

std::vector<Diagnostic> check_repo_configs(const std::string& repo_root);

}
