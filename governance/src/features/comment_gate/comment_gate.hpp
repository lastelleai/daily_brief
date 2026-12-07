#pragma once

#include "diagnostic.hpp"

#include <string>
#include <vector>

namespace lastelle {

std::vector<Diagnostic> check_comments_in_text(const std::string& source, const std::string& path);

}
