#pragma once

#include "diagnostic.hpp"
#include "policy.hpp"

#include <string>
#include <vector>

namespace lastelle {

struct CommandCheckSpec {
    std::string command_line;
    std::string workspace_root;
};

std::vector<Diagnostic> check_markdown_file(const std::string& rel_path, const Policy& policy);

std::vector<Diagnostic> check_write_target(const std::string& target_path, const std::string& workspace_root,
                                           const Policy& policy);

std::vector<Diagnostic> check_command_in_workspace(const CommandCheckSpec& spec, const Policy& policy);

std::vector<Diagnostic> check_command_line(const std::string& command_line, const Policy& policy);

}
