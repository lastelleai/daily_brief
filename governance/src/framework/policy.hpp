#pragma once

#include <string>
#include <vector>

namespace lastelle {

struct Policy {
    std::vector<std::string> allowed_markdown_basenames;
    std::vector<std::string> allowed_markdown_prefixes;
    std::vector<std::string> protected_path_prefixes;
    std::vector<std::string> protected_exact_files;
    std::vector<std::string> forbidden_command_patterns;
    std::vector<std::string> forbidden_timer_tokens;
    std::vector<std::string> forbidden_antipattern_tokens;
    std::vector<std::string> approved_external_headers;
    int max_includes_per_file = 16;
    int max_virtual_declarations_per_file = 2;
    int max_inheritance_per_file = 2;
    std::vector<std::string> forbidden_abstraction_patterns;

    static Policy defaults();
    static Policy load_file(const std::string& path);
};

}
