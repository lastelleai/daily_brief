#include "abstraction_gate.hpp"
#include "source_lexer.hpp"

#include <cctype>
#include <filesystem>
#include <sstream>

namespace lastelle {

namespace {

bool is_code_file(const std::string& path) {
    std::string ext = std::filesystem::path(path).extension().string();
    for (char& c : ext)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return ext == ".c" || ext == ".cc" || ext == ".cpp" || ext == ".cxx" || ext == ".h" || ext == ".hh" ||
           ext == ".hpp" || ext == ".hxx" || ext == ".inl" || ext == ".ipp" || ext == ".tpp" || ext == ".ts" ||
           ext == ".tsx" || ext == ".js" || ext == ".jsx";
}

bool is_horiz_ws(char c) {
    return c == ' ' || c == '\t' || c == '\v' || c == '\f';
}

bool is_any_ws(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

bool is_ident_char(char c) {
    return is_cpp_ident_char(c);
}

std::string strip_string_literals_preserve_lines(const std::string& src, bool cpp_mode) {
    return strip_source_strings_preserve_lines(src, cpp_mode);
}

int count_word_occurrences(const std::string& line, const std::string& word) {
    int count = 0;
    size_t pos = line.find(word);
    while (pos != std::string::npos) {
        bool left_ok = (pos == 0) || !is_ident_char(line[pos - 1]);
        size_t end_pos = pos + word.size();
        bool right_ok = (end_pos >= line.size()) || !is_ident_char(line[end_pos]);
        if (left_ok && right_ok) ++count;
        pos = line.find(word, pos + 1);
    }
    return count;
}

bool is_include_line(const std::string& line) {
    size_t i = 0;
    while (i < line.size() && is_horiz_ws(line[i]))
        ++i;
    if (i >= line.size() || line[i] != '#') return false;
    ++i;
    while (i < line.size() && is_horiz_ws(line[i]))
        ++i;
    return line.compare(i, 7, "include") == 0;
}

int count_class_inheritances_in_text(const std::string& text) {
    int count = 0;
    const size_t n = text.size();
    size_t i = 0;
    while (i < n) {
        if (!is_ident_char(text[i])) {
            ++i;
            continue;
        }
        size_t start = i;
        while (i < n && is_ident_char(text[i]))
            ++i;
        std::string word = text.substr(start, i - start);
        if (word == "enum") {
            while (i < n && is_any_ws(text[i]))
                ++i;
            if (text.compare(i, 5, "class") == 0 || text.compare(i, 6, "struct") == 0) {
                while (i < n && is_ident_char(text[i]))
                    ++i;
            }
            continue;
        }
        if (word != "class" && word != "struct") continue;
        size_t scan = i;
        while (scan < n && is_any_ws(text[scan]))
            ++scan;
        if (scan >= n || !is_ident_char(text[scan])) continue;
        while (scan < n && is_ident_char(text[scan]))
            ++scan;
        while (scan < n && is_any_ws(text[scan]))
            ++scan;
        if (scan < n && text.compare(scan, 5, "final") == 0 && (scan + 5 >= n || !is_ident_char(text[scan + 5]))) {
            scan += 5;
            while (scan < n && is_any_ws(text[scan]))
                ++scan;
        }
        if (scan < n && text[scan] == ':' && (scan + 1 >= n || text[scan + 1] != ':')) {
            size_t rhs = scan + 1;
            while (rhs < n && is_any_ws(text[rhs]))
                ++rhs;
            if (rhs < n && (is_ident_char(text[rhs]) || text[rhs] == ':')) {
                ++count;
            }
        }
    }
    return count;
}

}

std::vector<Diagnostic> check_abstractions_in_text(const std::string& source, const std::filesystem::path& path_arg,
                                                   const Policy& policy) {
    std::string path = path_arg.string();
    std::vector<Diagnostic> out;
    if (!is_code_file(path)) return out;

    bool cpp_file = is_cpp_source_or_header_path(path);
    std::string code_only = strip_string_literals_preserve_lines(source, cpp_file);
    std::istringstream iss(code_only);
    std::string line_str;
    int line_no = 0;
    int include_count = 0;
    int virtual_count = 0;
    int inheritance_count = count_class_inheritances_in_text(code_only);

    while (std::getline(iss, line_str)) {
        ++line_no;
        if (is_include_line(line_str)) ++include_count;
        virtual_count += count_word_occurrences(line_str, "virtual");

        for (const auto& pat : policy.forbidden_abstraction_patterns) {
            size_t pos = line_str.find(pat);
            if (pos != std::string::npos) {
                out.push_back(
                    {"GOV-010", path, line_no, static_cast<int>(pos + 1),
                     "Speculative abstraction wrapper pattern detected: " + pat,
                     "Replace generic factory/manager/proxy wrappers with concrete value types and direct functions."});
            }
        }
    }

    if (policy.max_includes_per_file > 0 && include_count > policy.max_includes_per_file) {
        out.push_back({"GOV-010", path, 1, 1,
                       "Excessive include fan-in (" + std::to_string(include_count) + " > " +
                           std::to_string(policy.max_includes_per_file) + ").",
                       "Split responsibilities into cohesive Dune modules with narrower framework interfaces."});
    }

    if (policy.max_virtual_declarations_per_file >= 0 && virtual_count > policy.max_virtual_declarations_per_file) {
        out.push_back({"GOV-010", path, 1, 1,
                       "Excessive virtual dispatch declarations (" + std::to_string(virtual_count) + " > " +
                           std::to_string(policy.max_virtual_declarations_per_file) + ").",
                       "Prefer concrete types, std::variant, or static polymorphism over virtual hierarchies."});
    }

    if (policy.max_inheritance_per_file >= 0 && inheritance_count > policy.max_inheritance_per_file) {
        out.push_back({"GOV-010", path, 1, 1,
                       "Excessive class inheritance declarations (" + std::to_string(inheritance_count) + " > " +
                           std::to_string(policy.max_inheritance_per_file) + ").",
                       "Prefer composition over inheritance to keep module coupling minimal."});
    }

    return out;
}

}
