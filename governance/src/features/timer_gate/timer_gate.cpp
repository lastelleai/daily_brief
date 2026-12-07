#include "timer_gate.hpp"
#include "source_lexer.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <sstream>

namespace lastelle {

namespace {

bool is_scannable_file(const std::string& path) {
    std::string ext = std::filesystem::path(path).extension().string();
    for (char& c : ext)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return ext == ".c" || ext == ".cc" || ext == ".cpp" || ext == ".cxx" || ext == ".h" || ext == ".hh" ||
           ext == ".hpp" || ext == ".hxx" || ext == ".inl" || ext == ".ipp" || ext == ".tpp" || ext == ".js" ||
           ext == ".jsx" || ext == ".ts" || ext == ".tsx" || ext == ".py" || ext == ".sh" || ext == ".html" ||
           ext == ".htm";
}

bool is_ident_char(char c) {
    return is_cpp_ident_char(c);
}

std::string strip_string_literals_preserve_lines(const std::string& src, bool cpp_mode) {
    return strip_source_strings_preserve_lines(src, cpp_mode);
}

bool is_any_ws(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

struct TokenSearch {
    const std::string& text;
    const std::string& token;
    size_t start_pos = 0;
};

size_t find_timer_token(const TokenSearch& q) {
    if (!q.token.empty() && q.token.back() == '(') {
        std::string stem = q.token.substr(0, q.token.size() - 1);
        size_t pos = q.text.find(stem, q.start_pos);
        while (pos != std::string::npos) {
            size_t after = pos + stem.size();
            while (after < q.text.size() && is_any_ws(q.text[after]))
                ++after;
            if (after < q.text.size() && q.text[after] == '(') return pos;
            if (after < q.text.size() && q.text[after] == ')') {
                size_t close_cnt = 0;
                while (after < q.text.size() && (q.text[after] == ')' || is_any_ws(q.text[after]))) {
                    if (q.text[after] == ')') ++close_cnt;
                    ++after;
                }
                if (close_cnt > 0 && after < q.text.size() && q.text[after] == '(') {
                    size_t before = pos;
                    while (before > 0 && is_any_ws(q.text[before - 1]))
                        --before;
                    if (before > 0 && q.text[before - 1] == '(') return pos;
                }
            }
            pos = q.text.find(stem, pos + 1);
        }
        return std::string::npos;
    }
    return q.text.find(q.token, q.start_pos);
}

std::pair<int, int> line_col_at(const std::string& text, size_t offset) {
    int line = 1;
    int col = 1;
    for (size_t i = 0; i < offset && i < text.size(); ++i) {
        if (text[i] == '\n') {
            ++line;
            col = 1;
        } else {
            ++col;
        }
    }
    return {line, col};
}

std::string to_lower_copy(std::string s) {
    for (char& c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

}

std::vector<Diagnostic> check_timers_in_text(const std::string& source, const std::filesystem::path& path_arg,
                                             const Policy& policy) {
    std::string path = path_arg.string();
    std::vector<Diagnostic> out;
    if (!is_scannable_file(path)) return out;

    bool cpp_file = is_cpp_source_or_header_path(path);
    std::string code_only = strip_string_literals_preserve_lines(source, cpp_file);
    for (const auto& token : policy.forbidden_timer_tokens) {
        if (token.find("http-equiv") != std::string::npos) continue;
        size_t pos = find_timer_token({code_only, token, 0});
        while (pos != std::string::npos) {
            bool left_ok = ((pos == 0) || !is_ident_char(code_only[pos - 1])) &&
                           !(cpp_file && is_member_access_prefix(code_only, pos));
            if (left_ok) {
                auto [line_no, col_no] = line_col_at(code_only, pos);
                out.push_back({"GOV-007", path, line_no, col_no, "Forbidden timer workaround API: " + token,
                               "Replace timer/sleep polling with event-driven signaling or deterministic state "
                               "transitions."});
                break;
            }
            pos = find_timer_token({code_only, token, pos + 1});
        }
    }

    std::string ext_low = to_lower_copy(std::filesystem::path(path).extension().string());
    if (ext_low == ".html" || ext_low == ".htm") {
        std::string low_all = to_lower_copy(source);
        size_t meta_pos = low_all.find("<meta");
        while (meta_pos != std::string::npos) {
            size_t tag_end = low_all.find('>', meta_pos);
            std::string tag = (tag_end == std::string::npos) ? low_all.substr(meta_pos)
                                                             : low_all.substr(meta_pos, tag_end - meta_pos + 1);
            if (tag.find("http-equiv") != std::string::npos && tag.find("refresh") != std::string::npos) {
                auto [raw_line, _] = line_col_at(low_all, meta_pos);
                out.push_back(
                    {"GOV-007", path, raw_line, 1, "Forbidden HTML meta-refresh timer detected.",
                     "Remove meta refresh tags; use explicit user-triggered reload or event-driven updates."});
            }
            meta_pos = low_all.find("<meta", meta_pos + 5);
        }
    } else {
        std::istringstream raw_stream(source);
        std::string line_str;
        int raw_line = 0;
        while (std::getline(raw_stream, line_str)) {
            ++raw_line;
            std::string low = to_lower_copy(line_str);
            if (low.find("<meta") != std::string::npos && low.find("http-equiv") != std::string::npos &&
                low.find("refresh") != std::string::npos) {
                out.push_back(
                    {"GOV-007", path, raw_line, 1, "Forbidden HTML meta-refresh timer detected.",
                     "Remove meta refresh tags; use explicit user-triggered reload or event-driven updates."});
            }
        }
    }

    return out;
}

}
