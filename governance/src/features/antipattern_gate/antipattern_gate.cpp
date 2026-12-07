#include "antipattern_gate.hpp"
#include "source_lexer.hpp"

#include <cctype>
#include <filesystem>
#include <sstream>

namespace lastelle {

namespace {

bool is_scannable_code(const std::string& path) {
    std::string ext = std::filesystem::path(path).extension().string();
    for (char& c : ext)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return ext == ".c" || ext == ".cc" || ext == ".cpp" || ext == ".cxx" || ext == ".h" || ext == ".hh" ||
           ext == ".hpp" || ext == ".hxx" || ext == ".inl" || ext == ".ipp" || ext == ".tpp" || ext == ".js" ||
           ext == ".jsx" || ext == ".ts" || ext == ".tsx" || ext == ".py" || ext == ".sh" || ext == ".rs" ||
           ext == ".go";
}

bool is_ident_char(char c) {
    return is_cpp_ident_char(c);
}

bool is_code_only_token(const std::string& tok) {
    return !tok.empty() && tok.back() == '(';
}

std::string strip_string_literals_preserve_lines(const std::string& src, bool cpp_mode) {
    return strip_source_strings_preserve_lines(src, cpp_mode);
}

bool is_any_ws(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

std::string join_line_splices(const std::string& src) {
    std::string out;
    out.reserve(src.size());
    const size_t n = src.size();
    for (size_t i = 0; i < n; ++i) {
        if (src[i] == '\\') {
            if (i + 1 < n && src[i + 1] == '\n') {
                ++i;
                continue;
            }
            if (i + 2 < n && src[i + 1] == '\r' && src[i + 2] == '\n') {
                i += 2;
                continue;
            }
        }
        out.push_back(src[i]);
    }
    return out;
}

std::string collapse_horiz_ws(const std::string& line) {
    std::string out;
    out.reserve(line.size());
    bool prev_ws = false;
    for (char c : line) {
        if (c == ' ' || c == '\t') {
            if (!prev_ws) out.push_back(' ');
            prev_ws = true;
        } else {
            out.push_back(c);
            prev_ws = false;
        }
    }
    return out;
}

struct TokenSearch {
    const std::string& line;
    const std::string& token;
    size_t start_pos = 0;
};

size_t find_antipattern_token(const TokenSearch& q) {
    if (is_code_only_token(q.token)) {
        std::string stem = q.token.substr(0, q.token.size() - 1);
        size_t pos = q.line.find(stem, q.start_pos);
        while (pos != std::string::npos) {
            size_t after = pos + stem.size();
            while (after < q.line.size() && is_any_ws(q.line[after]))
                ++after;
            if (after < q.line.size() && q.line[after] == '(') return pos;
            if (after < q.line.size() && q.line[after] == ')') {
                size_t close_cnt = 0;
                while (after < q.line.size() && (q.line[after] == ')' || is_any_ws(q.line[after]))) {
                    if (q.line[after] == ')') ++close_cnt;
                    ++after;
                }
                if (close_cnt > 0 && after < q.line.size() && q.line[after] == '(') {
                    size_t before = pos;
                    while (before > 0 && is_any_ws(q.line[before - 1]))
                        --before;
                    if (before > 0 && q.line[before - 1] == '(') return pos;
                }
            }
            pos = q.line.find(stem, pos + 1);
        }
        return std::string::npos;
    }
    return q.line.find(q.token, q.start_pos);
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

std::string control_for_token(const std::string& tok) {
    if (tok.find("LINT") != std::string::npos || tok.find("diagnostic") != std::string::npos) {
        return "GOV-012";
    }
    if (tok.find('(') != std::string::npos) {
        return "GOV-015";
    }
    return "GOV-011";
}

}

std::vector<Diagnostic> check_antipatterns_in_text(const std::string& source, const std::filesystem::path& path_arg,
                                                   const Policy& policy) {
    std::string path = path_arg.string();
    std::vector<Diagnostic> out;
    if (!is_scannable_code(path)) return out;

    std::vector<std::string> tokens = policy.forbidden_antipattern_tokens;
    std::string nolint_end = std::string("NO") + "LINTEND";
    bool has_nolint_end = false;
    for (const auto& t : tokens) {
        if (t == nolint_end) {
            has_nolint_end = true;
            break;
        }
    }
    if (!has_nolint_end) tokens.push_back(nolint_end);

    bool cpp_file = is_cpp_source_or_header_path(path);
    std::string unspliced = join_line_splices(source);
    std::string code_only_text = strip_string_literals_preserve_lines(unspliced, cpp_file);

    for (const auto& token : tokens) {
        if (!is_code_only_token(token)) continue;
        size_t pos = find_antipattern_token({code_only_text, token, 0});
        while (pos != std::string::npos) {
            bool left_ok = ((pos == 0) || !is_ident_char(code_only_text[pos - 1])) &&
                           !(cpp_file && is_member_access_prefix(code_only_text, pos));
            if (left_ok) {
                auto [line_no, col_no] = line_col_at(code_only_text, pos);
                out.push_back({control_for_token(token), path, line_no, col_no,
                               "Forbidden anti-pattern or verification bypass token: " + token,
                               "Resolve the root cause cleanly without suppression directives, shell calls, or "
                               "workaround markers."});
                break;
            }
            pos = find_antipattern_token({code_only_text, token, pos + 1});
        }
    }

    std::istringstream raw_stream(unspliced);
    std::string raw_line;
    int line_no = 0;

    while (std::getline(raw_stream, raw_line)) {
        ++line_no;
        std::string norm_raw_line = collapse_horiz_ws(raw_line);
        for (const auto& token : tokens) {
            if (is_code_only_token(token)) continue;
            size_t pos = find_antipattern_token({norm_raw_line, token, 0});
            while (pos != std::string::npos) {
                bool left_ok = (pos == 0) || !is_ident_char(norm_raw_line[pos - 1]);
                size_t end_pos = pos + token.size();
                bool right_ok = (end_pos >= norm_raw_line.size()) || !is_ident_char(norm_raw_line[end_pos]);
                if (left_ok && right_ok) {
                    out.push_back({control_for_token(token), path, line_no, static_cast<int>(pos + 1),
                                   "Forbidden anti-pattern or verification bypass token: " + token,
                                   "Resolve the root cause cleanly without suppression directives, shell calls, or "
                                   "workaround markers."});
                    break;
                }
                pos = find_antipattern_token({norm_raw_line, token, pos + 1});
            }
        }
    }

    return out;
}

}
