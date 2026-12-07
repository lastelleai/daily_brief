#include "comment_gate.hpp"
#include "source_lexer.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <sstream>

namespace lastelle {

namespace {

enum class LangKind : uint8_t {
    None,
    CppLike,
    CStyle,
    Python,
    HashLine,
};

std::string lower_ext(const std::string& path) {
    std::string ext = std::filesystem::path(path).extension().string();
    for (char& c : ext)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return ext;
}

LangKind classify_path(const std::string& path) {
    std::string ext = lower_ext(path);
    if (ext == ".c" || ext == ".cc" || ext == ".cpp" || ext == ".cxx" || ext == ".h" || ext == ".hh" || ext == ".hpp" ||
        ext == ".hxx" || ext == ".inl" || ext == ".ipp" || ext == ".tpp") {
        return LangKind::CppLike;
    }
    if (ext.empty() && (path.rfind("src/", 0) == 0 || path.find("/src/") != std::string::npos)) {
        return LangKind::CppLike;
    }
    if (ext == ".js" || ext == ".jsx" || ext == ".ts" || ext == ".tsx" || ext == ".mjs" || ext == ".cjs" ||
        ext == ".go" || ext == ".rs" || ext == ".java" || ext == ".kt" || ext == ".swift" || ext == ".css" ||
        ext == ".scss") {
        return LangKind::CStyle;
    }
    if (ext == ".py" || ext == ".pyi") return LangKind::Python;
    if (ext == ".sh" || ext == ".bash" || ext == ".zsh" || ext == ".yaml" || ext == ".yml" || ext == ".toml") {
        return LangKind::HashLine;
    }
    return LangKind::None;
}

void advance_pos(int& line, char c, int& col) {
    if (c == '\n') {
        ++line;
        col = 1;
    } else {
        ++col;
    }
}

std::string snippet_of(const std::string& s) {
    std::string out;
    out.reserve(std::min<size_t>(s.size(), 64));
    for (char c : s) {
        out.push_back((c == '\n' || c == '\r') ? ' ' : c);
        if (out.size() >= 64) break;
    }
    return out;
}

bool is_horiz_ws(char c) {
    return c == ' ' || c == '\t' || c == '\v' || c == '\f';
}

bool is_ident_char_ascii(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

size_t skip_line_splices(const std::string& src, size_t idx) {
    const size_t n = src.size();
    while (idx < n && src[idx] == '\\') {
        if (idx + 1 < n && src[idx + 1] == '\n') {
            idx += 2;
        } else if (idx + 2 < n && src[idx + 1] == '\r' && src[idx + 2] == '\n') {
            idx += 3;
        } else {
            break;
        }
    }
    return idx;
}

bool is_valid_raw_string_prefix(const std::string& src, size_t r_pos) {
    return is_valid_cpp_raw_string_prefix(src, r_pos);
}

class PreprocConstEval {
  public:
    explicit PreprocConstEval(const std::string& s) : s_(s) {}

    bool eval_zero() {
        int64_t val = 0;
        if (!parse_logic(val)) return false;
        skip_ws();
        return pos_ == s_.size() && val == 0;
    }

  private:
    const std::string& s_;
    size_t pos_ = 0;
    int depth_ = 0;

    void skip_ws() {
        while (pos_ < s_.size() && (is_horiz_ws(s_[pos_]) || s_[pos_] == '\r'))
            ++pos_;
    }

    bool parse_logic(int64_t& out) {
        if (!parse_add(out)) return false;
        while (true) {
            skip_ws();
            if (pos_ + 1 < s_.size() &&
                ((s_[pos_] == '&' && s_[pos_ + 1] == '&') || (s_[pos_] == '|' && s_[pos_ + 1] == '|') ||
                 ((s_[pos_] == '=' || s_[pos_] == '!') && s_[pos_ + 1] == '='))) {
                char op = s_[pos_];
                pos_ += 2;
                int64_t rhs = 0;
                if (!parse_add(rhs)) return false;
                if (op == '&')
                    out = (out != 0 && rhs != 0) ? 1 : 0;
                else if (op == '|')
                    out = (out != 0 || rhs != 0) ? 1 : 0;
                else if (op == '=')
                    out = (out == rhs) ? 1 : 0;
                else
                    out = (out != rhs) ? 1 : 0;
            } else {
                break;
            }
        }
        return true;
    }

    bool parse_add(int64_t& out) {
        if (!parse_mul(out)) return false;
        while (true) {
            skip_ws();
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) {
                char op = s_[pos_++];
                int64_t rhs = 0;
                if (!parse_mul(rhs)) return false;
                uint64_t ua = static_cast<uint64_t>(out);
                uint64_t ub = static_cast<uint64_t>(rhs);
                if (op == '+')
                    out = static_cast<int64_t>(ua + ub);
                else
                    out = static_cast<int64_t>(ua - ub);
            } else {
                break;
            }
        }
        return true;
    }

    bool parse_mul(int64_t& out) {
        if (!parse_unary(out)) return false;
        while (true) {
            skip_ws();
            if (pos_ < s_.size() && s_[pos_] == '*') {
                ++pos_;
                int64_t rhs = 0;
                if (!parse_unary(rhs)) return false;
                uint64_t ua = static_cast<uint64_t>(out);
                uint64_t ub = static_cast<uint64_t>(rhs);
                out = static_cast<int64_t>(ua * ub);
            } else {
                break;
            }
        }
        return true;
    }

    bool parse_unary(int64_t& out) {
        skip_ws();
        if (depth_ >= 32 || pos_ >= s_.size()) return false;
        char c = s_[pos_];
        if (c == '!' || c == '+' || c == '-' || c == '~') {
            ++pos_;
            ++depth_;
            int64_t sub = 0;
            bool ok = parse_unary(sub);
            --depth_;
            if (!ok) return false;
            if (c == '!')
                out = (sub == 0) ? 1 : 0;
            else if (c == '+')
                out = sub;
            else if (c == '-')
                out = static_cast<int64_t>(0ULL - static_cast<uint64_t>(sub));
            else
                out = static_cast<int64_t>(~static_cast<uint64_t>(sub));
            return true;
        }
        return parse_primary(out);
    }

    bool parse_primary(int64_t& out) {
        skip_ws();
        if (depth_ >= 32 || pos_ >= s_.size()) return false;
        if (s_[pos_] == '(') {
            ++pos_;
            ++depth_;
            bool ok = parse_logic(out);
            --depth_;
            skip_ws();
            if (!ok || pos_ >= s_.size() || s_[pos_] != ')') return false;
            ++pos_;
            return true;
        }
        if (s_.compare(pos_, 4, "true") == 0 && (pos_ + 4 >= s_.size() || !is_ident_char_ascii(s_[pos_ + 4]))) {
            pos_ += 4;
            out = 1;
            return true;
        }
        if (s_.compare(pos_, 5, "false") == 0 && (pos_ + 5 >= s_.size() || !is_ident_char_ascii(s_[pos_ + 5]))) {
            pos_ += 5;
            out = 0;
            return true;
        }
        if (std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
            uint64_t acc = 0;
            uint64_t base = 10;
            if (s_[pos_] == '0' && pos_ + 1 < s_.size()) {
                char n1 = s_[pos_ + 1];
                if (n1 == 'x' || n1 == 'X') {
                    base = 16;
                    pos_ += 2;
                } else if (n1 == 'b' || n1 == 'B') {
                    base = 2;
                    pos_ += 2;
                }
            }
            bool saw_digit = false;
            while (pos_ < s_.size()) {
                char dc = s_[pos_];
                if (dc == '\'') {
                    ++pos_;
                    continue;
                }
                int dval = -1;
                if (dc >= '0' && dc <= '9')
                    dval = dc - '0';
                else if (dc >= 'a' && dc <= 'f')
                    dval = 10 + (dc - 'a');
                else if (dc >= 'A' && dc <= 'F')
                    dval = 10 + (dc - 'A');
                if (dval < 0 || static_cast<uint64_t>(dval) >= base) break;
                saw_digit = true;
                acc = acc * base + static_cast<uint64_t>(dval);
                ++pos_;
            }
            if (!saw_digit) return false;
            while (pos_ < s_.size() && (s_[pos_] == 'u' || s_[pos_] == 'U' || s_[pos_] == 'l' || s_[pos_] == 'L'))
                ++pos_;
            if (pos_ < s_.size() && is_ident_char_ascii(s_[pos_])) return false;
            out = static_cast<int64_t>(acc);
            return true;
        }
        return false;
    }
};

bool is_zero_cond_expr(const std::string& expr) {
    PreprocConstEval ev(expr);
    return ev.eval_zero();
}

bool match_if_zero_directive(const std::string& line_str) {
    size_t i = 0;
    while (i < line_str.size() && is_horiz_ws(line_str[i]))
        ++i;
    if (i >= line_str.size()) return false;
    if (line_str[i] == '#') {
        ++i;
    } else if (line_str.compare(i, 2, "%:") == 0) {
        i += 2;
    } else {
        return false;
    }
    while (i < line_str.size() && is_horiz_ws(line_str[i]))
        ++i;
    if (line_str.compare(i, 2, "if") == 0) {
        i += 2;
    } else if (line_str.compare(i, 4, "elif") == 0) {
        i += 4;
    } else {
        return false;
    }
    if (i >= line_str.size() || (!is_horiz_ws(line_str[i]) && line_str[i] != '(' && line_str[i] != '!' &&
                                 line_str[i] != '+' && line_str[i] != '-' && line_str[i] != '~')) {
        return false;
    }
    return is_zero_cond_expr(line_str.substr(i));
}

std::string read_spliced_logical_line(const std::string& src, size_t start) {
    std::string out;
    size_t pos = start;
    const size_t n = src.size();
    while (pos < n) {
        size_t eol = src.find('\n', pos);
        size_t line_end = (eol == std::string::npos) ? n : eol;
        std::string seg = src.substr(pos, line_end - pos);
        if (!seg.empty() && seg.back() == '\r') seg.pop_back();
        if (!seg.empty() && seg.back() == '\\' && eol != std::string::npos) {
            seg.pop_back();
            out += seg;
            pos = eol + 1;
            continue;
        }
        out += seg;
        break;
    }
    return out;
}

size_t advance_cpp_number_end(const std::string& src, size_t start) {
    return advance_cpp_number_literal_end(src, start);
}

std::vector<Diagnostic> scan_c_like(const std::string& src, const std::string& path, bool cpp_mode) {
    std::vector<Diagnostic> out;
    const size_t n = src.size();
    size_t i = 0;
    int line = 1;
    int col = 1;
    char quote = '\0';
    bool in_line = false;
    bool in_block = false;

    while (i < n) {
        char ch = src[i];
        char nxt = (i + 1 < n) ? src[i + 1] : '\0';

        if (in_line) {
            if (ch == '\n') {
                in_line = false;
                ++line;
                col = 1;
            } else {
                ++col;
            }
            ++i;
            continue;
        }

        if (in_block) {
            if (ch == '*' && nxt == '/') {
                in_block = false;
                i += 2;
                col += 2;
                continue;
            }
            if (cpp_mode && ch == '*' && nxt == '\\') {
                size_t after = skip_line_splices(src, i + 1);
                if (after < n && src[after] == '/') {
                    in_block = false;
                    while (i <= after) {
                        advance_pos(line, src[i], col);
                        ++i;
                    }
                    continue;
                }
            }
            advance_pos(line, ch, col);
            ++i;
            continue;
        }

        if (quote != '\0') {
            if (ch == '\\' && i + 1 < n) {
                ++i;
                ++col;
                advance_pos(line, src[i], col);
                ++i;
                continue;
            }
            if (ch == quote) quote = '\0';
            advance_pos(line, ch, col);
            ++i;
            continue;
        }

        if (cpp_mode && (std::isdigit(static_cast<unsigned char>(ch)) ||
                         (ch == '.' && std::isdigit(static_cast<unsigned char>(nxt))))) {
            bool prev_ident = (i > 0 && is_ident_char_ascii(src[i - 1]));
            if (!prev_ident) {
                size_t num_end = advance_cpp_number_end(src, i);
                while (i < num_end) {
                    advance_pos(line, src[i], col);
                    ++i;
                }
                continue;
            }
        }

        if (cpp_mode && ch == 'R' && nxt == '"' && is_valid_raw_string_prefix(src, i)) {
            size_t delim_start = i + 2;
            size_t paren = src.find('(', delim_start);
            if (paren != std::string::npos && paren - delim_start <= 16) {
                std::string delim = src.substr(delim_start, paren - delim_start);
                bool valid_delim = true;
                for (char dc : delim) {
                    if (dc == ' ' || dc == ')' || dc == '\\' || dc == '\n' || dc == '\t') {
                        valid_delim = false;
                        break;
                    }
                }
                if (valid_delim) {
                    std::string closing = ")" + delim + "\"";
                    size_t end_pos = src.find(closing, paren + 1);
                    size_t skip_to = (end_pos == std::string::npos) ? n : (end_pos + closing.size());
                    while (i < skip_to) {
                        advance_pos(line, src[i], col);
                        ++i;
                    }
                    continue;
                }
            }
        }

        if (ch == '"' || ch == '\'' || (!cpp_mode && ch == '`')) {
            quote = ch;
            advance_pos(line, ch, col);
            ++i;
            continue;
        }

        if (cpp_mode && col == 1) {
            std::string cur_line = read_spliced_logical_line(src, i);
            if (match_if_zero_directive(cur_line)) {
                out.push_back({"GOV-008", path, line, 1, "Forbidden dead-code block (#if 0): " + snippet_of(cur_line),
                               "Delete dead code instead of hiding it behind #if 0."});
            }
        }

        if (ch == '/' && nxt == '/') {
            size_t eol = src.find('\n', i);
            if (eol == std::string::npos) eol = n;
            out.push_back({"GOV-008", path, line, col, "Forbidden line comment: " + snippet_of(src.substr(i, eol - i)),
                           "Remove the comment and express intent via types, naming, or executable tests."});
            in_line = true;
            i += 2;
            col += 2;
            continue;
        }

        if (ch == '/' && nxt == '*') {
            size_t end_blk = src.find("*/", i + 2);
            size_t end_snip = (end_blk == std::string::npos) ? n : (end_blk + 2);
            out.push_back({"GOV-008", path, line, col,
                           "Forbidden block comment: " + snippet_of(src.substr(i, end_snip - i)),
                           "Remove the block comment and express invariants in code or tests."});
            in_block = true;
            i += 2;
            col += 2;
            continue;
        }

        if (cpp_mode && ch == '/' && nxt == '\\') {
            size_t after = skip_line_splices(src, i + 1);
            if (after < n && (src[after] == '/' || src[after] == '*')) {
                bool is_blk = (src[after] == '*');
                out.push_back(
                    {"GOV-008", path, line, col,
                     is_blk ? "Forbidden line-spliced block comment." : "Forbidden line-spliced line comment.",
                     "Remove the obfuscated comment and express intent in code or tests."});
                if (is_blk)
                    in_block = true;
                else
                    in_line = true;
                while (i <= after) {
                    advance_pos(line, src[i], col);
                    ++i;
                }
                continue;
            }
        }

        advance_pos(line, ch, col);
        ++i;
    }

    return out;
}

std::vector<Diagnostic> scan_python(const std::string& src, const std::string& path) {
    std::vector<Diagnostic> out;
    const size_t n = src.size();
    size_t i = 0;
    int line = 1;
    int col = 1;
    char quote = '\0';
    bool triple = false;
    bool in_comment = false;

    while (i < n) {
        char ch = src[i];
        if (in_comment) {
            if (ch == '\n') {
                in_comment = false;
                ++line;
                col = 1;
            } else {
                ++col;
            }
            ++i;
            continue;
        }

        if (quote != '\0') {
            if (ch == '\\' && i + 1 < n) {
                ++i;
                ++col;
                advance_pos(line, src[i], col);
                ++i;
                continue;
            }
            if (triple) {
                if (i + 2 < n && src[i] == quote && src[i + 1] == quote && src[i + 2] == quote) {
                    quote = '\0';
                    triple = false;
                    i += 3;
                    col += 3;
                    continue;
                }
            } else if (ch == quote || ch == '\n') {
                quote = '\0';
            }
            advance_pos(line, ch, col);
            ++i;
            continue;
        }

        if (ch == '"' || ch == '\'') {
            if (i + 2 < n && src[i + 1] == ch && src[i + 2] == ch) {
                quote = ch;
                triple = true;
                i += 3;
                col += 3;
                continue;
            }
            quote = ch;
            triple = false;
            advance_pos(line, ch, col);
            ++i;
            continue;
        }

        if (ch == '#') {
            bool is_shebang = (line == 1 && col == 1 && i + 1 < n && src[i + 1] == '!');
            if (!is_shebang) {
                size_t eol = src.find('\n', i);
                if (eol == std::string::npos) eol = n;
                out.push_back({"GOV-008", path, line, col, "Forbidden comment: " + snippet_of(src.substr(i, eol - i)),
                               "Remove the comment and encode behavior in types or tests."});
            }
            in_comment = true;
            ++i;
            ++col;
            continue;
        }

        advance_pos(line, ch, col);
        ++i;
    }
    return out;
}

std::vector<Diagnostic> scan_hash_lines(const std::string& src, const std::filesystem::path& path_arg) {
    std::string path = path_arg.string();
    std::string ext = lower_ext(path);
    bool is_data_config = (ext == ".yaml" || ext == ".yml" || ext == ".toml");
    std::vector<Diagnostic> out;
    std::istringstream iss(src);
    std::string line_str;
    int line_no = 0;

    while (std::getline(iss, line_str)) {
        ++line_no;
        char quote = '\0';
        for (size_t i = 0; i < line_str.size(); ++i) {
            char ch = line_str[i];
            if (quote != '\0') {
                if (quote == '"' && ch == '\\' && i + 1 < line_str.size()) {
                    ++i;
                    continue;
                }
                if (ch == quote) quote = '\0';
                continue;
            }
            if (ch == '"' || ch == '\'') {
                if (!is_data_config || i == 0 || std::isspace(static_cast<unsigned char>(line_str[i - 1])) != 0 ||
                    line_str[i - 1] == ':' || line_str[i - 1] == '[' || line_str[i - 1] == '{' ||
                    line_str[i - 1] == ',' || line_str[i - 1] == '=') {
                    quote = ch;
                    continue;
                }
            }
            if (ch == '#') {
                if (line_no == 1 && i == 0 && line_str.size() > 1 && line_str[1] == '!') break;
                if (i == 0 || std::isspace(static_cast<unsigned char>(line_str[i - 1])) != 0) {
                    out.push_back({"GOV-008", path, line_no, static_cast<int>(i + 1),
                                   "Forbidden comment: " + snippet_of(line_str.substr(i)), "Remove the comment."});
                    break;
                }
            }
        }
    }
    return out;
}

}

std::vector<Diagnostic> check_comments_in_text(const std::string& source, const std::string& path) {
    switch (classify_path(path)) {
    case LangKind::CppLike:
        return scan_c_like(source, path, true);
    case LangKind::CStyle:
        return scan_c_like(source, path, false);
    case LangKind::Python:
        return scan_python(source, path);
    case LangKind::HashLine:
        return scan_hash_lines(source, path);
    case LangKind::None:
        return {};
    }
    return {};
}

}
