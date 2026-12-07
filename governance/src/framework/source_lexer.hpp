#pragma once

#include <cctype>
#include <cstddef>
#include <filesystem>
#include <string>

namespace lastelle {

inline bool is_cpp_ident_char(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

inline bool is_cpp_source_or_header_path(const std::string& path) {
    std::string ext = std::filesystem::path(path).extension().string();
    for (char& c : ext) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    if (ext == ".c" || ext == ".cc" || ext == ".cpp" || ext == ".cxx" || ext == ".h" || ext == ".hh" || ext == ".hpp" ||
        ext == ".hxx" || ext == ".inl" || ext == ".ipp" || ext == ".tpp") {
        return true;
    }
    if (ext.empty()) {
        std::string norm = path;
        for (char& c : norm) {
            if (c == '\\') c = '/';
        }
        return norm.rfind("src/", 0) == 0 || norm.find("/src/") != std::string::npos;
    }
    return false;
}

inline bool is_valid_cpp_raw_string_prefix(const std::string& src, size_t r_pos) {
    if (r_pos == 0) return true;
    char p1 = src[r_pos - 1];
    if (!is_cpp_ident_char(p1)) return true;
    if (p1 == 'u' || p1 == 'U' || p1 == 'L') {
        return r_pos < 2 || !is_cpp_ident_char(src[r_pos - 2]);
    }
    if (p1 == '8' && r_pos >= 2 && src[r_pos - 2] == 'u') {
        return r_pos < 3 || !is_cpp_ident_char(src[r_pos - 3]);
    }
    return false;
}

inline size_t advance_cpp_number_literal_end(const std::string& src, size_t start) {
    const size_t n = src.size();
    size_t j = start;
    while (j < n) {
        char c = src[j];
        if (std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_' || c == '.') {
            if ((c == 'e' || c == 'E' || c == 'p' || c == 'P') && j + 1 < n &&
                (src[j + 1] == '+' || src[j + 1] == '-')) {
                j += 2;
                continue;
            }
            ++j;
            continue;
        }
        if (c == '\'' && j + 1 < n && std::isalnum(static_cast<unsigned char>(src[j + 1])) != 0) {
            j += 2;
            continue;
        }
        break;
    }
    return j;
}

inline bool is_member_access_prefix(const std::string& text, size_t pos) {
    size_t b = pos;
    while (b > 0 && (text[b - 1] == ' ' || text[b - 1] == '\t' || text[b - 1] == '\r' || text[b - 1] == '\n' ||
                     text[b - 1] == '\v' || text[b - 1] == '\f')) {
        --b;
    }
    if (b == 0) return false;
    if (text[b - 1] == '.') return true;
    if (b >= 2 && text[b - 2] == '-' && text[b - 1] == '>') return true;
    return false;
}

inline std::string strip_source_strings_preserve_lines(const std::string& src, bool cpp_mode) {
    std::string out;
    out.reserve(src.size());
    const size_t n = src.size();
    char quote = '\0';
    for (size_t i = 0; i < n; ++i) {
        char c = src[i];
        char nxt = (i + 1 < n) ? src[i + 1] : '\0';
        if (quote != '\0') {
            if (c == '\\' && i + 1 < n) {
                out.push_back(' ');
                ++i;
                out.push_back(src[i] == '\n' ? '\n' : ' ');
                continue;
            }
            if (c == quote || ((cpp_mode || quote == '\'') && c == '\n')) {
                quote = '\0';
                out.push_back(c == '\n' ? '\n' : ' ');
                continue;
            }
            out.push_back(c == '\n' ? '\n' : ' ');
            continue;
        }
        if (cpp_mode && (std::isdigit(static_cast<unsigned char>(c)) != 0 ||
                         (c == '.' && std::isdigit(static_cast<unsigned char>(nxt)) != 0))) {
            if (i == 0 || !is_cpp_ident_char(src[i - 1])) {
                size_t num_end = advance_cpp_number_literal_end(src, i);
                while (i < num_end) {
                    out.push_back(src[i]);
                    ++i;
                }
                --i;
                continue;
            }
        }
        if (cpp_mode && c == 'R' && nxt == '"' && is_valid_cpp_raw_string_prefix(src, i)) {
            size_t delim_start = i + 2;
            size_t paren = src.find('(', delim_start);
            if (paren != std::string::npos && paren - delim_start <= 16) {
                std::string delim = src.substr(delim_start, paren - delim_start);
                bool valid_delim = true;
                for (char dc : delim) {
                    if (dc == ' ' || dc == ')' || dc == '\\' || dc == '\n' || dc == '\r' || dc == '\t' || dc == '\v' ||
                        dc == '\f') {
                        valid_delim = false;
                        break;
                    }
                }
                if (valid_delim) {
                    std::string closing = ")" + delim + "\"";
                    size_t end_pos = src.find(closing, paren + 1);
                    size_t skip_to = (end_pos == std::string::npos) ? n : (end_pos + closing.size());
                    while (i < skip_to) {
                        out.push_back(src[i] == '\n' ? '\n' : ' ');
                        ++i;
                    }
                    --i;
                    continue;
                }
            }
        }
        if (c == '"' || c == '\'' || (!cpp_mode && c == '`')) {
            quote = c;
            out.push_back(' ');
            continue;
        }
        out.push_back(c);
    }
    return out;
}

}
