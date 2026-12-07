#include "boundary_gate.hpp"
#include "source_lexer.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <set>
#include <sstream>

namespace lastelle {

namespace {

bool is_standard_or_posix_header(const std::string& header) {
    static const std::set<std::string> kStdHeaders = {"algorithm",
                                                      "any",
                                                      "array",
                                                      "atomic",
                                                      "barrier",
                                                      "bit",
                                                      "bitset",
                                                      "cassert",
                                                      "ccomplex",
                                                      "cctype",
                                                      "cerrno",
                                                      "cfenv",
                                                      "cfloat",
                                                      "charconv",
                                                      "chrono",
                                                      "cinttypes",
                                                      "ciso646",
                                                      "climits",
                                                      "clocale",
                                                      "cmath",
                                                      "codecvt",
                                                      "compare",
                                                      "complex",
                                                      "concepts",
                                                      "condition_variable",
                                                      "coroutine",
                                                      "csetjmp",
                                                      "csignal",
                                                      "cstdalign",
                                                      "cstdarg",
                                                      "cstdbool",
                                                      "cstddef",
                                                      "cstdint",
                                                      "cstdio",
                                                      "cstdlib",
                                                      "cstring",
                                                      "ctgmath",
                                                      "ctime",
                                                      "cuchar",
                                                      "cwchar",
                                                      "cwctype",
                                                      "deque",
                                                      "exception",
                                                      "execution",
                                                      "expected",
                                                      "filesystem",
                                                      "flat_map",
                                                      "flat_set",
                                                      "format",
                                                      "forward_list",
                                                      "fstream",
                                                      "functional",
                                                      "future",
                                                      "generator",
                                                      "initializer_list",
                                                      "iomanip",
                                                      "ios",
                                                      "iosfwd",
                                                      "iostream",
                                                      "istream",
                                                      "iterator",
                                                      "latch",
                                                      "limits",
                                                      "list",
                                                      "locale",
                                                      "map",
                                                      "mdspan",
                                                      "memory",
                                                      "memory_resource",
                                                      "mutex",
                                                      "new",
                                                      "numbers",
                                                      "numeric",
                                                      "optional",
                                                      "ostream",
                                                      "print",
                                                      "queue",
                                                      "random",
                                                      "ranges",
                                                      "ratio",
                                                      "regex",
                                                      "scoped_allocator",
                                                      "semaphore",
                                                      "set",
                                                      "shared_mutex",
                                                      "source_location",
                                                      "span",
                                                      "spanstream",
                                                      "sstream",
                                                      "stack",
                                                      "stacktrace",
                                                      "stdexcept",
                                                      "stdfloat",
                                                      "stop_token",
                                                      "streambuf",
                                                      "string",
                                                      "string_view",
                                                      "strstream",
                                                      "syncstream",
                                                      "system_error",
                                                      "thread",
                                                      "tuple",
                                                      "type_traits",
                                                      "typeindex",
                                                      "typeinfo",
                                                      "unordered_map",
                                                      "unordered_set",
                                                      "utility",
                                                      "valarray",
                                                      "variant",
                                                      "vector",
                                                      "version",
                                                      "assert.h",
                                                      "complex.h",
                                                      "ctype.h",
                                                      "dirent.h",
                                                      "dlfcn.h",
                                                      "errno.h",
                                                      "fcntl.h",
                                                      "fenv.h",
                                                      "float.h",
                                                      "grp.h",
                                                      "inttypes.h",
                                                      "iso646.h",
                                                      "limits.h",
                                                      "locale.h",
                                                      "math.h",
                                                      "netdb.h",
                                                      "poll.h",
                                                      "pthread.h",
                                                      "pwd.h",
                                                      "sched.h",
                                                      "semaphore.h",
                                                      "setjmp.h",
                                                      "signal.h",
                                                      "spawn.h",
                                                      "stdalign.h",
                                                      "stdarg.h",
                                                      "stdatomic.h",
                                                      "stdbool.h",
                                                      "stddef.h",
                                                      "stdint.h",
                                                      "stdio.h",
                                                      "stdlib.h",
                                                      "stdnoreturn.h",
                                                      "string.h",
                                                      "strings.h",
                                                      "syslog.h",
                                                      "termios.h",
                                                      "tgmath.h",
                                                      "threads.h",
                                                      "time.h",
                                                      "uchar.h",
                                                      "unistd.h",
                                                      "utime.h",
                                                      "wchar.h",
                                                      "wctype.h",
                                                      "arpa/inet.h",
                                                      "netinet/in.h",
                                                      "sys/ioctl.h",
                                                      "sys/mman.h",
                                                      "sys/resource.h",
                                                      "sys/select.h",
                                                      "sys/socket.h",
                                                      "sys/stat.h",
                                                      "sys/time.h",
                                                      "sys/types.h",
                                                      "sys/uio.h",
                                                      "sys/un.h",
                                                      "sys/utsname.h",
                                                      "sys/wait.h"};
    return kStdHeaders.count(header) > 0;
}

bool is_horiz_ws(char c) {
    return c == ' ' || c == '\t' || c == '\v' || c == '\f';
}

std::string to_lower_ascii(std::string s) {
    for (char& c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string normalize_slashes(std::string p) {
    for (char& c : p) {
        if (c == '\\') c = '/';
    }
    return p;
}

std::string extract_feature_name(const std::string& rel_path) {
    const std::string marker = "src/features/";
    size_t pos = rel_path.find(marker);
    if (pos == std::string::npos) return "";
    size_t start = pos + marker.size();
    size_t slash = rel_path.find('/', start);
    if (slash == std::string::npos) return "";
    return rel_path.substr(start, slash - start);
}

bool is_framework_file(const std::string& rel_path) {
    return rel_path.find("src/framework/") != std::string::npos;
}

bool is_renderer_file(const std::string& rel_path) {
    return rel_path.find("/renderer/") != std::string::npos || rel_path.rfind("renderer/", 0) == 0;
}

bool is_cpp_file(const std::string& path) {
    std::string ext = std::filesystem::path(path).extension().string();
    for (char& c : ext)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (ext == ".c" || ext == ".cc" || ext == ".cpp" || ext == ".cxx" || ext == ".h" || ext == ".hh" || ext == ".hpp" ||
        ext == ".hxx" || ext == ".inl" || ext == ".ipp" || ext == ".tpp") {
        return true;
    }
    if (ext.empty()) {
        std::string norm = normalize_slashes(path);
        return norm.rfind("src/", 0) == 0 || norm.find("/src/") != std::string::npos;
    }
    return false;
}

bool is_js_file(const std::string& path) {
    std::string ext = std::filesystem::path(path).extension().string();
    for (char& c : ext)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx";
}

struct LogicalLine {
    int line_no = 0;
    std::string text;
    bool had_splice = false;
};

bool is_ident_char_ascii(char c) {
    return is_cpp_ident_char(c);
}

bool is_valid_raw_string_prefix(const std::string& src, size_t r_pos) {
    return is_valid_cpp_raw_string_prefix(src, r_pos);
}

size_t advance_cpp_number_end(const std::string& src, size_t start) {
    return advance_cpp_number_literal_end(src, start);
}

std::string mask_cpp_raw_strings_preserve_lines(const std::string& src) {
    std::string out;
    out.reserve(src.size());
    const size_t n = src.size();
    size_t i = 0;
    char quote = '\0';

    while (i < n) {
        char ch = src[i];
        char nxt = (i + 1 < n) ? src[i + 1] : '\0';

        if (quote != '\0') {
            out.push_back(ch);
            if (ch == '\\' && i + 1 < n) {
                ++i;
                out.push_back(src[i]);
            } else if (ch == quote || ch == '\n' || ch == '\r') {
                quote = '\0';
            }
            ++i;
            continue;
        }

        if (ch == '/' && nxt == '/') {
            out.push_back(' ');
            out.push_back(' ');
            i += 2;
            while (i < n && src[i] != '\n' && src[i] != '\r') {
                out.push_back(' ');
                ++i;
            }
            continue;
        }

        if (ch == '/' && nxt == '*') {
            out.push_back(' ');
            out.push_back(' ');
            i += 2;
            while (i < n) {
                if (src[i] == '*' && i + 1 < n && src[i + 1] == '/') {
                    out.push_back(' ');
                    out.push_back(' ');
                    i += 2;
                    break;
                }
                out.push_back((src[i] == '\n' || src[i] == '\r') ? src[i] : ' ');
                ++i;
            }
            continue;
        }

        if (std::isdigit(static_cast<unsigned char>(ch)) ||
            (ch == '.' && std::isdigit(static_cast<unsigned char>(nxt)))) {
            if (i == 0 || !is_ident_char_ascii(src[i - 1])) {
                size_t num_end = advance_cpp_number_end(src, i);
                while (i < num_end) {
                    out.push_back(src[i]);
                    ++i;
                }
                continue;
            }
        }

        if (ch == 'R' && nxt == '"' && is_valid_raw_string_prefix(src, i)) {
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
                        out.push_back((src[i] == '\n' || src[i] == '\r') ? src[i] : ' ');
                        ++i;
                    }
                    continue;
                }
            }
        }

        if (ch == '"' || ch == '\'') {
            quote = ch;
            out.push_back(ch);
            ++i;
            continue;
        }

        out.push_back(ch);
        ++i;
    }
    return out;
}

std::vector<LogicalLine> build_logical_lines(const std::string& src) {
    std::vector<LogicalLine> out;
    int phys_line = 0;
    LogicalLine current;
    bool continuing = false;
    const size_t n = src.size();
    size_t pos = 0;

    while (pos < n) {
        size_t eol = pos;
        while (eol < n && src[eol] != '\n' && src[eol] != '\r')
            ++eol;
        std::string raw = src.substr(pos, eol - pos);
        if (eol < n) {
            if (src[eol] == '\r' && eol + 1 < n && src[eol + 1] == '\n')
                pos = eol + 2;
            else
                pos = eol + 1;
        } else {
            pos = n;
        }

        ++phys_line;
        if (!continuing) {
            current.line_no = phys_line;
            current.text.clear();
            current.had_splice = false;
        }
        size_t trim_end = raw.size();
        while (trim_end > 0 && is_horiz_ws(raw[trim_end - 1]))
            --trim_end;
        if (trim_end > 0 && raw[trim_end - 1] == '\\') {
            current.text += raw.substr(0, trim_end - 1);
            current.had_splice = true;
            continuing = true;
        } else {
            current.text += raw;
            out.push_back(current);
            continuing = false;
        }
    }
    if (continuing) out.push_back(current);
    return out;
}

enum class IncludeParseKind : uint8_t {
    None,
    Quoted,
    Angled,
    Computed,
    Obfuscated,
};

IncludeParseKind parse_include_directive(const LogicalLine& ll, std::string& target) {
    const std::string& line = ll.text;
    size_t i = 0;
    while (i < line.size() && is_horiz_ws(line[i]))
        ++i;
    if (i >= line.size()) return IncludeParseKind::None;

    bool alt_token = false;
    if (line[i] == '#') {
        ++i;
    } else if (line.compare(i, 2, "%:") == 0) {
        alt_token = true;
        i += 2;
    } else if (line.compare(i, 3, "?\?=") == 0) {
        alt_token = true;
        i += 3;
    } else {
        return IncludeParseKind::None;
    }

    while (i < line.size() && is_horiz_ws(line[i]))
        ++i;
    if (line.compare(i, 12, "include_next") == 0) {
        size_t after = i + 12;
        if (after >= line.size() || (!std::isalnum(static_cast<unsigned char>(line[after])) && line[after] != '_')) {
            target = line;
            return IncludeParseKind::Obfuscated;
        }
    }
    if (line.compare(i, 6, "import") == 0) {
        size_t after = i + 6;
        if (after >= line.size() || (!std::isalnum(static_cast<unsigned char>(line[after])) && line[after] != '_')) {
            target = line;
            return IncludeParseKind::Obfuscated;
        }
    }
    if (line.compare(i, 7, "include") != 0) return IncludeParseKind::None;
    i += 7;
    if (i < line.size() && (std::isalnum(static_cast<unsigned char>(line[i])) || line[i] == '_')) {
        return IncludeParseKind::None;
    }

    if (alt_token || ll.had_splice) {
        target = line;
        return IncludeParseKind::Obfuscated;
    }

    while (i < line.size() && is_horiz_ws(line[i]))
        ++i;
    if (i >= line.size()) return IncludeParseKind::Computed;

    char open = line[i];
    if (open == '"' || open == '<') {
        bool angled = (open == '<');
        char close = angled ? '>' : '"';
        size_t end = line.find(close, i + 1);
        if (end == std::string::npos) return IncludeParseKind::Computed;
        target = line.substr(i + 1, end - i - 1);
        return angled ? IncludeParseKind::Angled : IncludeParseKind::Quoted;
    }
    target = line.substr(i);
    return IncludeParseKind::Computed;
}

bool parse_es_import(const std::string& line, std::string& target) {
    size_t from_pos = line.find("from ");
    size_t req_pos = line.find("require(");
    size_t start = std::string::npos;
    if (from_pos != std::string::npos)
        start = from_pos + 5;
    else if (req_pos != std::string::npos)
        start = req_pos + 8;
    else
        return false;
    while (start < line.size() && is_horiz_ws(line[start]))
        ++start;
    if (start >= line.size() || (line[start] != '"' && line[start] != '\'')) return false;
    char q = line[start];
    size_t end = line.find(q, start + 1);
    if (end == std::string::npos) return false;
    target = line.substr(start + 1, end - start - 1);
    return true;
}

}

std::vector<Diagnostic> check_boundaries_in_text(const std::string& source, const std::filesystem::path& rel_path_arg,
                                                 const Policy& policy) {
    std::string rel_path = rel_path_arg.string();
    std::vector<Diagnostic> out;
    bool cpp = is_cpp_file(rel_path);
    bool js = is_js_file(rel_path);
    if (!cpp && !js) return out;

    std::string norm_path = normalize_slashes(rel_path);
    std::string own_feature = extract_feature_name(norm_path);
    bool in_framework = is_framework_file(norm_path);
    bool in_renderer = is_renderer_file(norm_path);

    std::string clean_src = source;
    if (clean_src.size() >= 3 && static_cast<unsigned char>(clean_src[0]) == 0xEF &&
        static_cast<unsigned char>(clean_src[1]) == 0xBB && static_cast<unsigned char>(clean_src[2]) == 0xBF) {
        out.push_back({"ARCH-002", norm_path, 1, 1, "UTF-8 byte-order mark (BOM) prohibited in governed source files.",
                       "Save source files as plain UTF-8 without a BOM."});
        clean_src.erase(0, 3);
    }

    std::string scannable = cpp ? mask_cpp_raw_strings_preserve_lines(clean_src) : clean_src;
    auto logical_lines = cpp ? build_logical_lines(scannable) : std::vector<LogicalLine>{};

    if (!cpp) {
        std::istringstream iss(scannable);
        std::string line_str;
        int ln = 0;
        while (std::getline(iss, line_str))
            logical_lines.push_back({++ln, line_str, false});
    }

    for (const auto& ll : logical_lines) {
        std::string target;
        IncludeParseKind inc_kind = cpp ? parse_include_directive(ll, target) : IncludeParseKind::None;
        bool is_js_imp = js && parse_es_import(ll.text, target);

        if (inc_kind == IncludeParseKind::Obfuscated) {
            out.push_back({"ARCH-002", norm_path, ll.line_no, 1,
                           "Obfuscated #include directive (digraph, trigraph, or line-splicing) prohibited.",
                           "Write plain single-line #include \"...\" or <...> directives."});
            continue;
        }

        if (inc_kind == IncludeParseKind::Computed) {
            out.push_back({"ARCH-002", norm_path, ll.line_no, 1,
                           "Computed or macro-expanded #include directive prohibited: " + target,
                           "Use an explicit literal #include \"...\" or <...> header path."});
            continue;
        }

        if (inc_kind == IncludeParseKind::None && !is_js_imp) continue;

        std::string norm_target = normalize_slashes(target);

        if (inc_kind == IncludeParseKind::Angled) {
            bool approved = is_standard_or_posix_header(norm_target) ||
                            std::find(policy.approved_external_headers.begin(), policy.approved_external_headers.end(),
                                      norm_target) != policy.approved_external_headers.end();
            if (!approved) {
                out.push_back({"GOV-006", norm_path, ll.line_no, 1, "Unapproved external header: <" + norm_target + ">",
                               "Use standard library primitives or obtain human approval in policy/controls.json."});
            }
            continue;
        }

        if (norm_target.find("..") != std::string::npos) {
            out.push_back({"GOV-004", norm_path, ll.line_no, 1,
                           "Relative parent traversal in import/include: " + norm_target,
                           "Import only from src/framework or within the current feature directory without '..'."});
        }

        std::string lower_target = to_lower_ascii(norm_target);
        std::string lower_own_feature = to_lower_ascii(own_feature);

        if (!own_feature.empty()) {
            size_t feat_pos = lower_target.find("features/");
            if (feat_pos != std::string::npos) {
                size_t name_start = feat_pos + 9;
                size_t slash = lower_target.find('/', name_start);
                std::string target_feature = (slash == std::string::npos)
                                                 ? norm_target.substr(name_start)
                                                 : norm_target.substr(name_start, slash - name_start);
                if (!target_feature.empty() && to_lower_ascii(target_feature) != lower_own_feature) {
                    std::string msg = "Cross-feature import from '";
                    msg += own_feature;
                    msg += "' to '";
                    msg += target_feature;
                    msg += "'";
                    out.push_back({"GOV-004", norm_path, ll.line_no, 1, msg,
                                   "Communicate exclusively through authorized src/framework interfaces."});
                }
            }
        }

        if (in_framework && lower_target.find("features/") != std::string::npos) {
            out.push_back({"GOV-005", norm_path, ll.line_no, 1,
                           "Layer inversion: src/framework cannot depend on src/features (" + norm_target + ")",
                           "Keep shared contracts inside src/framework and invert the dependency."});
        }

        if (in_renderer && (lower_target.find("main_process/") != std::string::npos ||
                            lower_target.find("/main/") != std::string::npos || lower_target.rfind("main/", 0) == 0)) {
            out.push_back({"GOV-005", norm_path, ll.line_no, 1,
                           "Process-boundary violation: renderer imported main-process module (" + norm_target + ")",
                           "Route cross-process calls strictly through framework/ipc."});
        }
    }

    return out;
}

}
