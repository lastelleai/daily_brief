#include "module_graph_gate.hpp"
#include "source_lexer.hpp"

#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>

namespace lastelle {

namespace {

struct IncludeRef {
    int line = 0;
    std::string target;
    bool angled = false;
    bool computed = false;
    bool obfuscated = false;
};

struct SourceFile {
    std::string rel_path;
    std::string zone;
    std::string feature;
    std::string filename;
    bool is_header = false;
    bool is_internal = false;
    bool had_bom = false;
    bool unreadable = false;
    std::vector<IncludeRef> includes;
};

struct LogicalLine {
    int line_no = 0;
    std::string text;
    bool had_splice = false;
};

bool is_top_level_ignored_dir(const std::string& name) {
    return name == ".git" || name == "build" || name == "bin" || name == "node_modules" || name == ".venv" ||
           name == "venv" || name == "__pycache__" || name == "templates" || name == "tests" || name == ".agents" ||
           name == "governance";
}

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

std::string lower_ext(const std::string& path) {
    return to_lower_ascii(std::filesystem::path(path).extension().string());
}

bool is_cpp_header(const std::string& ext) {
    return ext == ".h" || ext == ".hh" || ext == ".hpp" || ext == ".hxx" || ext == ".inl" || ext == ".ipp" ||
           ext == ".tpp";
}

bool is_cpp_source(const std::string& ext) {
    return ext == ".c" || ext == ".cc" || ext == ".cpp" || ext == ".cxx";
}

bool is_non_cpp_asset_ext(const std::string& ext) {
    return ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || ext == ".mjs" || ext == ".cjs" ||
           ext == ".py" || ext == ".pyi" || ext == ".md" || ext == ".json" || ext == ".yaml" || ext == ".yml" ||
           ext == ".toml" || ext == ".html" || ext == ".css" || ext == ".scss" || ext == ".sh" || ext == ".bash" ||
           ext == ".zsh" || ext == ".svg" || ext == ".png" || ext == ".jpg" || ext == ".jpeg" || ext == ".gif" ||
           ext == ".ico" || ext == ".woff" || ext == ".woff2";
}

bool is_ident_char_ascii(char c) {
    return is_cpp_ident_char(c);
}

bool is_valid_raw_string_prefix(const std::string& src, size_t r_pos) {
    return is_valid_cpp_raw_string_prefix(src, r_pos);
}

size_t advance_cpp_number_end(const std::string& src, size_t start) {
    return advance_cpp_number_literal_end(src, start);
}

std::string mask_raw_strings_preserve_lines(const std::string& src) {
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

void extract_includes(const std::filesystem::path& file_path, SourceFile& sf) {
    std::ifstream ifs(file_path, std::ios::binary);
    if (!ifs) {
        sf.unreadable = true;
        return;
    }
    std::ostringstream ss;
    ss << ifs.rdbuf();
    if (ifs.bad()) {
        sf.unreadable = true;
        return;
    }
    std::string raw = ss.str();
    if (raw.size() >= 3 && static_cast<unsigned char>(raw[0]) == 0xEF && static_cast<unsigned char>(raw[1]) == 0xBB &&
        static_cast<unsigned char>(raw[2]) == 0xBF) {
        sf.had_bom = true;
        raw.erase(0, 3);
    }

    std::string masked = mask_raw_strings_preserve_lines(raw);
    auto logical_lines = build_logical_lines(masked);

    for (const auto& ll : logical_lines) {
        const std::string& line = ll.text;
        size_t i = 0;
        while (i < line.size() && is_horiz_ws(line[i]))
            ++i;
        if (i >= line.size()) continue;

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
            continue;
        }

        while (i < line.size() && is_horiz_ws(line[i]))
            ++i;
        if (line.compare(i, 12, "include_next") == 0) {
            size_t after = i + 12;
            if (after >= line.size() ||
                (!std::isalnum(static_cast<unsigned char>(line[after])) && line[after] != '_')) {
                sf.includes.push_back({ll.line_no, line, false, false, true});
                continue;
            }
        }
        if (line.compare(i, 6, "import") == 0) {
            size_t after = i + 6;
            if (after >= line.size() ||
                (!std::isalnum(static_cast<unsigned char>(line[after])) && line[after] != '_')) {
                sf.includes.push_back({ll.line_no, line, false, false, true});
                continue;
            }
        }
        if (line.compare(i, 7, "include") != 0) continue;
        i += 7;
        if (i < line.size() && (std::isalnum(static_cast<unsigned char>(line[i])) || line[i] == '_')) {
            continue;
        }

        if (alt_token || ll.had_splice) {
            sf.includes.push_back({ll.line_no, line, false, false, true});
            continue;
        }

        while (i < line.size() && is_horiz_ws(line[i]))
            ++i;
        if (i >= line.size()) {
            sf.includes.push_back({ll.line_no, "", false, true, false});
            continue;
        }
        if (line[i] == '<' || line[i] == '"') {
            bool angled = (line[i] == '<');
            char close = angled ? '>' : '"';
            size_t end = line.find(close, i + 1);
            if (end == std::string::npos) {
                sf.includes.push_back({ll.line_no, line.substr(i), angled, true, false});
            } else {
                sf.includes.push_back({ll.line_no, line.substr(i + 1, end - i - 1), angled, false, false});
            }
            continue;
        }
        sf.includes.push_back({ll.line_no, line.substr(i), false, true, false});
    }
}

bool has_suffix(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

void classify_src_file(SourceFile& sf) {
    const std::string& p = sf.rel_path;
    if (p.rfind("src/framework/", 0) == 0) {
        sf.zone = "framework";
    } else if (p.rfind("src/features/", 0) == 0) {
        sf.zone = "features";
        std::string rest = p.substr(13);
        size_t slash = rest.find('/');
        if (slash != std::string::npos) sf.feature = rest.substr(0, slash);
    } else if (p.rfind("src/app/", 0) == 0) {
        sf.zone = "app";
    } else {
        sf.zone = "orphan";
    }

    std::string lp = to_lower_ascii(p);
    std::string lf = to_lower_ascii(sf.filename);
    sf.is_internal = (lp.find("/internal/") != std::string::npos) || has_suffix(lf, "_internal.hpp") ||
                     has_suffix(lf, "_internal.h") || has_suffix(lf, "_internal.hh") ||
                     has_suffix(lf, "_internal.hxx") || has_suffix(lf, "_internal.inl") ||
                     has_suffix(lf, "_internal.ipp") || has_suffix(lf, "_internal.tpp");
}

bool detect_cycle_dfs(const std::string& node, const std::map<std::string, std::set<std::string>>& adj,
                      std::map<std::string, int>& color, std::vector<std::string>& trail, std::string& cycle_desc) {
    color[node] = 1;
    trail.push_back(node);
    auto it = adj.find(node);
    if (it != adj.end()) {
        for (const auto& nxt : it->second) {
            int c = color[nxt];
            if (c == 1) {
                std::ostringstream os;
                auto start = std::find(trail.begin(), trail.end(), nxt);
                for (auto cur = start; cur != trail.end(); ++cur)
                    os << *cur << " -> ";
                os << nxt;
                cycle_desc = os.str();
                return true;
            }
            if (c == 0 && detect_cycle_dfs(nxt, adj, color, trail, cycle_desc)) return true;
        }
    }
    trail.pop_back();
    color[node] = 2;
    return false;
}

std::string resolve_nm_binary() {
    auto is_exec = [](const std::filesystem::path& p) {
        std::error_code ec;
        return std::filesystem::is_regular_file(p, ec) && !ec && access(p.c_str(), X_OK) == 0;
    };
    for (const char* preferred : {"/usr/local/opt/llvm/bin/llvm-nm", "/opt/homebrew/opt/llvm/bin/llvm-nm"}) {
        if (is_exec(preferred)) return preferred;
    }
    const char* path_env = std::getenv("PATH");
    if (path_env != nullptr) {
        std::istringstream iss(path_env);
        std::string dir;
        while (std::getline(iss, dir, ':')) {
            if (dir.empty()) continue;
            std::filesystem::path candidate = std::filesystem::path(dir) / "llvm-nm";
            if (is_exec(candidate)) return candidate.string();
        }
    }
    if (is_exec("/usr/bin/nm")) return "/usr/bin/nm";
    return "nm";
}

std::pair<int, std::string> run_nm(const std::vector<std::string>& argv) {
    int pipefd[2];
    if (pipe(pipefd) != 0) return {1, ""};
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return {1, ""};
    }
    if (pid == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0) _exit(126);
        close(pipefd[1]);
        std::vector<char*> cargs;
        cargs.reserve(argv.size() + 1);
        for (const auto& s : argv)
            cargs.push_back(const_cast<char*>(s.c_str()));
        cargs.push_back(nullptr);
        execvp(cargs[0], cargs.data());
        _exit(127);
    }
    close(pipefd[1]);
    std::string out;
    char buf[4096];
    while (true) {
        ssize_t n = read(pipefd[0], buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        out.append(buf, static_cast<size_t>(n));
    }
    close(pipefd[0]);
    int status = 0;
    pid_t waited = -1;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    int rc = (waited == pid && WIFEXITED(status)) ? WEXITSTATUS(status) : 1;
    return {rc, out};
}

std::string module_relative_include_path(const SourceFile& sf) {
    const std::string& p = sf.rel_path;
    if (p.rfind("src/framework/", 0) == 0) return p.substr(14);
    if (p.rfind("src/app/", 0) == 0) return p.substr(8);
    if (p.rfind("src/features/", 0) == 0 && !sf.feature.empty()) {
        std::string prefix = "src/features/" + sf.feature + "/";
        if (p.rfind(prefix, 0) == 0) return p.substr(prefix.size());
    }
    return sf.filename;
}

void walk_repo_tree(const std::filesystem::path& root, const std::filesystem::path& cur_dir,
                    std::vector<SourceFile>& files, std::map<std::pair<uint64_t, uint64_t>, std::string>& seen_inodes,
                    std::vector<Diagnostic>& diagnostics) {
    std::error_code ec;
    std::filesystem::directory_iterator it(cur_dir, ec);
    if (ec) {
        std::string rel = cur_dir == root ? root.string() : cur_dir.lexically_relative(root).generic_string();
        diagnostics.push_back({"GOV-014", rel, 0, 0,
                               "Unable to traverse governed directory (failing closed): " + ec.message(),
                               "Restore read permissions across all governed directories."});
        return;
    }

    std::vector<std::filesystem::directory_entry> entries;
    std::filesystem::directory_iterator end;
    while (it != end) {
        entries.push_back(*it);
        it.increment(ec);
        if (ec) {
            std::string rel = cur_dir == root ? root.string() : cur_dir.lexically_relative(root).generic_string();
            diagnostics.push_back({"GOV-014", rel, 0, 0, "Directory traversal failed (failing closed): " + ec.message(),
                                   "Restore read permissions across all governed directories."});
            break;
        }
    }
    std::sort(entries.begin(), entries.end(),
              [](const auto& a, const auto& b) { return a.path().generic_string() < b.path().generic_string(); });

    for (const auto& entry : entries) {
        std::filesystem::path rel_p = entry.path().lexically_relative(root);
        std::string rel_str = rel_p.generic_string();
        std::string fname = entry.path().filename().string();
        bool at_top_level = (cur_dir == root);
        bool in_src = (rel_str == "src" || rel_str.rfind("src/", 0) == 0);

        ec.clear();
        bool is_link = entry.is_symlink(ec);
        if (ec) {
            diagnostics.push_back({"GOV-014", rel_str, 0, 0,
                                   "Failed to inspect entry type (failing closed): " + ec.message(),
                                   "Restore permissions so governance inspection completes."});
            continue;
        }
        if (is_link) {
            std::string ext = lower_ext(fname);
            bool link_is_code = is_cpp_header(ext) || is_cpp_source(ext);
            if (in_src || link_is_code) {
                diagnostics.push_back(
                    {"ARCH-002", rel_str, 1, 1,
                     "Symlink prohibited inside src/ or for governed source/header files: " + rel_str,
                     "Replace symlinks with explicit headers in their owning module or src/framework."});
            }
            continue;
        }

        ec.clear();
        bool is_dir = entry.is_directory(ec);
        if (ec) {
            diagnostics.push_back({"GOV-014", rel_str, 0, 0,
                                   "Failed to inspect directory entry (failing closed): " + ec.message(),
                                   "Restore permissions so governance inspection completes."});
            continue;
        }
        if (is_dir) {
            if (at_top_level && is_top_level_ignored_dir(fname)) continue;
            walk_repo_tree(root, entry.path(), files, seen_inodes, diagnostics);
            continue;
        }

        ec.clear();
        bool is_reg = entry.is_regular_file(ec);
        if (ec) {
            diagnostics.push_back({"GOV-014", rel_str, 0, 0,
                                   "Failed to inspect file entry (failing closed): " + ec.message(),
                                   "Restore permissions so governance inspection completes."});
            continue;
        }
        if (!is_reg) continue;

        std::string ext = lower_ext(fname);
        bool governed_file = is_cpp_header(ext) || is_cpp_source(ext) || (in_src && !is_non_cpp_asset_ext(ext));
        if (!governed_file) continue;

        struct stat st{};
        if (lstat(entry.path().c_str(), &st) != 0) {
            diagnostics.push_back({"GOV-014", rel_str, 1, 1, "Failed to stat governed source file: " + rel_str,
                                   "Ensure all governed files are readable."});
        } else {
            auto inode_key = std::make_pair(static_cast<uint64_t>(st.st_dev), static_cast<uint64_t>(st.st_ino));
            if (st.st_nlink > 1) {
                diagnostics.push_back({"ARCH-002", rel_str, 1, 1,
                                       "Hard-linked source/header file prohibited (nlink=" +
                                           std::to_string(st.st_nlink) + "): " + rel_str,
                                       "Remove hard links; each header must have a single physical owner."});
            } else if (seen_inodes.count(inode_key) > 0) {
                diagnostics.push_back({"ARCH-002", rel_str, 1, 1,
                                       "File shares physical inode with " + seen_inodes[inode_key],
                                       "Remove aliased files so module ownership is unambiguous."});
            } else {
                seen_inodes[inode_key] = rel_str;
            }
        }

        SourceFile sf;
        sf.rel_path = rel_str;
        sf.filename = fname;
        sf.is_header = !is_cpp_source(ext);
        classify_src_file(sf);
        extract_includes(entry.path(), sf);
        if (sf.unreadable) {
            diagnostics.push_back({"GOV-014", rel_str, 1, 1,
                                   "Unreadable governed source file (failing closed): " + rel_str,
                                   "Restore read permissions so governance inspection completes."});
        }
        if (sf.had_bom) {
            diagnostics.push_back({"ARCH-002", rel_str, 1, 1,
                                   "UTF-8 byte-order mark (BOM) prohibited in governed source files.",
                                   "Save source files as plain UTF-8 without a BOM."});
        }
        files.push_back(std::move(sf));
    }
}

void walk_object_tree(const std::filesystem::path& root, const std::filesystem::path& cur_dir,
                      std::vector<std::filesystem::path>& obj_paths, std::vector<Diagnostic>& diagnostics) {
    std::error_code ec;
    std::filesystem::directory_iterator it(cur_dir, ec);
    if (ec) {
        std::string rel = cur_dir == root ? root.string() : cur_dir.lexically_relative(root).generic_string();
        diagnostics.push_back({"GOV-014", rel, 0, 0,
                               "Unable to traverse build object directory (failing closed): " + ec.message(),
                               "Restore read permissions on build directories before running --check-symbols."});
        return;
    }

    std::vector<std::filesystem::directory_entry> entries;
    std::filesystem::directory_iterator end;
    while (it != end) {
        entries.push_back(*it);
        it.increment(ec);
        if (ec) {
            std::string rel = cur_dir == root ? root.string() : cur_dir.lexically_relative(root).generic_string();
            diagnostics.push_back({"GOV-014", rel, 0, 0,
                                   "Build object directory traversal failed (failing closed): " + ec.message(),
                                   "Restore read permissions on build directories before running --check-symbols."});
            break;
        }
    }
    std::sort(entries.begin(), entries.end(),
              [](const auto& a, const auto& b) { return a.path().generic_string() < b.path().generic_string(); });

    for (const auto& entry : entries) {
        std::string rel = entry.path().lexically_relative(root).generic_string();
        ec.clear();
        bool is_link = entry.is_symlink(ec);
        if (ec) {
            diagnostics.push_back({"GOV-014", rel, 0, 0,
                                   "Failed to inspect build artifact entry (failing closed): " + ec.message(),
                                   "Restore read permissions on build directories."});
            continue;
        }
        if (is_link) {
            diagnostics.push_back({"ARCH-002", rel, 0, 0, "Symlink prohibited in build object directory: " + rel,
                                   "Build clean object files without symlinks."});
            continue;
        }

        ec.clear();
        bool is_dir = entry.is_directory(ec);
        if (ec) {
            diagnostics.push_back({"GOV-014", rel, 0, 0,
                                   "Failed to inspect build subdirectory (failing closed): " + ec.message(),
                                   "Restore read permissions on build directories."});
            continue;
        }
        if (is_dir) {
            walk_object_tree(root, entry.path(), obj_paths, diagnostics);
            continue;
        }

        ec.clear();
        bool is_reg = entry.is_regular_file(ec);
        if (ec) {
            diagnostics.push_back({"GOV-014", rel, 0, 0,
                                   "Failed to inspect build object file (failing closed): " + ec.message(),
                                   "Restore read permissions on build object files."});
            continue;
        }
        if (is_reg && entry.path().extension() == ".o") {
            obj_paths.push_back(entry.path());
        }
    }
}

}

ModuleGraphReport analyze_module_graph(const std::string& repo_root, const Policy& policy) {
    ModuleGraphReport report;
    JsonObject empty_graph;
    empty_graph["modules"] = JsonValue(JsonArray{});
    empty_graph["edges"] = JsonValue(JsonArray{});
    report.graph_json = JsonValue(std::move(empty_graph));

    std::error_code ec;
    std::filesystem::path raw_root(repo_root);
    if (!std::filesystem::exists(raw_root, ec) || !std::filesystem::is_directory(raw_root, ec)) {
        report.diagnostics.push_back({"ARCH-006", repo_root, 0, 0,
                                      "Repository root does not exist or is not a directory: " + repo_root,
                                      "Pass an existing repository directory path to --graph or --scan."});
        return report;
    }

    std::filesystem::path root = std::filesystem::canonical(raw_root, ec);
    if (ec) {
        report.diagnostics.push_back({"ARCH-006", repo_root, 0, 0,
                                      "Failed to canonicalize repository root: " + repo_root,
                                      "Verify directory permissions and path validity."});
        return report;
    }

    std::vector<SourceFile> files;
    std::map<std::pair<uint64_t, uint64_t>, std::string> seen_inodes;
    walk_repo_tree(root, root, files, seen_inodes, report.diagnostics);

    std::sort(files.begin(), files.end(),
              [](const SourceFile& a, const SourceFile& b) { return a.rel_path < b.rel_path; });

    std::map<std::string, std::vector<size_t>> header_by_name;
    std::map<std::string, std::vector<size_t>> source_by_stem;
    std::map<std::string, size_t> index_by_rel;
    std::map<std::string, size_t> index_by_rel_lower;
    std::set<std::string> feature_dirs;

    for (size_t idx = 0; idx < files.size(); ++idx) {
        const auto& sf = files[idx];
        index_by_rel[sf.rel_path] = idx;
        index_by_rel_lower[to_lower_ascii(sf.rel_path)] = idx;

        if (sf.zone == "orphan") {
            report.diagnostics.push_back(
                {"ARCH-001", sf.rel_path, 1, 1,
                 "Orphan production source file outside Dune zones (src/framework, src/features/<name>, src/app).",
                 "Move the file into src/framework/, src/features/<feature>/, or src/app/."});
        } else if (sf.zone == "features" && sf.feature.empty()) {
            report.diagnostics.push_back(
                {"ARCH-001", sf.rel_path, 1, 1,
                 "Source file placed directly in src/features/ without a bounded feature directory.",
                 "Place feature code under src/features/<feature_name>/."});
        } else if (sf.zone == "features") {
            feature_dirs.insert(sf.feature);
        }

        if (sf.is_header) {
            header_by_name[to_lower_ascii(sf.filename)].push_back(idx);
        } else {
            std::string stem = std::filesystem::path(sf.filename).stem().string();
            source_by_stem[to_lower_ascii(stem)].push_back(idx);
        }
    }

    for (const auto& [stem_lower, indices] : source_by_stem) {
        (void)stem_lower;
        if (indices.size() > 1) {
            for (size_t idx : indices) {
                std::string stem = std::filesystem::path(files[idx].filename).stem().string();
                report.diagnostics.push_back(
                    {"ARCH-002", files[idx].rel_path, 1, 1,
                     "Duplicate or case-colliding source filename stem '" + stem +
                         "' creates object-file shadowing ambiguity.",
                     "Give every production source file a unique case-insensitive filename stem."});
            }
        }
    }

    auto is_external_header_name_ci = [&](const std::string& name) {
        std::string low = to_lower_ascii(name);
        if (is_standard_or_posix_header(low)) return true;
        for (const auto& approved : policy.approved_external_headers) {
            if (to_lower_ascii(approved) == low) return true;
        }
        return false;
    };

    for (const auto& [hname_lower, indices] : header_by_name) {
        if (indices.size() > 1) {
            for (size_t idx : indices) {
                report.diagnostics.push_back(
                    {"ARCH-002", files[idx].rel_path, 1, 1,
                     "Duplicate or case-colliding header basename '" + files[idx].filename +
                         "' creates include shadowing ambiguity.",
                     "Give each header a unique case-insensitive basename or prefix with its module/feature name."});
            }
        }
        bool name_shadows_external = is_external_header_name_ci(hname_lower);
        for (size_t idx : indices) {
            std::string mod_rel = module_relative_include_path(files[idx]);
            std::string mod_rel_lower = to_lower_ascii(mod_rel);
            if (name_shadows_external || (mod_rel_lower != hname_lower && is_external_header_name_ci(mod_rel_lower))) {
                std::string shadowed = name_shadows_external ? hname_lower : mod_rel_lower;
                report.diagnostics.push_back({"ARCH-002", files[idx].rel_path, 1, 1,
                                              "Repo header '" + files[idx].filename +
                                                  "' shadows standard or approved external header <" + shadowed + ">.",
                                              "Rename or remove the repo file to avoid shadowing <" + shadowed + ">."});
            }
        }
    }

    std::map<std::string, std::set<std::string>> file_adj;
    std::set<std::pair<std::string, std::string>> module_edges;
    std::set<std::string> module_names;

    auto module_id_of = [](const SourceFile& sf) -> std::string {
        if (sf.zone == "features" && !sf.feature.empty()) return "feature:" + sf.feature;
        if (sf.zone == "framework") return "framework";
        if (sf.zone == "app") return "app";
        return "orphan";
    };

    for (const auto& sf : files) {
        std::string src_mod = module_id_of(sf);
        module_names.insert(src_mod);

        for (const auto& inc : sf.includes) {
            if (inc.obfuscated) {
                report.diagnostics.push_back(
                    {"ARCH-002", sf.rel_path, inc.line, 1,
                     "Obfuscated #include directive (digraph, trigraph, or line-splicing) prohibited.",
                     "Write plain single-line #include \"...\" or <...> directives."});
                continue;
            }
            if (inc.computed) {
                report.diagnostics.push_back({"ARCH-002", sf.rel_path, inc.line, 1,
                                              "Computed or macro-expanded #include directive prohibited: " + inc.target,
                                              "Replace macro-computed includes with literal #include \"...\" paths."});
                continue;
            }

            const std::string& raw_target = inc.target;
            std::filesystem::path target_p(raw_target);
            std::filesystem::path rel_dir = std::filesystem::path(sf.rel_path).parent_path();

            std::vector<std::string> search_candidates;
            if (!inc.angled) {
                search_candidates.push_back((rel_dir / target_p).lexically_normal().generic_string());
            }
            search_candidates.push_back(
                (std::filesystem::path("src/framework") / target_p).lexically_normal().generic_string());
            if (sf.zone == "features" && !sf.feature.empty()) {
                search_candidates.push_back((std::filesystem::path("src/features") / sf.feature / target_p)
                                                .lexically_normal()
                                                .generic_string());
            } else if (sf.zone == "app") {
                for (const auto& fdir : feature_dirs) {
                    search_candidates.push_back(
                        (std::filesystem::path("src/features") / fdir / target_p).lexically_normal().generic_string());
                }
            }

            const SourceFile* resolved = nullptr;
            bool case_mismatch = false;
            for (const auto& cand : search_candidates) {
                auto found = index_by_rel.find(cand);
                if (found != index_by_rel.end()) {
                    resolved = &files[found->second];
                    break;
                }
                auto found_ci = index_by_rel_lower.find(to_lower_ascii(cand));
                if (found_ci != index_by_rel_lower.end()) {
                    resolved = &files[found_ci->second];
                    case_mismatch = true;
                    break;
                }
            }

            if (inc.angled && resolved) {
                report.diagnostics.push_back(
                    {"ARCH-002", sf.rel_path, inc.line, 1,
                     "Angle-bracket #include <" + raw_target + "> resolved to repo-owned file " + resolved->rel_path +
                         ".",
                     "Remove the shadowing repo file or use quoted #include \"...\" for authorized local headers."});
            } else if (!inc.angled && resolved && case_mismatch) {
                report.diagnostics.push_back(
                    {"ARCH-006", sf.rel_path, inc.line, 1,
                     "Non-portable case-mismatched #include \"" + raw_target + "\" matched " + resolved->rel_path + ".",
                     "Match the exact on-disk header filename casing."});
            }

            if (inc.angled && !resolved) {
                bool approved =
                    is_standard_or_posix_header(raw_target) ||
                    std::find(policy.approved_external_headers.begin(), policy.approved_external_headers.end(),
                              raw_target) != policy.approved_external_headers.end();
                if (!approved) {
                    report.diagnostics.push_back(
                        {"GOV-006", sf.rel_path, inc.line, 1, "Unapproved angle-bracket header: <" + raw_target + ">",
                         "Use standard library primitives or obtain human approval in policy/controls.json."});
                }
                continue;
            }

            if (!resolved) {
                bool has_slash = (raw_target.find('/') != std::string::npos);
                if (!has_slash) {
                    auto name_it = header_by_name.find(to_lower_ascii(raw_target));
                    if (name_it != header_by_name.end() && name_it->second.size() == 1) {
                        const SourceFile& candidate = files[name_it->second.front()];
                        if (sf.zone == "features" && candidate.zone == "features" && sf.feature != candidate.feature) {
                            report.diagnostics.push_back({"ARCH-002", sf.rel_path, inc.line, 1,
                                                          "Cross-feature include from '" + sf.feature + "' to '" +
                                                              candidate.feature + "' via \"" + raw_target + "\".",
                                                          "Remove the cross-feature include and communicate strictly "
                                                          "through src/framework contracts."});
                            continue;
                        }
                        if (sf.zone == "framework" && (candidate.zone == "features" || candidate.zone == "app")) {
                            report.diagnostics.push_back(
                                {"ARCH-005", sf.rel_path, inc.line, 1,
                                 "Layer inversion from src/framework to " + candidate.rel_path + ".",
                                 "Framework modules must never depend on features or app wiring."});
                            continue;
                        }
                        if (sf.zone == "features" && candidate.zone == "app") {
                            report.diagnostics.push_back({"ARCH-005", sf.rel_path, inc.line, 1,
                                                          "Feature '" + sf.feature +
                                                              "' cannot depend on composition root " +
                                                              candidate.rel_path + ".",
                                                          "Depend only on src/framework interfaces."});
                            continue;
                        }
                        if (candidate.is_internal && (sf.zone != candidate.zone || sf.feature != candidate.feature)) {
                            report.diagnostics.push_back(
                                {"ARCH-004", sf.rel_path, inc.line, 1,
                                 "External include of private internal header " + candidate.rel_path + ".",
                                 "Include only the module's public header, never internal/ or *_internal.hpp files."});
                            continue;
                        }
                    }
                }
                report.diagnostics.push_back(
                    {"ARCH-006", sf.rel_path, inc.line, 1,
                     "Unresolved #include \"" + raw_target +
                         "\" does not match any owned header in valid compiler search paths.",
                     "Fix the include path so it resolves to an authorized framework or same-feature header."});
                continue;
            }

            file_adj[sf.rel_path].insert(resolved->rel_path);
            std::string dst_mod = module_id_of(*resolved);
            module_names.insert(dst_mod);
            if (src_mod != dst_mod) module_edges.emplace(src_mod, dst_mod);

            if (sf.zone == "features" && resolved->zone == "features" && sf.feature != resolved->feature) {
                report.diagnostics.push_back(
                    {"ARCH-002", sf.rel_path, inc.line, 1,
                     "Cross-feature include from '" + sf.feature + "' to '" + resolved->feature + "' via \"" +
                         raw_target + "\".",
                     "Remove the cross-feature include and communicate strictly through src/framework contracts."});
            }

            if (sf.zone == "framework" && (resolved->zone == "features" || resolved->zone == "app")) {
                report.diagnostics.push_back({"ARCH-005", sf.rel_path, inc.line, 1,
                                              "Layer inversion from src/framework to " + resolved->rel_path + ".",
                                              "Framework modules must never depend on features or app wiring."});
            }

            if (sf.zone == "features" && resolved->zone == "app") {
                report.diagnostics.push_back(
                    {"ARCH-005", sf.rel_path, inc.line, 1,
                     "Feature '" + sf.feature + "' cannot depend on composition root " + resolved->rel_path + ".",
                     "Depend only on src/framework interfaces."});
            }

            if (resolved->is_internal && (sf.zone != resolved->zone || sf.feature != resolved->feature)) {
                report.diagnostics.push_back(
                    {"ARCH-004", sf.rel_path, inc.line, 1,
                     "External include of private internal header " + resolved->rel_path + ".",
                     "Include only the module's public header, never internal/ or *_internal.hpp files."});
            }

            if (sf.rel_path.rfind("src/framework/rendering/", 0) == 0 &&
                resolved->rel_path.rfind("src/framework/ipc/", 0) == 0 && resolved->is_internal) {
                report.diagnostics.push_back(
                    {"ARCH-005", sf.rel_path, inc.line, 1,
                     "Rendering subsystem imported private IPC header " + resolved->rel_path + ".",
                     "Use only public framework/ipc interfaces."});
            }
        }
    }

    std::map<std::string, int> color;
    for (const auto& sf : files) {
        if (color[sf.rel_path] != 0) continue;
        std::vector<std::string> trail;
        std::string cycle_desc;
        if (detect_cycle_dfs(sf.rel_path, file_adj, color, trail, cycle_desc)) {
            report.diagnostics.push_back(
                {"ARCH-003", sf.rel_path, 1, 1, "Cyclic #include dependency detected: " + cycle_desc,
                 "Break the header cycle by extracting shared value types into a lower framework header."});
            break;
        }
    }

    JsonArray mods_arr;
    for (const auto& m : module_names)
        mods_arr.emplace_back(m);
    JsonArray edges_arr;
    for (const auto& [from_m, to_m] : module_edges) {
        JsonObject e;
        e["from"] = from_m;
        e["to"] = to_m;
        edges_arr.emplace_back(std::move(e));
    }

    JsonObject g;
    g["modules"] = JsonValue(std::move(mods_arr));
    g["edges"] = JsonValue(std::move(edges_arr));
    report.graph_json = JsonValue(std::move(g));
    return report;
}

std::vector<Diagnostic> verify_object_symbol_isolation(const std::string& build_dir) {
    std::vector<Diagnostic> out;
    std::error_code ec;
    std::filesystem::path root(build_dir);
    bool root_exists = std::filesystem::exists(root, ec);
    if (ec) {
        out.push_back({"GOV-014", build_dir, 0, 0,
                       "Unable to inspect build object directory (failing closed): " + ec.message(),
                       "Restore read permissions on build directories before running --check-symbols."});
        return out;
    }
    if (!root_exists) {
        out.push_back({"ARCH-006", build_dir, 0, 0, "Build object directory does not exist: " + build_dir,
                       "Build object files before running --check-symbols."});
        return out;
    }
    bool root_is_dir = std::filesystem::is_directory(root, ec);
    if (ec) {
        out.push_back({"GOV-014", build_dir, 0, 0,
                       "Unable to verify build object directory (failing closed): " + ec.message(),
                       "Restore read permissions on build directories before running --check-symbols."});
        return out;
    }
    if (!root_is_dir) {
        out.push_back({"ARCH-006", build_dir, 0, 0, "Build object path is not a directory: " + build_dir,
                       "Pass a valid build object directory to --check-symbols."});
        return out;
    }

    struct ObjInfo {
        std::string rel_path;
        std::string owner_module;
        std::set<std::string> defined_syms;
        std::set<std::string> undef_syms;
    };

    std::vector<std::filesystem::path> obj_paths;
    walk_object_tree(root, root, obj_paths, out);
    std::sort(obj_paths.begin(), obj_paths.end());

    std::vector<ObjInfo> objs;
    for (const auto& obj_path : obj_paths) {
        std::string rel = obj_path.lexically_relative(root).generic_string();
        std::string owner = "unknown";
        if (rel.rfind("framework/", 0) == 0) {
            owner = "framework";
        } else if (rel.rfind("app/", 0) == 0) {
            owner = "app";
        } else if (rel.rfind("features/", 0) == 0) {
            std::string rest = rel.substr(9);
            size_t slash = rest.find('/');
            if (slash != std::string::npos) owner = "feature:" + rest.substr(0, slash);
        }

        if (owner == "unknown") continue;

        ObjInfo info;
        info.rel_path = rel;
        info.owner_module = owner;

        const std::string nm_bin = resolve_nm_binary();
        auto [def_rc, def_out] = run_nm({nm_bin, "-g", "--defined-only", "-j", obj_path.string()});
        auto [und_rc, und_out] = run_nm({nm_bin, "-u", "-j", obj_path.string()});
        if (def_rc != 0 || und_rc != 0) {
            out.push_back({"GOV-014", rel, 0, 0, "Failed to inspect object symbols with nm: " + rel,
                           "Ensure /usr/bin/nm is available and object files are readable and valid."});
            continue;
        }

        std::istringstream ds(def_out);
        std::string sym;
        while (std::getline(ds, sym)) {
            if (!sym.empty() && sym.back() == '\r') sym.pop_back();
            if (!sym.empty()) info.defined_syms.insert(sym);
        }
        std::istringstream us(und_out);
        while (std::getline(us, sym)) {
            if (!sym.empty() && sym.back() == '\r') sym.pop_back();
            if (!sym.empty()) info.undef_syms.insert(sym);
        }
        objs.push_back(std::move(info));
    }

    std::map<std::string, std::set<std::string>> symbol_owners;
    for (const auto& obj : objs) {
        for (const auto& sym : obj.defined_syms) {
            symbol_owners[sym].insert(obj.owner_module);
        }
    }

    for (const auto& obj : objs) {
        for (const auto& sym : obj.undef_syms) {
            auto found = symbol_owners.find(sym);
            if (found == symbol_owners.end()) continue;
            const auto& owners = found->second;
            if (owners.count(obj.owner_module) > 0) continue;
            if (obj.owner_module != "framework" && owners.count("framework") > 0) continue;

            bool is_src_feature = (obj.owner_module.rfind("feature:", 0) == 0);
            for (const auto& target_owner : owners) {
                bool is_dst_feature = (target_owner.rfind("feature:", 0) == 0);
                if (is_src_feature && is_dst_feature) {
                    std::string msg = "Cross-feature symbol linkage from '";
                    msg += obj.owner_module;
                    msg += "' to '";
                    msg += target_owner;
                    msg += "' via symbol ";
                    msg += sym;
                    out.push_back({"ARCH-002", obj.rel_path, 0, 0, msg,
                                   "Remove cross-feature calls or template instantiations; communicate exclusively via "
                                   "src/framework/ipc."});
                } else if (obj.owner_module == "framework" && (is_dst_feature || target_owner == "app")) {
                    std::string msg = "Framework object linked against higher-layer symbol in '";
                    msg += target_owner;
                    msg += "': ";
                    msg += sym;
                    out.push_back({"ARCH-005", obj.rel_path, 0, 0, msg,
                                   "Invert the dependency through src/framework contracts."});
                } else if (is_src_feature && target_owner == "app") {
                    out.push_back({"ARCH-005", obj.rel_path, 0, 0, "Feature object linked against app symbol: " + sym,
                                   "Features must not call symbols defined in src/app."});
                }
            }
        }
    }

    return out;
}

bool repo_requires_symbol_verification(const std::string& repo_root) {
    std::error_code ec;
    std::filesystem::path root = std::filesystem::canonical(repo_root, ec);
    if (ec) return false;

    std::filesystem::path src_dir = root / "src";
    if (!std::filesystem::exists(src_dir, ec) || !std::filesystem::is_directory(src_dir, ec)) {
        return false;
    }

    std::vector<SourceFile> files;
    std::map<std::pair<uint64_t, uint64_t>, std::string> seen_inodes;
    std::vector<Diagnostic> ignored_diags;
    walk_repo_tree(root, src_dir, files, seen_inodes, ignored_diags);

    std::set<std::string> tu_modules;
    size_t total_tus = 0;
    for (const auto& sf : files) {
        if (sf.is_header) continue;
        if (sf.zone == "framework") {
            tu_modules.insert("framework");
            ++total_tus;
        } else if (sf.zone == "app") {
            tu_modules.insert("app");
            ++total_tus;
        } else if (sf.zone == "features" && !sf.feature.empty()) {
            tu_modules.insert("feature:" + sf.feature);
            ++total_tus;
        }
    }

    if (tu_modules.size() >= 2) return true;
    bool has_makefile = std::filesystem::exists(root / "Makefile", ec) && !ec;
    return has_makefile && total_tus > 0;
}

std::vector<Diagnostic> verify_repo_object_freshness(const std::string& repo_root, bool require_app_objs,
                                                     const std::string& build_dir) {
    std::vector<Diagnostic> out;
    std::error_code ec;
    std::filesystem::path root = std::filesystem::canonical(repo_root, ec);
    if (ec) {
        out.push_back({"GOV-014", repo_root, 0, 0,
                       "Unable to canonicalize repo root for object freshness check: " + ec.message(),
                       "Verify repository path and permissions."});
        return out;
    }

    std::filesystem::path bdir(build_dir);
    bool bdir_exists = std::filesystem::exists(bdir, ec);
    if (ec) {
        out.push_back({"GOV-014", build_dir, 0, 0,
                       "Unable to inspect build object directory (failing closed): " + ec.message(),
                       "Restore read permissions on build directories."});
        return out;
    }
    if (!bdir_exists || !std::filesystem::is_directory(bdir, ec)) {
        out.push_back({"GOV-014", build_dir, 0, 0, "Missing compiled object directory (failing closed): " + build_dir,
                       "Build the project with 'make' so nm symbol isolation verifies current sources."});
        return out;
    }

    std::filesystem::path src_dir = root / "src";
    if (!std::filesystem::exists(src_dir, ec) || !std::filesystem::is_directory(src_dir, ec)) {
        return out;
    }

    std::vector<SourceFile> files;
    std::map<std::pair<uint64_t, uint64_t>, std::string> seen_inodes;
    std::vector<Diagnostic> walk_diags;
    walk_repo_tree(root, src_dir, files, seen_inodes, walk_diags);
    out.insert(out.end(), walk_diags.begin(), walk_diags.end());

    std::vector<std::filesystem::path> obj_paths;
    walk_object_tree(bdir, bdir, obj_paths, out);

    std::map<std::pair<std::string, std::string>, std::vector<std::filesystem::path>> objs_by_mod_and_stem;
    for (const auto& op : obj_paths) {
        std::string rel = op.lexically_relative(bdir).generic_string();
        std::string owner = "unknown";
        if (rel.rfind("framework/", 0) == 0) {
            owner = "framework";
        } else if (rel.rfind("app/", 0) == 0) {
            owner = "app";
        } else if (rel.rfind("features/", 0) == 0) {
            std::string rest = rel.substr(9);
            size_t slash = rest.find('/');
            if (slash != std::string::npos) owner = "feature:" + rest.substr(0, slash);
        }
        if (owner != "unknown") {
            objs_by_mod_and_stem[{owner, to_lower_ascii(op.stem().string())}].push_back(op);
        }
    }

    for (const auto& [key, paths] : objs_by_mod_and_stem) {
        if (paths.size() > 1) {
            for (const auto& p : paths) {
                std::string obj_rel = p.lexically_relative(root).generic_string();
                out.push_back({"GOV-014", obj_rel, 0, 0,
                               "Duplicate or case-colliding compiled object stem '" + key.second + "' in module '" +
                                   key.first + "' (failing closed).",
                               "Clean build artifacts and ensure every source file has a unique filename stem."});
            }
        }
    }

    std::map<std::string, size_t> index_by_rel;
    std::map<std::string, size_t> index_by_rel_lower;
    std::set<std::string> feature_dirs;
    std::map<std::string, std::vector<size_t>> source_by_stem;
    std::map<std::string, std::filesystem::file_time_type> mtime_by_rel;

    for (size_t idx = 0; idx < files.size(); ++idx) {
        const auto& sf = files[idx];
        index_by_rel[sf.rel_path] = idx;
        index_by_rel_lower[to_lower_ascii(sf.rel_path)] = idx;
        if (sf.zone == "features" && !sf.feature.empty()) {
            feature_dirs.insert(sf.feature);
        }
        if (!sf.is_header) {
            std::string stem = std::filesystem::path(sf.filename).stem().string();
            source_by_stem[to_lower_ascii(stem)].push_back(idx);
        }

        ec.clear();
        auto mtime = std::filesystem::last_write_time(root / sf.rel_path, ec);
        if (ec) {
            out.push_back({"GOV-014", sf.rel_path, 0, 0,
                           "Failed to read timestamp for governed file (failing closed): " + ec.message(),
                           "Restore file permissions."});
        } else {
            mtime_by_rel[sf.rel_path] = mtime;
        }
    }

    std::map<std::string, std::set<std::string>> file_adj;
    for (const auto& sf : files) {
        std::filesystem::path rel_dir = std::filesystem::path(sf.rel_path).parent_path();
        for (const auto& inc : sf.includes) {
            if (inc.obfuscated || inc.computed) continue;
            std::filesystem::path target_p(inc.target);
            std::vector<std::string> search_candidates;
            if (!inc.angled) {
                search_candidates.push_back((rel_dir / target_p).lexically_normal().generic_string());
            }
            search_candidates.push_back(
                (std::filesystem::path("src/framework") / target_p).lexically_normal().generic_string());
            if (sf.zone == "features" && !sf.feature.empty()) {
                search_candidates.push_back((std::filesystem::path("src/features") / sf.feature / target_p)
                                                .lexically_normal()
                                                .generic_string());
            } else if (sf.zone == "app") {
                for (const auto& fdir : feature_dirs) {
                    search_candidates.push_back(
                        (std::filesystem::path("src/features") / fdir / target_p).lexically_normal().generic_string());
                }
            }
            for (const auto& cand : search_candidates) {
                auto found = index_by_rel.find(cand);
                if (found != index_by_rel.end()) {
                    file_adj[sf.rel_path].insert(files[found->second].rel_path);
                    break;
                }
                auto found_ci = index_by_rel_lower.find(to_lower_ascii(cand));
                if (found_ci != index_by_rel_lower.end()) {
                    file_adj[sf.rel_path].insert(files[found_ci->second].rel_path);
                    break;
                }
            }
        }
    }

    std::map<std::string, std::pair<std::filesystem::file_time_type, std::string>> newest_hdr_by_mod;
    for (const auto& sf : files) {
        if (!sf.is_header) continue;
        std::string mod;
        if (sf.zone == "framework")
            mod = "framework";
        else if (sf.zone == "app")
            mod = "app";
        else if (sf.zone == "features" && !sf.feature.empty())
            mod = "feature:" + sf.feature;
        else
            continue;

        auto mt_it = mtime_by_rel.find(sf.rel_path);
        if (mt_it == mtime_by_rel.end()) continue;
        auto it = newest_hdr_by_mod.find(mod);
        if (it == newest_hdr_by_mod.end() || mt_it->second > it->second.first) {
            newest_hdr_by_mod[mod] = {mt_it->second, sf.rel_path};
        }
    }

    for (const auto& sf : files) {
        if (sf.is_header) continue;
        std::string mod;
        if (sf.zone == "framework")
            mod = "framework";
        else if (sf.zone == "app") {
            if (!require_app_objs) continue;
            mod = "app";
        } else if (sf.zone == "features" && !sf.feature.empty()) {
            mod = "feature:" + sf.feature;
        } else {
            continue;
        }

        std::string stem_lower = to_lower_ascii(std::filesystem::path(sf.rel_path).stem().string());
        if (source_by_stem[stem_lower].size() > 1) {
            out.push_back({"ARCH-002", sf.rel_path, 0, 0,
                           "Source filename stem '" + std::filesystem::path(sf.rel_path).stem().string() +
                               "' is not unique; cannot unambiguously verify compiled object.",
                           "Give every production source file a unique case-insensitive filename stem."});
            continue;
        }

        auto found = objs_by_mod_and_stem.find({mod, stem_lower});
        if (found == objs_by_mod_and_stem.end() || found->second.empty()) {
            out.push_back({"GOV-014", sf.rel_path, 0, 0,
                           "Missing compiled object for " + sf.rel_path + " in " + build_dir + " (failing closed).",
                           "Build all translation units with 'make' before running --scan."});
            continue;
        }
        if (found->second.size() > 1) continue;

        const auto& obj_path = found->second.front();
        std::string obj_rel = obj_path.lexically_relative(root).generic_string();

        auto src_mt_it = mtime_by_rel.find(sf.rel_path);
        if (src_mt_it == mtime_by_rel.end()) continue;

        ec.clear();
        auto obj_mtime = std::filesystem::last_write_time(obj_path, ec);
        if (ec) {
            out.push_back({"GOV-014", obj_rel, 0, 0,
                           "Failed to read compiled object timestamp (failing closed): " + ec.message(),
                           "Restore file permissions."});
            continue;
        }

        if (obj_mtime < src_mt_it->second) {
            out.push_back(
                {"GOV-014", obj_rel, 0, 0,
                 "Stale compiled object " + obj_rel + " is older than source " + sf.rel_path + " (failing closed).",
                 "Rebuild with 'make' so nm symbol isolation verifies current sources."});
            continue;
        }

        std::set<std::string> visited;
        std::vector<std::string> queue;
        visited.insert(sf.rel_path);
        queue.push_back(sf.rel_path);
        bool reported_stale_dep = false;
        size_t q_idx = 0;
        while (q_idx < queue.size()) {
            std::string cur = queue[q_idx++];
            auto adj_it = file_adj.find(cur);
            if (adj_it == file_adj.end()) continue;
            for (const auto& dep : adj_it->second) {
                if (visited.insert(dep).second) {
                    queue.push_back(dep);
                    auto dep_mt = mtime_by_rel.find(dep);
                    if (dep_mt != mtime_by_rel.end() && obj_mtime < dep_mt->second) {
                        std::string msg = "Stale compiled object ";
                        msg += obj_rel;
                        msg += " is older than included dependency ";
                        msg += dep;
                        msg += " (failing closed).";
                        out.push_back({"GOV-014", obj_rel, 0, 0, msg,
                                       "Rebuild all affected translation units with 'make clean && make' before "
                                       "running --scan."});
                        reported_stale_dep = true;
                    }
                }
            }
        }

        if (!reported_stale_dep) {
            auto hdr_it = newest_hdr_by_mod.find(mod);
            if (hdr_it != newest_hdr_by_mod.end() && obj_mtime < hdr_it->second.first) {
                std::string msg = "Stale compiled object ";
                msg += obj_rel;
                msg += " is older than module header ";
                msg += hdr_it->second.second;
                msg += " (failing closed).";
                out.push_back({"GOV-014", obj_rel, 0, 0, msg,
                               "Rebuild with 'make' so nm symbol isolation verifies current headers."});
            }
        }
    }

    return out;
}

}
