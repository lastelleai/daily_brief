#include "format_gate.hpp"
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
#include <set>
#include <sstream>

namespace lastelle {

namespace {

struct ToolLookup {
    std::string explicit_path;
    std::string preferred_abs;
    std::string fallback_name;
};

struct ExecResult {
    int exit_code = 1;
    bool signaled = false;
    bool spawn_failed = false;
    std::string output;
};

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool is_cpp_file(const std::filesystem::path& p) {
    std::string ext = to_lower_ascii(p.extension().string());
    return ext == ".c" || ext == ".cc" || ext == ".cpp" || ext == ".cxx" || ext == ".h" || ext == ".hh" ||
           ext == ".hpp" || ext == ".hxx" || ext == ".inl" || ext == ".ipp" || ext == ".tpp";
}

bool is_format_override_filename(const std::string& fname) {
    std::string low = to_lower_ascii(fname);
    return low == ".clang-format" || low == "_clang-format" || low == ".clang-format-ignore";
}

bool is_executable_file(const std::filesystem::path& p) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(p, ec) || ec) return false;
    return access(p.c_str(), X_OK) == 0;
}

std::string resolve_tool_binary(const ToolLookup& spec) {
    if (!spec.explicit_path.empty()) {
        if (is_executable_file(spec.explicit_path)) return spec.explicit_path;
        return {};
    }
    if (is_executable_file(spec.preferred_abs)) return spec.preferred_abs;
    const char* path_env = std::getenv("PATH");
    if (!path_env) return {};
    std::istringstream iss(path_env);
    std::string dir;
    while (std::getline(iss, dir, ':')) {
        if (dir.empty()) continue;
        std::filesystem::path candidate = std::filesystem::path(dir) / spec.fallback_name;
        if (is_executable_file(candidate)) return candidate.string();
    }
    return {};
}

bool has_multiple_hardlinks(const std::filesystem::path& p, bool& stat_failed) {
    struct stat st{};
    if (lstat(p.c_str(), &st) != 0) {
        stat_failed = true;
        return false;
    }
    stat_failed = false;
    return st.st_nlink > 1;
}

ExecResult run_exec_capture(const std::vector<std::string>& argv) {
    ExecResult res;
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        res.spawn_failed = true;
        return res;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        res.spawn_failed = true;
        return res;
    }
    if (pid == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0 || dup2(pipefd[1], STDERR_FILENO) < 0) _exit(126);
        close(pipefd[1]);
        std::vector<char*> cargs;
        cargs.reserve(argv.size() + 1);
        for (const auto& arg : argv) {
            cargs.push_back(const_cast<char*>(arg.c_str()));
        }
        cargs.push_back(nullptr);
        execv(cargs[0], cargs.data());
        _exit(127);
    }
    close(pipefd[1]);
    char buf[4096];
    while (true) {
        ssize_t n = read(pipefd[0], buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            res.spawn_failed = true;
            break;
        }
        if (n == 0) break;
        res.output.append(buf, static_cast<size_t>(n));
    }
    close(pipefd[0]);
    int status = 0;
    pid_t waited = -1;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited < 0) {
        res.spawn_failed = true;
        return res;
    }
    if (WIFEXITED(status)) {
        res.exit_code = WEXITSTATUS(status);
    } else {
        res.signaled = true;
        res.exit_code = 1;
    }
    return res;
}

bool verify_clang_format_identity(const std::string& bin_path) {
    ExecResult res = run_exec_capture({bin_path, "--version"});
    if (res.spawn_failed || res.signaled || res.exit_code != 0) return false;
    return res.output.find("clang-format version") != std::string::npos;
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

std::string strip_cpp_string_literals(const std::string& src) {
    std::string out;
    out.reserve(src.size());
    const size_t n = src.size();
    size_t i = 0;
    bool in_line_comment = false;
    bool in_block_comment = false;
    char quote = '\0';

    while (i < n) {
        char ch = src[i];
        char nxt = (i + 1 < n) ? src[i + 1] : '\0';

        if (in_line_comment) {
            out.push_back(ch);
            if (ch == '\n') in_line_comment = false;
            ++i;
            continue;
        }

        if (in_block_comment) {
            out.push_back(ch);
            if (ch == '*' && nxt == '/') {
                out.push_back(nxt);
                in_block_comment = false;
                i += 2;
                continue;
            }
            ++i;
            continue;
        }

        if (quote != '\0') {
            if (ch == '\\' && i + 1 < n) {
                out.push_back(' ');
                out.push_back(src[i + 1] == '\n' ? '\n' : ' ');
                i += 2;
                continue;
            }
            if (ch == quote || ch == '\n') quote = '\0';
            out.push_back(ch == '\n' ? '\n' : ' ');
            ++i;
            continue;
        }

        if (ch == '/' && nxt == '/') {
            in_line_comment = true;
            out.push_back(ch);
            out.push_back(nxt);
            i += 2;
            continue;
        }

        if (ch == '/' && nxt == '*') {
            in_block_comment = true;
            out.push_back(ch);
            out.push_back(nxt);
            i += 2;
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
                        out.push_back(src[i] == '\n' ? '\n' : ' ');
                        ++i;
                    }
                    continue;
                }
            }
        }

        if (ch == '"' || ch == '\'') {
            quote = ch;
            out.push_back(' ');
            ++i;
            continue;
        }

        out.push_back(ch);
        ++i;
    }

    return out;
}

void collect_cpp_files_strict(const std::filesystem::path& repo_root, std::set<std::filesystem::path>& out_files,
                              const std::filesystem::path& cur_dir, std::vector<Diagnostic>& diags) {
    std::error_code ec;
    std::filesystem::directory_iterator it(cur_dir, ec);
    if (ec) {
        std::string rel = cur_dir.lexically_relative(repo_root).generic_string();
        diags.push_back({"GOV-014", rel, 0, 0,
                         "Unable to traverse directory during formatting check (failing closed): " + ec.message(),
                         "Restore read permissions."});
        return;
    }
    std::filesystem::directory_iterator end;
    while (it != end) {
        std::filesystem::path entry_path = it->path();
        std::string rel = entry_path.lexically_relative(repo_root).generic_string();
        std::string fname = entry_path.filename().string();

        ec.clear();
        bool is_link = it->is_symlink(ec);
        if (ec) {
            diags.push_back({"GOV-014", rel, 0, 0,
                             "Unable to inspect entry during formatting check (failing closed): " + ec.message(),
                             "Restore read permissions."});
        } else if (is_link) {
            diags.push_back({"ARCH-002", rel, 0, 0, "Symlink prohibited inside governed source/test tree.",
                             "Replace symlink with a regular file."});
        } else {
            ec.clear();
            bool is_dir = it->is_directory(ec);
            if (ec) {
                diags.push_back(
                    {"GOV-014", rel, 0, 0,
                     "Unable to inspect directory during formatting check (failing closed): " + ec.message(),
                     "Restore read permissions."});
            } else if (is_dir) {
                collect_cpp_files_strict(repo_root, out_files, entry_path, diags);
            } else {
                ec.clear();
                bool is_reg = it->is_regular_file(ec);
                if (ec) {
                    diags.push_back({"GOV-014", rel, 0, 0,
                                     "Unable to inspect file during formatting check (failing closed): " + ec.message(),
                                     "Restore read permissions."});
                } else if (is_reg) {
                    if (is_format_override_filename(fname)) {
                        diags.push_back({"GOV-012", rel, 0, 0,
                                         "Unauthorized local clang-format override or ignore file prohibited: " + rel,
                                         "Remove local override; formatting is enforced by the canonical style."});
                    } else if (is_cpp_file(entry_path)) {
                        bool stat_failed = false;
                        if (has_multiple_hardlinks(entry_path, stat_failed)) {
                            diags.push_back({"ARCH-002", rel, 0, 0,
                                             "Hardlinked file prohibited inside governed source/test tree.",
                                             "Replace hardlink with an independent file."});
                        } else if (stat_failed) {
                            diags.push_back({"GOV-014", rel, 0, 0,
                                             "Unable to stat file during formatting check (failing closed).",
                                             "Restore file permissions."});
                        }
                        std::ifstream ifs(entry_path, std::ios::binary);
                        if (!ifs) {
                            diags.push_back({"GOV-014", rel, 0, 0,
                                             "Unreadable C/C++ file during formatting check (failing closed).",
                                             "Restore read permissions."});
                        } else {
                            std::ostringstream ss;
                            ss << ifs.rdbuf();
                            if (ifs.bad()) {
                                diags.push_back({"GOV-014", rel, 0, 0,
                                                 "Failed reading C/C++ file during formatting check (failing closed).",
                                                 "Verify file integrity and permissions."});
                            } else {
                                std::string non_string = strip_cpp_string_literals(ss.str());
                                std::string marker = std::string("clang-format ") + "off";
                                if (non_string.find(marker) != std::string::npos) {
                                    diags.push_back({"GOV-012", rel, 0, 0,
                                                     "Formatting suppression directive prohibited.",
                                                     "Remove formatting suppression and format code cleanly."});
                                }
                                out_files.insert(entry_path);
                            }
                        }
                    }
                }
            }
        }

        ec.clear();
        it.increment(ec);
        if (ec) {
            diags.push_back({"GOV-014", rel, 0, 0,
                             "Directory traversal failed during formatting check (failing closed): " + ec.message(),
                             "Restore read permissions."});
            break;
        }
    }
}

std::string first_diagnostic_line(const std::string& output) {
    std::istringstream iss(output);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.find("error:") != std::string::npos || line.find("warning:") != std::string::npos) {
            return line;
        }
    }
    iss.clear();
    iss.str(output);
    while (std::getline(iss, line)) {
        if (!line.empty()) return line;
    }
    return "clang-format returned non-zero exit status";
}

}

std::string canonical_clang_format_style() {
    return "{BasedOnStyle: LLVM, Standard: c++20, IndentWidth: 4, ColumnLimit: 120, "
           "PointerAlignment: Left, AllowShortIfStatementsOnASingleLine: WithoutElse, "
           "AllowShortFunctionsOnASingleLine: Inline, NamespaceIndentation: None, "
           "FixNamespaceComments: false, BreakBeforeBraces: Attach, UseTab: Never, "
           "SortIncludes: CaseSensitive}";
}

std::vector<Diagnostic> check_repo_formatting(const std::string& repo_root, const FormatGateOptions& opts) {
    std::vector<Diagnostic> diags;
    std::error_code ec;
    std::filesystem::path raw_root(repo_root);
    if (!std::filesystem::exists(raw_root, ec) || ec || !std::filesystem::is_directory(raw_root, ec) || ec) {
        diags.push_back({"GOV-014", repo_root, 0, 0, "Invalid repository root for formatting check (failing closed).",
                         "Pass a valid repository directory path."});
        return diags;
    }

    std::filesystem::path root = std::filesystem::canonical(raw_root, ec);
    if (ec) {
        diags.push_back({"GOV-014", repo_root, 0, 0,
                         "Unable to canonicalize repository root (failing closed): " + ec.message(),
                         "Verify directory permissions."});
        return diags;
    }

    std::string cf_bin =
        resolve_tool_binary({opts.clang_format_bin, "/usr/local/opt/llvm/bin/clang-format", "clang-format"});
    if (cf_bin.empty() || !verify_clang_format_identity(cf_bin)) {
        diags.push_back({"GOV-014", "clang-format", 0, 0,
                         "Valid clang-format binary not found or failed --version verification (failing closed).",
                         "Install LLVM clang-format at /usr/local/opt/llvm/bin/clang-format or on PATH."});
        return diags;
    }

    for (const char* cfg_name : {".clang-format", "_clang-format", ".clang-format-ignore"}) {
        ec.clear();
        if (std::filesystem::exists(root / cfg_name, ec) && !ec) {
            diags.push_back(
                {"GOV-012", cfg_name, 0, 0,
                 std::string("Unauthorized local clang-format override or ignore file prohibited: ") + cfg_name,
                 "Remove local override; formatting is enforced by the canonical governance style."});
        }
    }

    std::filesystem::path src_dir = root / "src";
    ec.clear();
    std::filesystem::file_status src_st = std::filesystem::symlink_status(src_dir, ec);
    if (src_st.type() == std::filesystem::file_type::symlink) {
        diags.push_back({"ARCH-002", "src", 0, 0, "Top-level src/ directory cannot be a symlink.",
                         "Replace src symlink with a regular directory."});
        return diags;
    }
    if (ec || src_st.type() != std::filesystem::file_type::directory) {
        diags.push_back({"GOV-014", "src", 0, 0, "Missing src/ directory for formatting check (failing closed).",
                         "Ensure repository follows Dune layout with src/."});
        return diags;
    }

    std::set<std::filesystem::path> files;
    collect_cpp_files_strict(root, files, src_dir, diags);

    if (opts.include_tests) {
        std::filesystem::path tests_dir = root / "tests";
        ec.clear();
        std::filesystem::file_status tests_st = std::filesystem::symlink_status(tests_dir, ec);
        if (tests_st.type() == std::filesystem::file_type::symlink) {
            diags.push_back({"ARCH-002", "tests", 0, 0, "Top-level tests/ directory cannot be a symlink.",
                             "Replace tests symlink with a regular directory."});
        } else if (tests_st.type() == std::filesystem::file_type::not_found) {
            ec.clear();
        } else if (ec) {
            diags.push_back({"GOV-014", "tests", 0, 0,
                             "Unable to inspect tests/ directory (failing closed): " + ec.message(),
                             "Restore read permissions."});
        } else if (tests_st.type() == std::filesystem::file_type::directory) {
            collect_cpp_files_strict(root, files, tests_dir, diags);
        }
    }

    if (files.empty()) {
        diags.push_back({"GOV-014", "src", 0, 0, "No C/C++ files discovered for formatting check (failing closed).",
                         "Ensure C/C++ files exist under src/."});
        return diags;
    }

    std::string style_arg = "--style=" + canonical_clang_format_style();
    for (const auto& f : files) {
        std::string rel = f.lexically_relative(root).generic_string();
        ExecResult res =
            run_exec_capture({cf_bin, style_arg, "--dry-run", "--Werror", "--ferror-limit=0", "--verbose", f.string()});
        if (res.spawn_failed || res.signaled) {
            diags.push_back({"GOV-014", rel, 0, 0, "clang-format execution failed abnormally (failing closed).",
                             "Verify clang-format installation and permissions."});
        } else if (res.exit_code != 0) {
            diags.push_back({"GOV-014", rel, 0, 0, "Formatting violation: " + first_diagnostic_line(res.output),
                             "Run clang-format with the canonical governance style on " + rel + "."});
        } else if (res.output.find("Formatting [1/1] " + f.string()) == std::string::npos) {
            diags.push_back({"GOV-014", rel, 0, 0,
                             "clang-format skipped file without processing it (possible .clang-format-ignore; failing "
                             "closed).",
                             "Remove any .clang-format-ignore in this repository or parent directories."});
        }
    }

    return diags;
}

}
