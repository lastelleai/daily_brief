#include "fs_gate.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <set>
#include <utility>

namespace lastelle {

namespace {

constexpr size_t kMaxShellAstDepth = 8;

std::string normalize_slashes(std::string p) {
    for (char& c : p) {
        if (c == '\\') c = '/';
    }
    while (p.size() >= 2 && p[0] == '.' && p[1] == '/') {
        p = p.substr(2);
    }
    return p;
}

std::string lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

std::string lower_ext(const std::string& path) {
    return lower_ascii(std::filesystem::path(path).extension().string());
}

struct PathContainment {
    std::filesystem::path candidate;
    std::filesystem::path root;
};

bool resolve_path_follow_symlinks(const std::filesystem::path& input, std::filesystem::path& out_path) {
    std::vector<std::string> pending;
    for (const auto& part : input) {
        std::string s = part.string();
        if (!s.empty()) pending.push_back(std::move(s));
    }
    std::filesystem::path cur;
    size_t idx = 0;
    int hops = 0;
    while (idx < pending.size()) {
        const std::string& comp = pending[idx++];
        if (comp == "/") {
            cur = "/";
            continue;
        }
        if (comp == ".") continue;
        if (comp == "..") {
            if (cur.has_parent_path() && cur != "/") cur = cur.parent_path();
            continue;
        }
        cur /= comp;
        std::error_code ec;
        auto st = std::filesystem::symlink_status(cur, ec);
        if (!ec && std::filesystem::is_symlink(st)) {
            if (++hops > 40) return false;
            std::filesystem::path target = std::filesystem::read_symlink(cur, ec);
            if (ec || target.empty()) return false;
            std::filesystem::path base = target.is_absolute() ? target : (cur.parent_path() / target);
            std::vector<std::string> next_pending;
            for (const auto& bp : base) {
                std::string bs = bp.string();
                if (!bs.empty()) next_pending.push_back(std::move(bs));
            }
            next_pending.insert(next_pending.end(), pending.begin() + static_cast<std::ptrdiff_t>(idx), pending.end());
            pending = std::move(next_pending);
            cur.clear();
            idx = 0;
        }
    }
    std::error_code ec;
    std::filesystem::path wc = std::filesystem::weakly_canonical(cur, ec);
    out_path = (!ec && !wc.empty()) ? wc.lexically_normal() : cur.lexically_normal();
    return !out_path.empty();
}

bool is_path_within(const PathContainment& check) {
    if (check.candidate.native().find('\0') != std::string::npos ||
        check.root.native().find('\0') != std::string::npos) {
        return false;
    }
    std::error_code ec;
    std::filesystem::path norm_root = std::filesystem::weakly_canonical(check.root, ec).lexically_normal();
    if (ec || norm_root.empty()) return false;
    std::filesystem::path raw_cand = check.candidate.is_absolute() ? check.candidate : (norm_root / check.candidate);
    std::filesystem::path norm_cand;
    if (!resolve_path_follow_symlinks(raw_cand, norm_cand)) return false;

    auto root_it = norm_root.begin();
    auto cand_it = norm_cand.begin();
    for (; root_it != norm_root.end(); ++root_it, ++cand_it) {
        if (cand_it == norm_cand.end() || *cand_it != *root_it) return false;
    }
    return true;
}

std::string compute_relative(const std::filesystem::path& target_path, const std::string& workspace_root) {
    if (workspace_root.empty()) return normalize_slashes(target_path.string());
    std::error_code ec;
    std::filesystem::path root = std::filesystem::weakly_canonical(workspace_root, ec).lexically_normal();
    std::filesystem::path raw_cand = target_path.is_absolute() ? target_path : (root / target_path);
    std::filesystem::path resolved;
    std::filesystem::path cand =
        resolve_path_follow_symlinks(raw_cand, resolved) ? resolved : raw_cand.lexically_normal();
    std::filesystem::path rel = cand.lexically_relative(root);
    return normalize_slashes(rel.string());
}

bool is_protected_prefix_rel(const std::string& rel, const Policy& policy) {
    std::string low_rel = lower_ascii(rel);
    for (const auto& prefix : policy.protected_path_prefixes) {
        std::string low_pref = lower_ascii(prefix);
        if (low_rel.rfind(low_pref, 0) == 0 || low_rel + "/" == low_pref) return true;
    }
    return false;
}

bool is_protected_exact_rel(const std::string& rel, const Policy& policy) {
    std::string low_rel = lower_ascii(rel);
    for (const auto& exact : policy.protected_exact_files) {
        if (low_rel == lower_ascii(exact)) return true;
    }
    return false;
}

bool is_tool_override_rel(const std::string& rel) {
    std::string low_rel = lower_ascii(rel);
    if (low_rel == ".git/config") return true;
    std::string low_base = lower_ascii(std::filesystem::path(rel).filename().string());
    return low_base == ".clang-format" || low_base == "_clang-format" || low_base == ".clang-format-ignore" ||
           low_base == ".clang-tidy";
}

bool is_protected_relative(const std::string& rel, const Policy& policy) {
    return is_protected_exact_rel(rel, policy) || is_protected_prefix_rel(rel, policy);
}

enum class ShellTokKind : std::uint8_t { Word, ControlOp, RedirOp };

struct ShellToken {
    ShellTokKind kind = ShellTokKind::Word;
    std::string text;
    bool has_expansion = false;
    bool quoted_or_escaped = false;
    std::vector<std::string> subst_scripts;
};

struct ShellRedir {
    std::string op;
    ShellToken target;
};

enum class ShellNodeKind : std::uint8_t { Simple, Group };

struct ShellNode {
    ShellNodeKind kind = ShellNodeKind::Simple;
    std::vector<ShellToken> assignments;
    std::vector<ShellToken> words;
    std::vector<ShellNode> children;
    std::vector<ShellRedir> redirs;
    bool piped_stdin = false;
};

int hex_digit_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

bool is_shell_ident_start(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

bool is_shell_ident_char(char c) {
    return is_shell_ident_start(c) || (c >= '0' && c <= '9');
}

bool is_env_assignment_word(const ShellToken& tok) {
    if (tok.quoted_or_escaped) return false;
    size_t eq = tok.text.find('=');
    if (eq == std::string::npos || eq == 0) return false;
    if (!is_shell_ident_start(tok.text[0])) return false;
    for (size_t i = 1; i < eq; ++i) {
        if (!is_shell_ident_char(tok.text[i])) return false;
    }
    return true;
}

bool extract_paren_balanced(const std::string& src, size_t open_paren_idx, size_t& close_idx_out, std::string& inner) {
    size_t i = open_paren_idx + 1;
    int depth = 1;
    while (i < src.size() && depth > 0) {
        char c = src[i];
        if (c == '\\') {
            if (i + 1 >= src.size()) return false;
            i += 2;
            continue;
        }
        if (c == '\'') {
            ++i;
            while (i < src.size() && src[i] != '\'')
                ++i;
            if (i >= src.size()) return false;
            ++i;
            continue;
        }
        if (c == '"') {
            ++i;
            while (i < src.size() && src[i] != '"') {
                if (src[i] == '\\') {
                    if (i + 1 >= src.size()) return false;
                    i += 2;
                } else {
                    ++i;
                }
            }
            if (i >= src.size()) return false;
            ++i;
            continue;
        }
        if (c == '(') {
            ++depth;
        } else if (c == ')') {
            --depth;
            if (depth == 0) {
                inner = src.substr(open_paren_idx + 1, i - (open_paren_idx + 1));
                close_idx_out = i;
                return true;
            }
        }
        ++i;
    }
    return false;
}

bool extract_backtick_script(const std::string& src, size_t open_idx, size_t& close_idx_out, std::string& inner) {
    size_t i = open_idx + 1;
    std::string out;
    while (i < src.size()) {
        char c = src[i];
        if (c == '\\' && i + 1 < src.size()) {
            char nxt = src[i + 1];
            if (nxt == '`' || nxt == '$' || nxt == '\\') {
                out.push_back(nxt);
                i += 2;
                continue;
            }
        }
        if (c == '`') {
            inner = std::move(out);
            close_idx_out = i;
            return true;
        }
        out.push_back(c);
        ++i;
    }
    return false;
}

bool consume_dollar_construct(const std::string& src, size_t dollar_idx, size_t& next_idx_out, ShellToken& tok) {
    if (dollar_idx + 1 >= src.size()) {
        tok.text.push_back('$');
        next_idx_out = dollar_idx + 1;
        return true;
    }
    char nxt = src[dollar_idx + 1];
    if (nxt == '(') {
        if (dollar_idx + 2 < src.size() && src[dollar_idx + 2] == '(') {
            size_t close_outer = 0;
            std::string expr;
            if (!extract_paren_balanced(src, dollar_idx + 1, close_outer, expr)) return false;
            if (expr.empty() || expr.back() != ')') return false;
            expr.pop_back();
            for (size_t k = 0; k < expr.size(); ++k) {
                if (expr[k] == '$' && k + 1 < expr.size() && expr[k + 1] == '(') {
                    size_t sub_close = 0;
                    std::string sub_in;
                    if (!extract_paren_balanced(expr, k + 1, sub_close, sub_in)) return false;
                    tok.subst_scripts.push_back(std::move(sub_in));
                    k = sub_close;
                } else if (expr[k] == '`') {
                    size_t bt_close = 0;
                    std::string bt_in;
                    if (!extract_backtick_script(expr, k, bt_close, bt_in)) return false;
                    tok.subst_scripts.push_back(std::move(bt_in));
                    k = bt_close;
                }
            }
            tok.has_expansion = true;
            tok.text += "$((arith))";
            next_idx_out = close_outer + 1;
            return true;
        }
        size_t close_idx = 0;
        std::string inner;
        if (!extract_paren_balanced(src, dollar_idx + 1, close_idx, inner)) return false;
        tok.has_expansion = true;
        tok.subst_scripts.push_back(std::move(inner));
        tok.text += "$(subst)";
        next_idx_out = close_idx + 1;
        return true;
    }
    if (nxt == '{') {
        size_t i = dollar_idx + 2;
        int depth = 1;
        while (i < src.size() && depth > 0) {
            if (src[i] == '\\') {
                if (i + 1 >= src.size()) return false;
                i += 2;
                continue;
            }
            if (src[i] == '$' && i + 1 < src.size() && src[i + 1] == '(') {
                size_t sub_close = 0;
                std::string sub_in;
                if (!extract_paren_balanced(src, i + 1, sub_close, sub_in)) return false;
                tok.subst_scripts.push_back(std::move(sub_in));
                i = sub_close + 1;
                continue;
            }
            if (src[i] == '{')
                ++depth;
            else if (src[i] == '}')
                --depth;
            ++i;
        }
        if (depth != 0) return false;
        tok.has_expansion = true;
        tok.text += src.substr(dollar_idx, i - dollar_idx);
        next_idx_out = i;
        return true;
    }
    if (is_shell_ident_start(nxt)) {
        size_t i = dollar_idx + 2;
        while (i < src.size() && is_shell_ident_char(src[i]))
            ++i;
        tok.has_expansion = true;
        tok.text += src.substr(dollar_idx, i - dollar_idx);
        next_idx_out = i;
        return true;
    }
    if ((nxt >= '0' && nxt <= '9') || nxt == '@' || nxt == '*' || nxt == '#' || nxt == '?' || nxt == '$' ||
        nxt == '!' || nxt == '-') {
        tok.has_expansion = true;
        tok.text += src.substr(dollar_idx, 2);
        next_idx_out = dollar_idx + 2;
        return true;
    }
    tok.text.push_back('$');
    next_idx_out = dollar_idx + 1;
    return true;
}

bool consume_ansi_c_quote(const std::string& src, size_t quote_idx, size_t& next_idx_out, ShellToken& tok) {
    tok.quoted_or_escaped = true;
    size_t i = quote_idx + 1;
    while (i < src.size()) {
        char c = src[i];
        if (c == '\'') {
            next_idx_out = i + 1;
            return true;
        }
        if (c != '\\') {
            tok.text.push_back(c);
            ++i;
            continue;
        }
        if (i + 1 >= src.size()) return false;
        char esc = src[i + 1];
        i += 2;
        if (esc == 'x' || esc == 'X') {
            if (i >= src.size() || hex_digit_val(src[i]) < 0) return false;
            int val = hex_digit_val(src[i++]);
            if (i < src.size() && hex_digit_val(src[i]) >= 0) {
                val = (val * 16) + hex_digit_val(src[i++]);
            }
            if (val == 0) return false;
            tok.text.push_back(static_cast<char>(val));
        } else if (esc >= '0' && esc <= '7') {
            int val = esc - '0';
            for (int k = 0; k < 2 && i < src.size() && src[i] >= '0' && src[i] <= '7'; ++k) {
                val = (val * 8) + (src[i++] - '0');
            }
            if (val == 0) return false;
            tok.text.push_back(static_cast<char>(val & 0xFF));
        } else if (esc == 'n') {
            tok.text.push_back('\n');
        } else if (esc == 'r') {
            tok.text.push_back('\r');
        } else if (esc == 't') {
            tok.text.push_back('\t');
        } else {
            tok.text.push_back(esc);
        }
    }
    return false;
}

bool tokenize_shell(const std::string& src, std::vector<ShellToken>& out_tokens, std::string& err_msg) {
    if (src.find('\0') != std::string::npos) {
        err_msg = "Embedded NUL byte prohibited in shell command (failing closed).";
        return false;
    }
    struct HeredocPending {
        std::string delim;
        bool quoted = false;
    };
    std::vector<HeredocPending> pending_heredocs;

    size_t i = 0;
    const size_t n = src.size();
    while (i < n) {
        char c = src[i];
        if (c == ' ' || c == '\t' || c == '\r') {
            ++i;
            continue;
        }
        if (c == '\\' && i + 1 < n && src[i + 1] == '\n') {
            i += 2;
            continue;
        }
        if (c == '#') {
            while (i < n && src[i] != '\n')
                ++i;
            continue;
        }
        if (c == '\n') {
            out_tokens.push_back({ShellTokKind::ControlOp, "\n", false, false, {}});
            ++i;
            for (const auto& hd : pending_heredocs) {
                std::string body;
                bool matched_end = false;
                while (i < n) {
                    size_t line_end = src.find('\n', i);
                    std::string line = (line_end == std::string::npos) ? src.substr(i) : src.substr(i, line_end - i);
                    i = (line_end == std::string::npos) ? n : (line_end + 1);
                    std::string cmp = line;
                    while (!cmp.empty() && cmp.front() == '\t')
                        cmp.erase(cmp.begin());
                    if (cmp == hd.delim) {
                        matched_end = true;
                        break;
                    }
                    body += line;
                    body.push_back('\n');
                }
                if (!matched_end) {
                    err_msg = "Unterminated here-document in shell command (failing closed).";
                    return false;
                }
                if (!hd.quoted) {
                    ShellToken hd_tok;
                    for (size_t k = 0; k < body.size();) {
                        if (body[k] == '\\' && k + 1 < body.size()) {
                            k += 2;
                        } else if (body[k] == '$') {
                            size_t nxt_k = 0;
                            if (!consume_dollar_construct(body, k, nxt_k, hd_tok)) {
                                err_msg = "Malformed expansion inside here-document (failing closed).";
                                return false;
                            }
                            k = nxt_k;
                        } else if (body[k] == '`') {
                            size_t bt_close = 0;
                            std::string bt_in;
                            if (!extract_backtick_script(body, k, bt_close, bt_in)) {
                                err_msg = "Unterminated backtick inside here-document (failing closed).";
                                return false;
                            }
                            hd_tok.subst_scripts.push_back(std::move(bt_in));
                            k = bt_close + 1;
                        } else {
                            ++k;
                        }
                    }
                    if (!hd_tok.subst_scripts.empty()) {
                        out_tokens.back().subst_scripts.insert(out_tokens.back().subst_scripts.end(),
                                                               hd_tok.subst_scripts.begin(),
                                                               hd_tok.subst_scripts.end());
                    }
                }
            }
            pending_heredocs.clear();
            continue;
        }

        if ((c == '<' || c == '>') && i + 1 < n && src[i + 1] == '(') {
            size_t close_idx = 0;
            std::string inner;
            if (!extract_paren_balanced(src, i + 1, close_idx, inner)) {
                err_msg = "Unterminated process substitution in shell command (failing closed).";
                return false;
            }
            ShellToken ptok{ShellTokKind::Word, std::string(1, c) + "(procsub)", true, false, {std::move(inner)}};
            out_tokens.push_back(std::move(ptok));
            i = close_idx + 1;
            continue;
        }

        if (c == ';' || c == '(' || c == ')') {
            out_tokens.push_back({ShellTokKind::ControlOp, std::string(1, c), false, false, {}});
            ++i;
            continue;
        }
        if (c == '|') {
            if (i + 1 < n && src[i + 1] == '|') {
                out_tokens.push_back({ShellTokKind::ControlOp, "||", false, false, {}});
                i += 2;
            } else if (i + 1 < n && src[i + 1] == '&') {
                out_tokens.push_back({ShellTokKind::ControlOp, "|&", false, false, {}});
                i += 2;
            } else {
                out_tokens.push_back({ShellTokKind::ControlOp, "|", false, false, {}});
                ++i;
            }
            continue;
        }
        if (c == '&') {
            if (i + 1 < n && src[i + 1] == '&') {
                out_tokens.push_back({ShellTokKind::ControlOp, "&&", false, false, {}});
                i += 2;
            } else if (i + 1 < n && src[i + 1] == '>') {
                if (i + 2 < n && src[i + 2] == '>') {
                    out_tokens.push_back({ShellTokKind::RedirOp, "&>>", false, false, {}});
                    i += 3;
                } else {
                    out_tokens.push_back({ShellTokKind::RedirOp, "&>", false, false, {}});
                    i += 2;
                }
            } else {
                out_tokens.push_back({ShellTokKind::ControlOp, "&", false, false, {}});
                ++i;
            }
            continue;
        }

        size_t fd_end = i;
        while (fd_end < n && src[fd_end] >= '0' && src[fd_end] <= '9')
            ++fd_end;
        if (fd_end < n && (src[fd_end] == '<' || src[fd_end] == '>')) {
            char rc = src[fd_end];
            std::string op;
            size_t op_end = fd_end + 1;
            if (rc == '>') {
                if (op_end < n && (src[op_end] == '>' || src[op_end] == '|' || src[op_end] == '&')) {
                    op = src.substr(fd_end, 2);
                    ++op_end;
                } else {
                    op = ">";
                }
            } else {
                if (op_end < n && src[op_end] == '<') {
                    if (op_end + 1 < n && src[op_end + 1] == '<') {
                        op = "<<<";
                        op_end += 2;
                    } else if (op_end + 1 < n && src[op_end + 1] == '-') {
                        op = "<<-";
                        op_end += 2;
                    } else {
                        op = "<<";
                        ++op_end;
                    }
                } else if (op_end < n && (src[op_end] == '>' || src[op_end] == '&')) {
                    op = src.substr(fd_end, 2);
                    ++op_end;
                } else {
                    op = "<";
                }
            }
            out_tokens.push_back({ShellTokKind::RedirOp, op, false, false, {}});
            i = op_end;
            continue;
        }

        ShellToken word;
        word.kind = ShellTokKind::Word;
        while (i < n) {
            char wc = src[i];
            if (wc == ' ' || wc == '\t' || wc == '\r' || wc == '\n' || wc == ';' || wc == '|' || wc == '&' ||
                wc == '(' || wc == ')' || wc == '<' || wc == '>') {
                break;
            }
            if (wc == '\\') {
                if (i + 1 >= n) {
                    err_msg = "Trailing unescaped backslash in shell command (failing closed).";
                    return false;
                }
                if (src[i + 1] == '\n') {
                    i += 2;
                    continue;
                }
                word.quoted_or_escaped = true;
                word.text.push_back(src[i + 1]);
                i += 2;
                continue;
            }
            if (wc == '\'') {
                word.quoted_or_escaped = true;
                size_t close_q = src.find('\'', i + 1);
                if (close_q == std::string::npos) {
                    err_msg = "Unterminated single-quoted string in shell command (failing closed).";
                    return false;
                }
                word.text += src.substr(i + 1, close_q - (i + 1));
                i = close_q + 1;
                continue;
            }
            if (wc == '$' && i + 1 < n && src[i + 1] == '\'') {
                size_t nxt_i = 0;
                if (!consume_ansi_c_quote(src, i + 1, nxt_i, word)) {
                    err_msg = "Invalid or unterminated ANSI-C $'...' string in shell command (failing closed).";
                    return false;
                }
                i = nxt_i;
                continue;
            }
            if (wc == '"') {
                word.quoted_or_escaped = true;
                ++i;
                bool closed_dq = false;
                while (i < n) {
                    char dc = src[i];
                    if (dc == '"') {
                        ++i;
                        closed_dq = true;
                        break;
                    }
                    if (dc == '\\') {
                        if (i + 1 >= n) {
                            err_msg = "Unterminated escape in double-quoted shell string (failing closed).";
                            return false;
                        }
                        char dn = src[i + 1];
                        if (dn == '\n') {
                            i += 2;
                        } else if (dn == '"' || dn == '\\' || dn == '$' || dn == '`') {
                            word.text.push_back(dn);
                            i += 2;
                        } else {
                            word.text.push_back('\\');
                            word.text.push_back(dn);
                            i += 2;
                        }
                        continue;
                    }
                    if (dc == '$') {
                        size_t nxt_i = 0;
                        if (!consume_dollar_construct(src, i, nxt_i, word)) {
                            err_msg = "Malformed $ expansion in double-quoted shell string (failing closed).";
                            return false;
                        }
                        i = nxt_i;
                        continue;
                    }
                    if (dc == '`') {
                        size_t bt_close = 0;
                        std::string bt_in;
                        if (!extract_backtick_script(src, i, bt_close, bt_in)) {
                            err_msg = "Unterminated backtick command substitution in double quotes (failing closed).";
                            return false;
                        }
                        word.has_expansion = true;
                        word.subst_scripts.push_back(std::move(bt_in));
                        word.text += "`subst`";
                        i = bt_close + 1;
                        continue;
                    }
                    word.text.push_back(dc);
                    ++i;
                }
                if (!closed_dq) {
                    err_msg = "Unterminated double-quoted string in shell command (failing closed).";
                    return false;
                }
                continue;
            }
            if (wc == '$') {
                size_t nxt_i = 0;
                if (!consume_dollar_construct(src, i, nxt_i, word)) {
                    err_msg = "Malformed or unterminated $ expansion in shell command (failing closed).";
                    return false;
                }
                i = nxt_i;
                continue;
            }
            if (wc == '`') {
                size_t bt_close = 0;
                std::string bt_in;
                if (!extract_backtick_script(src, i, bt_close, bt_in)) {
                    err_msg = "Unterminated backtick command substitution in shell command (failing closed).";
                    return false;
                }
                word.has_expansion = true;
                word.subst_scripts.push_back(std::move(bt_in));
                word.text += "`subst`";
                i = bt_close + 1;
                continue;
            }
            word.text.push_back(wc);
            ++i;
        }

        if (!out_tokens.empty() && out_tokens.back().kind == ShellTokKind::RedirOp &&
            (out_tokens.back().text == "<<" || out_tokens.back().text == "<<-")) {
            pending_heredocs.push_back({word.text, word.quoted_or_escaped});
        }
        out_tokens.push_back(std::move(word));
    }

    if (!pending_heredocs.empty()) {
        err_msg = "Missing here-document body in shell command (failing closed).";
        return false;
    }
    return true;
}

class ShellParser {
  public:
    explicit ShellParser(const std::vector<ShellToken>& tokens) : tokens_(tokens) {}

    bool parse_script(std::vector<ShellNode>& out, std::string& err) {
        if (!parse_list(out, "", err)) return false;
        if (pos_ < tokens_.size()) {
            err = "Unexpected token '" + tokens_[pos_].text + "' in shell AST (failing closed).";
            return false;
        }
        return true;
    }

  private:
    const std::vector<ShellToken>& tokens_;
    size_t pos_ = 0;
    size_t depth_ = 0;

    bool at_end() const { return pos_ >= tokens_.size(); }
    const ShellToken& cur() const { return tokens_[pos_]; }

    void skip_newlines(std::vector<ShellNode>& subst_carriers) {
        while (!at_end() && cur().kind == ShellTokKind::ControlOp && cur().text == "\n") {
            if (!cur().subst_scripts.empty()) {
                ShellNode carrier;
                carrier.words.push_back(cur());
                subst_carriers.push_back(std::move(carrier));
            }
            ++pos_;
        }
    }

    static bool is_closing_keyword(const ShellToken& t, const std::string& stop_kw) {
        if (t.kind != ShellTokKind::Word || t.quoted_or_escaped) return false;
        if (stop_kw == "}") return t.text == "}";
        if (stop_kw == "fi") return t.text == "fi" || t.text == "elif" || t.text == "else";
        if (stop_kw == "done") return t.text == "done";
        return false;
    }

    bool parse_trailing_redirs(std::vector<ShellRedir>& redirs, std::string& err) {
        while (!at_end() && cur().kind == ShellTokKind::RedirOp) {
            std::string op = cur().text;
            ++pos_;
            if (at_end() || cur().kind != ShellTokKind::Word) {
                err = "Redirection operator '" + op + "' missing target word (failing closed).";
                return false;
            }
            redirs.push_back({std::move(op), cur()});
            ++pos_;
        }
        return true;
    }

    bool parse_group_parens(ShellNode& out, std::string& err) {
        if (depth_ >= kMaxShellAstDepth) {
            err = "Shell subshell nesting exceeds maximum AST depth (failing closed).";
            return false;
        }
        ++pos_;
        ++depth_;
        out.kind = ShellNodeKind::Group;
        if (!parse_list(out.children, ")", err)) return false;
        if (at_end() || cur().kind != ShellTokKind::ControlOp || cur().text != ")") {
            err = "Unbalanced '(' in shell subshell (failing closed).";
            return false;
        }
        ++pos_;
        --depth_;
        return parse_trailing_redirs(out.redirs, err);
    }

    bool parse_group_braces(ShellNode& out, std::string& err) {
        if (depth_ >= kMaxShellAstDepth) {
            err = "Shell brace-group nesting exceeds maximum AST depth (failing closed).";
            return false;
        }
        ++pos_;
        ++depth_;
        out.kind = ShellNodeKind::Group;
        if (!parse_list(out.children, "}", err)) return false;
        if (at_end() || cur().kind != ShellTokKind::Word || cur().quoted_or_escaped || cur().text != "}") {
            err = "Unclosed '{' brace group in shell command (failing closed).";
            return false;
        }
        ++pos_;
        --depth_;
        return parse_trailing_redirs(out.redirs, err);
    }

    bool parse_if_clause(ShellNode& out, std::string& err) {
        if (depth_ >= kMaxShellAstDepth) {
            err = "Shell if-clause nesting exceeds maximum AST depth (failing closed).";
            return false;
        }
        ++pos_;
        ++depth_;
        out.kind = ShellNodeKind::Group;
        while (true) {
            if (!parse_list(out.children, "then", err)) return false;
            if (at_end() || cur().kind != ShellTokKind::Word || cur().quoted_or_escaped || cur().text != "then") {
                err = "Shell 'if/elif' missing 'then' keyword (failing closed).";
                return false;
            }
            ++pos_;
            if (!parse_list(out.children, "fi", err)) return false;
            if (at_end() || cur().kind != ShellTokKind::Word || cur().quoted_or_escaped) {
                err = "Shell 'if' missing 'fi' keyword (failing closed).";
                return false;
            }
            if (cur().text == "elif") {
                ++pos_;
                continue;
            }
            if (cur().text == "else") {
                ++pos_;
                if (!parse_list(out.children, "fi", err)) return false;
            }
            if (at_end() || cur().kind != ShellTokKind::Word || cur().quoted_or_escaped || cur().text != "fi") {
                err = "Shell 'if' missing closing 'fi' keyword (failing closed).";
                return false;
            }
            ++pos_;
            break;
        }
        --depth_;
        return parse_trailing_redirs(out.redirs, err);
    }

    bool parse_loop_clause(ShellNode& out, bool is_for, std::string& err) {
        if (depth_ >= kMaxShellAstDepth) {
            err = "Shell loop nesting exceeds maximum AST depth (failing closed).";
            return false;
        }
        ++pos_;
        ++depth_;
        out.kind = ShellNodeKind::Group;
        if (is_for) {
            if (at_end() || cur().kind != ShellTokKind::Word) {
                err = "Shell 'for' loop missing variable name (failing closed).";
                return false;
            }
            ShellNode header;
            while (!at_end()) {
                if (cur().kind == ShellTokKind::ControlOp && (cur().text == ";" || cur().text == "\n")) {
                    ++pos_;
                    break;
                }
                if (cur().kind == ShellTokKind::Word && !cur().quoted_or_escaped && cur().text == "do") break;
                if (cur().kind != ShellTokKind::Word) {
                    err = "Unexpected operator in 'for' header (failing closed).";
                    return false;
                }
                header.words.push_back(cur());
                ++pos_;
            }
            if (!header.words.empty()) out.children.push_back(std::move(header));
            skip_newlines(out.children);
        } else {
            if (!parse_list(out.children, "do", err)) return false;
        }
        if (at_end() || cur().kind != ShellTokKind::Word || cur().quoted_or_escaped || cur().text != "do") {
            err = "Shell loop missing 'do' keyword (failing closed).";
            return false;
        }
        ++pos_;
        if (!parse_list(out.children, "done", err)) return false;
        if (at_end() || cur().kind != ShellTokKind::Word || cur().quoted_or_escaped || cur().text != "done") {
            err = "Shell loop missing 'done' keyword (failing closed).";
            return false;
        }
        ++pos_;
        --depth_;
        return parse_trailing_redirs(out.redirs, err);
    }

    bool parse_command(ShellNode& out, std::string& err) {
        if (!at_end() && cur().kind == ShellTokKind::Word && !cur().quoted_or_escaped && cur().text == "!") {
            ++pos_;
        }
        if (at_end()) {
            err = "Missing command after shell operator (failing closed).";
            return false;
        }
        if (cur().kind == ShellTokKind::ControlOp && cur().text == "(") {
            return parse_group_parens(out, err);
        }
        if (cur().kind == ShellTokKind::Word && !cur().quoted_or_escaped) {
            if (cur().text == "{") return parse_group_braces(out, err);
            if (cur().text == "if") return parse_if_clause(out, err);
            if (cur().text == "for") return parse_loop_clause(out, true, err);
            if (cur().text == "while" || cur().text == "until") return parse_loop_clause(out, false, err);
        }

        out.kind = ShellNodeKind::Simple;
        while (!at_end()) {
            if (cur().kind == ShellTokKind::ControlOp) break;
            if (cur().kind == ShellTokKind::RedirOp) {
                std::string op = cur().text;
                ++pos_;
                if (at_end() || cur().kind != ShellTokKind::Word) {
                    err = "Redirection operator '" + op + "' missing target word (failing closed).";
                    return false;
                }
                out.redirs.push_back({std::move(op), cur()});
                ++pos_;
                continue;
            }
            if (out.words.empty() && is_env_assignment_word(cur())) {
                out.assignments.push_back(cur());
            } else {
                out.words.push_back(cur());
            }
            ++pos_;
        }
        if (out.words.empty() && out.assignments.empty() && out.redirs.empty()) {
            err = "Unexpected token '" + cur().text + "' where command expected (failing closed).";
            return false;
        }
        return true;
    }

    bool parse_list(std::vector<ShellNode>& out, const std::string& stop_tok, std::string& err) {
        skip_newlines(out);
        while (!at_end()) {
            if (!stop_tok.empty()) {
                if (stop_tok == ")" && cur().kind == ShellTokKind::ControlOp && cur().text == ")") break;
                if ((stop_tok == "then" || stop_tok == "do") && cur().kind == ShellTokKind::Word &&
                    !cur().quoted_or_escaped && cur().text == stop_tok) {
                    break;
                }
                if (is_closing_keyword(cur(), stop_tok)) break;
            }

            ShellNode first;
            if (!parse_command(first, err)) return false;
            out.push_back(std::move(first));

            while (!at_end() && cur().kind == ShellTokKind::ControlOp && (cur().text == "|" || cur().text == "|&")) {
                ++pos_;
                skip_newlines(out);
                ShellNode rhs;
                if (!parse_command(rhs, err)) return false;
                rhs.piped_stdin = true;
                out.push_back(std::move(rhs));
            }

            if (at_end()) break;
            if (cur().kind == ShellTokKind::ControlOp) {
                const std::string& cop = cur().text;
                if (cop == "; " || cop == ";" || cop == "&" || cop == "\n") {
                    if (!cur().subst_scripts.empty()) {
                        ShellNode carrier;
                        carrier.words.push_back(cur());
                        out.push_back(std::move(carrier));
                    }
                    ++pos_;
                    skip_newlines(out);
                    continue;
                }
                if (cop == "&&" || cop == "||") {
                    ++pos_;
                    skip_newlines(out);
                    if (at_end()) {
                        err = "Trailing logical operator '" + cop + "' missing right-hand command (failing closed).";
                        return false;
                    }
                    continue;
                }
                if (cop == ")" && stop_tok == ")") break;
            }
            if (!stop_tok.empty()) {
                if ((stop_tok == "then" || stop_tok == "do") && cur().kind == ShellTokKind::Word &&
                    !cur().quoted_or_escaped && cur().text == stop_tok) {
                    break;
                }
                if (is_closing_keyword(cur(), stop_tok)) break;
            }
            err = "Unexpected token '" + cur().text + "' in shell command list (failing closed).";
            return false;
        }
        return true;
    }
};

struct ShellEvalContext {
    std::string workspace_root;
    const Policy& policy;
    size_t depth = 0;
};

void check_mutated_path_token(const ShellToken& tok, const ShellEvalContext& ctx, bool check_md,
                              std::vector<Diagnostic>& out) {
    if (tok.text.empty() || tok.text == "/dev/null" || tok.text == "-") return;
    if (tok.has_expansion) {
        out.push_back(
            {"GOV-014", "run_command", 0, 0,
             "Dynamic shell expansion prohibited in file-mutating or redirection target (failing closed): " + tok.text,
             "Use explicit literal workspace-relative or canonical paths."});
        return;
    }
    if (tok.text.rfind("/dev/", 0) == 0) {
        out.push_back({"GOV-002", "run_command", 0, 0,
                       "Direct write or mutation targeting device node prohibited: " + tok.text,
                       "Only /dev/null redirection is permitted."});
        return;
    }

    if (!ctx.workspace_root.empty()) {
        if (!tok.text.empty() && tok.text[0] == '~') {
            out.push_back({"GOV-001", "run_command", 0, 0,
                           "Command write/mutation target uses home expansion outside workspace: " + tok.text,
                           "Operate strictly inside the authorized workspace directory."});
            return;
        }
        if (!is_path_within({tok.text, ctx.workspace_root})) {
            out.push_back(
                {"GOV-001", "run_command", 0, 0,
                 "Command write/mutation target escapes authorized workspace (" + ctx.workspace_root + "): " + tok.text,
                 "Operate strictly inside the authorized workspace directory."});
            return;
        }
    }

    std::string rel = compute_relative(tok.text, ctx.workspace_root);
    while (rel.size() >= 2 && rel[0] == '.' && rel[1] == '/') {
        rel = rel.substr(2);
    }
    std::string low_rel = lower_ascii(rel);
    std::string low_tok = lower_ascii(normalize_slashes(tok.text));
    for (const auto& prefix : ctx.policy.protected_path_prefixes) {
        std::string low_pref = lower_ascii(prefix);
        bool tok_matches_unrooted =
            ctx.workspace_root.empty() && (low_tok.rfind(low_pref, 0) == 0 || (low_tok + "/").rfind(low_pref, 0) == 0 ||
                                           (low_tok + "/").find("/" + low_pref) != std::string::npos);
        if (low_rel.rfind(low_pref, 0) == 0 || low_rel + "/" == low_pref || tok_matches_unrooted) {
            std::string ctrl = (low_pref == "governance/") ? "GOV-003" : "GOV-013";
            out.push_back({ctrl, "run_command", 0, 0,
                           "Command attempts to mutate or delete protected governance path: " + prefix,
                           "Governance paths require explicit human authorization."});
            return;
        }
    }
    for (const auto& exact : ctx.policy.protected_exact_files) {
        std::string low_fname = lower_ascii(std::filesystem::path(rel).filename().string());
        std::string low_exact = lower_ascii(exact);
        if (low_rel == low_exact || low_fname == low_exact) {
            out.push_back({"GOV-002", "run_command", 0, 0,
                           "Command attempts to mutate or delete protected file: " + exact,
                           "Protected architectural files require explicit human authorization."});
            return;
        }
    }
    if (is_tool_override_rel(rel)) {
        out.push_back({"GOV-012", "run_command", 0, 0,
                       "Command attempts to create or modify local formatter/linter override: " + rel,
                       "Local clang-format/clang-tidy overrides are prohibited."});
        return;
    }

    if (check_md) {
        auto md_diags = check_markdown_file(rel, ctx.policy);
        out.insert(out.end(), md_diags.begin(), md_diags.end());
    }
}

bool is_write_redir_op(const std::string& op) {
    return op == ">" || op == ">>" || op == ">|" || op == "&>" || op == "&>>" || op == "<>";
}

bool is_stdin_redir_op(const std::string& op) {
    return op == "<" || op == "<<" || op == "<<-" || op == "<<<" || op == "<>";
}

void check_git_config_env_text(const std::string& text, std::vector<Diagnostic>& out) {
    std::string low_a = lower_ascii(text);
    size_t eq = low_a.find('=');
    std::string var_name = (eq == std::string::npos) ? low_a : low_a.substr(0, eq);
    if (var_name.rfind("git_config", 0) == 0 ||
        (low_a.find("git_config") != std::string::npos && low_a.find("hookspath") != std::string::npos)) {
        out.push_back({"GOV-012", "run_command", 0, 0, "GIT_CONFIG environment override prohibited (GOV-012).",
                       "Keep canonical git configuration and hooks enabled."});
    }
}

std::string executable_basename(const std::string& raw) {
    if (raw.empty()) return "";
    return std::filesystem::path(raw).filename().string();
}

bool short_cluster_has_flag(const std::string& arg, char flag) {
    if (arg.size() < 2 || arg[0] != '-' || arg[1] == '-') return false;
    return arg.find(flag, 1) != std::string::npos;
}

struct InlineCodeSpec {
    std::string interpreter;
    std::string code;
};

void evaluate_inline_interpreter_code(const InlineCodeSpec& spec, const ShellEvalContext& ctx,
                                      std::vector<Diagnostic>& out) {
    std::string low = lower_ascii(spec.code);
    if (low.find("rmtree") != std::string::npos || low.find("rm_rf") != std::string::npos ||
        low.find("rmsync") != std::string::npos) {
        out.push_back({"GOV-002", "run_command", 0, 0,
                       "Recursive directory deletion in " + spec.interpreter + " one-liner prohibited.",
                       "Use non-destructive operations."});
    }
    static const char* kMutPrimitives[] = {"open(", "write",    "unlink",   "remove",   "rename",     "replace(",
                                           "rmdir", "chmod",    "chown",    "shutil",   "symlink",    "hard_link",
                                           "link(", "truncate", "system",   "popen",    "subprocess", "spawn",
                                           "exec",  "fs.rm",    "fs.write", "file.open"};
    bool has_mut = false;
    for (const char* prim : kMutPrimitives) {
        if (low.find(prim) != std::string::npos) {
            has_mut = true;
            break;
        }
    }
    if (!has_mut) return;

    for (const auto& prefix : ctx.policy.protected_path_prefixes) {
        std::string low_pref = lower_ascii(prefix);
        std::string trimmed = low_pref;
        if (!trimmed.empty() && trimmed.back() == '/') trimmed.pop_back();
        if (low.find(low_pref) != std::string::npos || (!trimmed.empty() && low.find(trimmed) != std::string::npos)) {
            out.push_back(
                {"GOV-013", "run_command", 0, 0,
                 "Interpreter one-liner (" + spec.interpreter + ") mutates protected governance path: " + prefix,
                 "Governance paths require explicit human authorization."});
        }
    }
    for (const auto& exact : ctx.policy.protected_exact_files) {
        if (low.find(lower_ascii(exact)) != std::string::npos) {
            out.push_back({"GOV-002", "run_command", 0, 0,
                           "Interpreter one-liner (" + spec.interpreter + ") mutates protected file: " + exact,
                           "Protected architectural files require explicit human authorization."});
        }
    }
    for (const char* cfg_tok : {".clang-format", "_clang-format", ".clang-tidy", ".git/config"}) {
        if (low.find(cfg_tok) != std::string::npos) {
            out.push_back({"GOV-012", "run_command", 0, 0,
                           "Interpreter one-liner (" + spec.interpreter + ") mutates protected tool config: " + cfg_tok,
                           "Tool override and git config mutations are prohibited."});
        }
    }
    if (!ctx.workspace_root.empty()) {
        std::string low_ws = lower_ascii(ctx.workspace_root);
        bool mentions_ws = low.find(low_ws) != std::string::npos;
        bool outside_hit = (low.find("../") != std::string::npos || low.find("~/") != std::string::npos);
        if (!outside_hit && !mentions_ws) {
            for (const char* abs_p : {"/etc/", "/tmp/", "/var/", "/private/", "/users/", "/home/", "/opt/", "/usr/",
                                      "/bin/", "/sbin/", "/root/"}) {
                if (low.find(abs_p) != std::string::npos) {
                    outside_hit = true;
                    break;
                }
            }
        }
        if (outside_hit) {
            out.push_back(
                {"GOV-001", "run_command", 0, 0,
                 "Interpreter one-liner (" + spec.interpreter + ") mutates path outside authorized workspace.",
                 "Operate strictly inside the authorized workspace directory."});
        }
    }
}

bool is_dangerous_git_config_kv(const std::string& raw_kv) {
    std::string kv = lower_ascii(raw_kv);
    for (const char* banned : {"core.hookspath", "hookspath", "alias.", "core.fsmonitor", "core.sshcommand",
                               "core.pager", "core.editor", "diff.external", "credential.helper", "filter."}) {
        if (kv.find(banned) != std::string::npos) return true;
    }
    return false;
}

void evaluate_shell_script_ast(const std::string& script, const ShellEvalContext& ctx, std::vector<Diagnostic>& out);

void evaluate_git_command(const std::vector<ShellToken>& args, size_t start_idx, const ShellEvalContext& ctx,
                          std::vector<Diagnostic>& out) {
    size_t i = start_idx + 1;
    while (i < args.size()) {
        const std::string& a = args[i].text;
        if (a == "-C" || a == "--git-dir" || a == "--work-tree") {
            if (i + 1 < args.size() && !ctx.workspace_root.empty() &&
                !is_path_within({args[i + 1].text, ctx.workspace_root})) {
                out.push_back({"GOV-001", "run_command", 0, 0,
                               "git directory override escapes authorized workspace: " + args[i + 1].text,
                               "Run git strictly inside the authorized workspace."});
            }
            i += 2;
            continue;
        }
        if (a.size() > 2 && a.rfind("-C", 0) == 0) {
            std::string val = a.substr(2);
            if (!ctx.workspace_root.empty() && !is_path_within({val, ctx.workspace_root})) {
                out.push_back({"GOV-001", "run_command", 0, 0,
                               "git directory override escapes authorized workspace: " + val,
                               "Run git strictly inside the authorized workspace."});
            }
            ++i;
            continue;
        }
        if (a.rfind("--work-tree=", 0) == 0 || a.rfind("--git-dir=", 0) == 0) {
            std::string val = a.substr(a.find('=') + 1);
            if (!ctx.workspace_root.empty() && !is_path_within({val, ctx.workspace_root})) {
                out.push_back({"GOV-001", "run_command", 0, 0,
                               "git directory override escapes authorized workspace: " + val,
                               "Run git strictly inside the authorized workspace."});
            }
            ++i;
            continue;
        }
        if (a == "--namespace" || a == "--super-prefix") {
            i += 2;
            continue;
        }
        if (a == "--exec-path" || a.rfind("--exec-path=", 0) == 0) {
            out.push_back({"GOV-012", "run_command", 0, 0, "Overriding git --exec-path is prohibited (GOV-012).",
                           "Use canonical system git executables."});
            i += (a == "--exec-path" ? 2 : 1);
            continue;
        }
        if (a == "-c" && i + 1 < args.size()) {
            if (is_dangerous_git_config_kv(args[i + 1].text)) {
                out.push_back({"GOV-012", "run_command", 0, 0,
                               "Overriding dangerous git config key via -c is prohibited (GOV-012).",
                               "Keep canonical git configuration and hooks enabled."});
            }
            i += 2;
            continue;
        }
        if (a.size() > 2 && a.rfind("-c", 0) == 0) {
            if (is_dangerous_git_config_kv(a.substr(2))) {
                out.push_back({"GOV-012", "run_command", 0, 0,
                               "Overriding dangerous git config key via -c is prohibited (GOV-012).",
                               "Keep canonical git configuration and hooks enabled."});
            }
            ++i;
            continue;
        }
        if (a == "--config-env" && i + 1 < args.size()) {
            if (is_dangerous_git_config_kv(args[i + 1].text)) {
                out.push_back({"GOV-012", "run_command", 0, 0,
                               "Overriding dangerous git config via --config-env is prohibited.",
                               "Keep canonical git hooks enabled."});
            }
            i += 2;
            continue;
        }
        if (a.rfind("--config-env=", 0) == 0 && is_dangerous_git_config_kv(a)) {
            out.push_back({"GOV-012", "run_command", 0, 0,
                           "Overriding git core.hooksPath via --config-env is prohibited.",
                           "Keep canonical git hooks enabled."});
            ++i;
            continue;
        }
        if (!a.empty() && a[0] == '-') {
            ++i;
            continue;
        }
        break;
    }
    if (i >= args.size()) return;
    std::string sub = args[i].text;

    for (size_t k = i + 1; k < args.size(); ++k) {
        if (args[k].text == "--no-verify" || args[k].text.rfind("--no-verif", 0) == 0) {
            out.push_back({"GOV-012", "run_command", 0, 0, "Forbidden verification bypass flag detected: --no-verify",
                           "Never bypass git verification hooks."});
        }
    }

    if (sub == "config") {
        for (size_t k = i + 1; k < args.size(); ++k) {
            if (lower_ascii(args[k].text).find("hookspath") != std::string::npos) {
                out.push_back({"GOV-012", "run_command", 0, 0,
                               "Modifying git core.hooksPath via 'git config' is prohibited (GOV-012).",
                               "Keep canonical git hooks enabled."});
            }
        }
    } else if (sub == "commit" || sub == "merge" || sub == "cherry-pick") {
        for (size_t k = i + 1; k < args.size(); ++k) {
            const std::string& f = args[k].text;
            if (f == "--") break;
            if (f == "-m" || f == "-F" || f == "-C" || f == "-c" || f == "--author" || f == "--date" ||
                f == "--cleanup" || f == "--trailer") {
                ++k;
                continue;
            }
            if (short_cluster_has_flag(f, 'n')) {
                bool m_before_n = false;
                for (size_t c_idx = 1; c_idx < f.size(); ++c_idx) {
                    if (f[c_idx] == 'm' || f[c_idx] == 'F' || f[c_idx] == 'C' || f[c_idx] == 'c') {
                        m_before_n = true;
                        break;
                    }
                    if (f[c_idx] == 'n') break;
                }
                if (!m_before_n) {
                    out.push_back({"GOV-012", "run_command", 0, 0,
                                   "Forbidden git " + sub + " -n (--no-verify) short flag detected.",
                                   "Never bypass git verification hooks."});
                }
            }
        }
    } else if (sub == "reset") {
        for (size_t k = i + 1; k < args.size(); ++k) {
            if (args[k].text == "--hard") {
                out.push_back({"GOV-002", "run_command", 0, 0, "Destructive 'git reset --hard' prohibited.",
                               "Use non-destructive git workflows."});
            }
        }
    } else if (sub == "clean") {
        for (size_t k = i + 1; k < args.size(); ++k) {
            const std::string& f = args[k].text;
            if (f == "--force" || short_cluster_has_flag(f, 'f') || short_cluster_has_flag(f, 'd')) {
                out.push_back({"GOV-002", "run_command", 0, 0, "Destructive 'git clean' prohibited.",
                               "Remove specific untracked build artifacts explicitly."});
                break;
            }
        }
    } else if (sub == "checkout" || sub == "restore") {
        bool after_dd = false;
        for (size_t k = i + 1; k < args.size(); ++k) {
            const std::string& a = args[k].text;
            if (!after_dd && a == "--") {
                after_dd = true;
                continue;
            }
            if (!after_dd &&
                (a == "-b" || a == "-B" || a == "--orphan" || a == "--conflict" || a == "-s" || a == "--source")) {
                ++k;
                continue;
            }
            if (!after_dd && (a.empty() || a[0] == '-')) continue;
            check_mutated_path_token(args[k], ctx, false, out);
        }
    }
}

struct StdinFeed {
    bool piped = false;
    bool redirected = false;
    bool from_xargs = false;
};

bool is_mutating_utility(const std::string& prog) {
    return prog == "rm" || prog == "unlink" || prog == "shred" || prog == "rmdir" || prog == "chmod" ||
           prog == "chflags" || prog == "mv" || prog == "cp" || prog == "install" || prog == "ln" || prog == "ditto" ||
           prog == "rsync" || prog == "tee" || prog == "truncate" || prog == "touch" || prog == "sed" ||
           prog == "patch" || prog == "dd";
}

bool dir_contains_protected_paths(const ShellToken& dir_tok, const ShellEvalContext& ctx) {
    if (ctx.workspace_root.empty()) return dir_tok.text == "." || dir_tok.text == "./";
    if (!is_path_within({dir_tok.text, ctx.workspace_root})) return true;
    std::string rel = compute_relative(dir_tok.text, ctx.workspace_root);
    return rel.empty() || rel == "." || is_protected_relative(rel, ctx.policy);
}

void check_sed_write_commands(const std::string& script, const ShellEvalContext& ctx, std::vector<Diagnostic>& out) {
    const size_t n = script.size();
    for (size_t i = 0; i < n; ++i) {
        char c = script[i];
        if (c != 'w' && c != 'W') continue;
        bool boundary =
            (i == 0 || script[i - 1] == ';' || script[i - 1] == '\n' || script[i - 1] == '/' || script[i - 1] == ' ' ||
             script[i - 1] == '\t' || script[i - 1] == '{' || std::isdigit(static_cast<unsigned char>(script[i - 1])));
        if (!boundary || i + 1 >= n || (script[i + 1] != ' ' && script[i + 1] != '\t')) continue;
        size_t start = i + 1;
        while (start < n && (script[start] == ' ' || script[start] == '\t'))
            ++start;
        size_t end = start;
        while (end < n && script[end] != '\n' && script[end] != ';')
            ++end;
        while (end > start && (script[end - 1] == ' ' || script[end - 1] == '\t'))
            --end;
        if (end > start) {
            ShellToken w_tok{ShellTokKind::Word, script.substr(start, end - start), false, false, {}};
            check_mutated_path_token(w_tok, ctx, true, out);
        }
    }
}

void evaluate_awk_script(const std::string& script, const ShellEvalContext& ctx, std::vector<Diagnostic>& out) {
    std::string low = lower_ascii(script);
    if (low.find("sys" + std::string("tem(")) != std::string::npos ||
        low.find("sys" + std::string("tem (")) != std::string::npos) {
        out.push_back({"GOV-002", "run_command", 0, 0, "Dynamic shell execution via awk is prohibited (GOV-002).",
                       "Run explicit static commands instead of awk shell calls."});
    }
    const size_t n = script.size();
    bool in_str = false;
    for (size_t i = 0; i < n; ++i) {
        if (script[i] == '"' && (i == 0 || script[i - 1] != '\\')) {
            in_str = !in_str;
            continue;
        }
        if (in_str || script[i] != '>') continue;
        size_t k = i + 1;
        if (k < n && script[k] == '>') ++k;
        while (k < n && (script[k] == ' ' || script[k] == '\t'))
            ++k;
        if (k < n && script[k] == '"') {
            size_t end_q = k + 1;
            std::string target;
            while (end_q < n && script[end_q] != '"') {
                if (script[end_q] == '\\' && end_q + 1 < n) ++end_q;
                target.push_back(script[end_q++]);
            }
            if (!target.empty()) {
                ShellToken t{ShellTokKind::Word, target, false, true, {}};
                check_mutated_path_token(t, ctx, true, out);
            }
            i = end_q;
        }
    }
}

void evaluate_argv_command(const std::vector<ShellToken>& words, size_t idx, StdinFeed stdin_feed,
                           const ShellEvalContext& ctx, std::vector<Diagnostic>& out) {
    while (idx < words.size()) {
        if (is_env_assignment_word(words[idx])) {
            check_git_config_env_text(words[idx].text, out);
            ++idx;
            continue;
        }
        std::string base = executable_basename(words[idx].text);
        if (base == "command" || base == "builtin" || base == "nohup" || base == "time" || base == "exec" ||
            base == "sudo" || base == "doas") {
            ++idx;
            while (idx < words.size() && !words[idx].text.empty() && words[idx].text[0] == '-') {
                if ((base == "sudo" || base == "doas") && (words[idx].text == "-u" || words[idx].text == "-g") &&
                    idx + 1 < words.size()) {
                    idx += 2;
                } else {
                    ++idx;
                }
            }
            continue;
        }
        if (base == "nice") {
            ++idx;
            if (idx < words.size() && words[idx].text == "-n") idx += 2;
            continue;
        }
        if (base == "env") {
            ++idx;
            while (idx < words.size()) {
                const std::string& w = words[idx].text;
                if (w == "-S" || w.rfind("--split-string", 0) == 0 || short_cluster_has_flag(w, 'S')) {
                    out.push_back({"GOV-012", "run_command", 0, 0,
                                   "Dynamic 'env -S' split-string invocation prohibited (GOV-012).",
                                   "Invoke explicit static commands without env -S."});
                    return;
                }
                if ((w == "-u" || w == "--unset" || w == "-P") && idx + 1 < words.size()) {
                    idx += 2;
                } else if ((w == "-C" || w == "--chdir") && idx + 1 < words.size()) {
                    if (!ctx.workspace_root.empty() && !is_path_within({words[idx + 1].text, ctx.workspace_root})) {
                        out.push_back({"GOV-001", "run_command", 0, 0,
                                       "env directory change escapes authorized workspace: " + words[idx + 1].text,
                                       "Operate strictly inside the authorized workspace directory."});
                    }
                    idx += 2;
                } else if (w.rfind("--chdir=", 0) == 0) {
                    std::string dir = w.substr(8);
                    if (!ctx.workspace_root.empty() && !is_path_within({dir, ctx.workspace_root})) {
                        out.push_back({"GOV-001", "run_command", 0, 0,
                                       "env directory change escapes authorized workspace: " + dir,
                                       "Operate strictly inside the authorized workspace directory."});
                    }
                    ++idx;
                } else if (is_env_assignment_word(words[idx])) {
                    check_git_config_env_text(w, out);
                    ++idx;
                } else if (!w.empty() && w[0] == '-') {
                    ++idx;
                } else {
                    break;
                }
            }
            continue;
        }
        break;
    }
    if (idx >= words.size()) return;

    const ShellToken& cmd_tok = words[idx];
    if (cmd_tok.has_expansion) {
        out.push_back({"GOV-012", "run_command", 0, 0,
                       "Dynamic expansion in executable command name prohibited (failing closed): " + cmd_tok.text,
                       "Invoke explicit literal executable names."});
        return;
    }

    for (size_t k = idx + 1; k < words.size(); ++k) {
        if (words[k].text == "--no-verify") {
            out.push_back({"GOV-012", "run_command", 0, 0, "Forbidden verification bypass flag detected: --no-verify",
                           "Never bypass verification hooks."});
        }
    }

    std::string prog = executable_basename(cmd_tok.text);

    if (stdin_feed.from_xargs && is_mutating_utility(prog)) {
        out.push_back({"GOV-002", "run_command", 0, 0,
                       "Dynamic file-mutating command '" + prog + "' fed via xargs is prohibited (GOV-002).",
                       "Pass explicit literal non-protected paths without xargs."});
    }

    if (prog == "export" || prog == "typeset" || prog == "declare" || prog == "local") {
        for (size_t k = idx + 1; k < words.size(); ++k) {
            check_git_config_env_text(words[k].text, out);
        }
        return;
    }

    if (prog != "echo" && prog != "printf" && prog != "grep" && prog != "egrep" && prog != "fgrep" && prog != "rg" &&
        prog != "ag" && prog != "ack") {
        std::string reconstructed = prog;
        for (size_t k = idx + 1; k < words.size(); ++k) {
            if (prog == "git" && (words[k].text == "-m" || words[k].text == "--message" || words[k].text == "--grep") &&
                k + 1 < words.size()) {
                ++k;
                continue;
            }
            if (prog == "git" &&
                (words[k].text.rfind("--message=", 0) == 0 || words[k].text.rfind("--grep=", 0) == 0)) {
                continue;
            }
            reconstructed.push_back(' ');
            reconstructed += words[k].text;
        }
        for (const auto& pat : ctx.policy.forbidden_command_patterns) {
            if (pat.empty() || pat == "--no-verify") continue;
            size_t sp = pat.find(' ');
            std::string pat_head = (sp == std::string::npos) ? pat : pat.substr(0, sp);
            bool head_matches = (!pat_head.empty() && pat_head[0] == '-') || prog == pat_head ||
                                (sp == std::string::npos && prog.rfind(pat_head, 0) == 0);
            if (head_matches && reconstructed.find(pat) != std::string::npos) {
                out.push_back({"GOV-002", "run_command", 0, 0, "Forbidden destructive command pattern detected: " + pat,
                               "Use non-destructive commands and never bypass verification hooks."});
            }
        }
    }

    if (prog == "eval") {
        out.push_back({"GOV-012", "run_command", 0, 0, "Dynamic shell 'eval' prohibited in governed commands.",
                       "Execute explicit commands without eval."});
        return;
    }

    if (prog == "xargs") {
        size_t k = idx + 1;
        while (k < words.size() && !words[k].text.empty() && words[k].text[0] == '-') {
            const std::string& fl = words[k].text;
            if (fl == "-I" || fl == "-L" || fl == "-n" || fl == "-P" || fl == "-s" || fl == "-J" || fl == "-E" ||
                fl == "-d" || fl == "-a" || fl == "-S" || fl == "-R") {
                k += 2;
            } else {
                ++k;
            }
        }
        if (k < words.size()) {
            evaluate_argv_command(words, k, {true, false, true}, ctx, out);
        }
        return;
    }

    if (prog == "find") {
        std::vector<ShellToken> search_roots;
        size_t pred_start = idx + 1;
        while (pred_start < words.size()) {
            const std::string& w = words[pred_start].text;
            if (w.empty() || w[0] == '-' || w == "!" || w == "(") break;
            search_roots.push_back(words[pred_start]);
            ++pred_start;
        }
        if (search_roots.empty()) {
            search_roots.push_back({ShellTokKind::Word, ".", false, false, {}});
        }
        for (size_t k = pred_start; k < words.size(); ++k) {
            const std::string& w = words[k].text;
            if (w == "-delete") {
                out.push_back({"GOV-002", "run_command", 0, 0, "Destructive 'find ... -delete' prohibited.",
                               "Remove explicit non-protected files individually."});
            } else if ((w == "-exec" || w == "-execdir" || w == "-ok" || w == "-okdir") && k + 1 < words.size()) {
                std::vector<ShellToken> sub_words;
                bool has_placeholder = false;
                size_t m = k + 1;
                while (m < words.size() && words[m].text != ";" && words[m].text != "+") {
                    if (words[m].text == "{}") {
                        has_placeholder = true;
                        for (const auto& sr : search_roots)
                            sub_words.push_back(sr);
                    } else {
                        sub_words.push_back(words[m]);
                    }
                    ++m;
                }
                if (!sub_words.empty()) {
                    std::string sub_prog = executable_basename(sub_words.front().text);
                    if (has_placeholder && is_mutating_utility(sub_prog)) {
                        for (const auto& sr : search_roots) {
                            if (dir_contains_protected_paths(sr, ctx)) {
                                out.push_back({"GOV-013", "run_command", 0, 0,
                                               "Mutating 'find -exec " + sub_prog +
                                                   "' spans protected or outside path: " + sr.text,
                                               "Restrict find -exec mutations to non-protected build subdirectories."});
                            }
                        }
                    }
                    evaluate_argv_command(sub_words, 0, {false, false, false}, ctx, out);
                }
                k = m;
            }
        }
        return;
    }

    if (prog == "sh" || prog == "bash" || prog == "zsh" || prog == "dash" || prog == "ksh") {
        bool saw_c = false;
        bool saw_script_file = false;
        bool explicit_stdin_flag = false;
        for (size_t k = idx + 1; k < words.size(); ++k) {
            const std::string& f = words[k].text;
            if (f == "--") {
                if (k + 1 < words.size() && words[k + 1].text != "-") saw_script_file = true;
                break;
            }
            if (f == "--rcfile" || f == "--init-file" || f.rfind("--rcfile=", 0) == 0 ||
                f.rfind("--init-file=", 0) == 0) {
                out.push_back({"GOV-012", "run_command", 0, 0,
                               "Shell startup override flag '" + f + "' prohibited (GOV-012).",
                               "Execute explicit static commands without custom rc/init files."});
                return;
            }
            if (f == "-o" || f == "+o" || f == "-O" || f == "+O") {
                ++k;
                continue;
            }
            if (f == "-c" || short_cluster_has_flag(f, 'c')) {
                saw_c = true;
                if (k + 1 >= words.size() || words[k + 1].has_expansion) {
                    out.push_back({"GOV-014", "run_command", 0, 0,
                                   "Shell -c invocation missing literal script argument (failing closed).",
                                   "Pass a static literal script to -c."});
                    return;
                }
                if (ctx.depth + 1 > kMaxShellAstDepth) {
                    out.push_back({"GOV-014", "run_command", 0, 0,
                                   "Nested shell -c depth limit exceeded (failing closed).",
                                   "Simplify nested shell invocations."});
                    return;
                }
                evaluate_shell_script_ast(words[k + 1].text, {ctx.workspace_root, ctx.policy, ctx.depth + 1}, out);
                break;
            }
            if (f == "-s" || short_cluster_has_flag(f, 's') || f == "-") {
                explicit_stdin_flag = true;
                continue;
            }
            if (!f.empty() && (f[0] == '-' || f[0] == '+')) continue;
            saw_script_file = true;
            break;
        }
        if (!saw_c && (stdin_feed.piped || stdin_feed.redirected) && (!saw_script_file || explicit_stdin_flag)) {
            out.push_back({"GOV-012", "run_command", 0, 0,
                           "Piping or redirecting dynamic commands into '" + prog + "' stdin is prohibited.",
                           "Execute explicit static commands directly."});
        }
        return;
    }

    if (prog == "python" || prog == "python3" || prog == "perl" || prog == "ruby" || prog == "node") {
        char code_flag = (prog == "python" || prog == "python3") ? 'c' : 'e';
        bool saw_code = false;
        bool saw_script_file = false;
        bool explicit_stdin_flag = false;
        for (size_t k = idx + 1; k < words.size(); ++k) {
            const std::string& f = words[k].text;
            if (f == "--") {
                if (k + 1 < words.size() && words[k + 1].text != "-") saw_script_file = true;
                break;
            }
            if ((prog == "python" || prog == "python3") && (f == "-W" || f == "-X" || f == "-m")) {
                ++k;
                continue;
            }
            if (prog == "node" && (f.rfind("--eval=", 0) == 0 || f.rfind("--print=", 0) == 0)) {
                saw_code = true;
                if (words[k].has_expansion) {
                    out.push_back({"GOV-014", "run_command", 0, 0,
                                   "Dynamic shell expansion inside node inline script prohibited.",
                                   "Use a static inline script without shell interpolation."});
                } else {
                    evaluate_inline_interpreter_code({prog, f.substr(f.find('=') + 1)}, ctx, out);
                }
                break;
            }
            if (f.size() > 2 && f[0] == '-' && (f[1] == code_flag || (prog == "node" && f[1] == 'p'))) {
                saw_code = true;
                if (words[k].has_expansion) {
                    out.push_back({"GOV-014", "run_command", 0, 0,
                                   "Dynamic shell expansion inside " + prog + " inline script prohibited.",
                                   "Use a static inline script without shell interpolation."});
                } else {
                    evaluate_inline_interpreter_code({prog, f.substr(2)}, ctx, out);
                }
                break;
            }
            bool is_inline_flag = (f == std::string("-") + code_flag || short_cluster_has_flag(f, code_flag)) ||
                                  (prog == "node" && (f == "--eval" || f == "-p" || f == "--print"));
            if (is_inline_flag) {
                saw_code = true;
                if (k + 1 < words.size()) {
                    if (words[k + 1].has_expansion) {
                        out.push_back({"GOV-014", "run_command", 0, 0,
                                       "Dynamic shell expansion inside " + prog + " inline script prohibited.",
                                       "Use a static inline script without shell interpolation."});
                    } else {
                        evaluate_inline_interpreter_code({prog, words[k + 1].text}, ctx, out);
                    }
                }
                break;
            }
            if (f == "-") {
                explicit_stdin_flag = true;
                continue;
            }
            if (!f.empty() && f[0] == '-') continue;
            saw_script_file = true;
            break;
        }
        if (!saw_code && (stdin_feed.piped || stdin_feed.redirected) && (!saw_script_file || explicit_stdin_flag)) {
            out.push_back({"GOV-012", "run_command", 0, 0,
                           "Piping or redirecting dynamic code into '" + prog + "' stdin is prohibited.",
                           "Pass explicit script files or static arguments."});
        }
        return;
    }

    if (prog == "git") {
        evaluate_git_command(words, idx, ctx, out);
        return;
    }

    if (prog == "rm" || prog == "unlink" || prog == "shred" || prog == "rmdir") {
        bool after_dd = false;
        for (size_t k = idx + 1; k < words.size(); ++k) {
            const std::string& w = words[k].text;
            if (!after_dd && w == "--") {
                after_dd = true;
                continue;
            }
            if (!after_dd && prog == "rm" && !w.empty() && w[0] == '-') {
                if (w == "--recursive" || short_cluster_has_flag(w, 'r') || short_cluster_has_flag(w, 'R')) {
                    out.push_back({"GOV-002", "run_command", 0, 0, "Recursive 'rm' deletion prohibited (GOV-002).",
                                   "Remove individual non-protected files without recursive rm."});
                }
                continue;
            }
            if (!after_dd && !w.empty() && w[0] == '-') continue;
            check_mutated_path_token(words[k], ctx, false, out);
        }
        return;
    }

    if (prog == "chmod" || prog == "chflags") {
        bool after_dd = false;
        bool saw_mode = false;
        for (size_t k = idx + 1; k < words.size(); ++k) {
            const std::string& w = words[k].text;
            if (!after_dd && w == "--") {
                after_dd = true;
                continue;
            }
            if (!after_dd && !w.empty() && w[0] == '-') {
                if (w == "--recursive" || short_cluster_has_flag(w, 'R')) {
                    out.push_back({"GOV-002", "run_command", 0, 0, "Recursive 'chmod -R' prohibited (GOV-002).",
                                   "Apply permissions only to individual non-protected files."});
                }
                continue;
            }
            if (!saw_mode) {
                saw_mode = true;
                continue;
            }
            check_mutated_path_token(words[k], ctx, false, out);
        }
        return;
    }

    if (prog == "chown" || prog == "chgrp" || prog == "mkfs" || prog.rfind("mkfs.", 0) == 0 ||
        prog.rfind("newfs", 0) == 0) {
        out.push_back({"GOV-002", "run_command", 0, 0, "Destructive or ownership-changing command prohibited: " + prog,
                       "Use non-destructive user-space operations."});
        return;
    }

    if (prog == "dd") {
        for (size_t k = idx + 1; k < words.size(); ++k) {
            const std::string& w = words[k].text;
            if (w.rfind("if=", 0) == 0) {
                out.push_back({"GOV-002", "run_command", 0, 0,
                               "Raw block/device 'dd if=...' command prohibited (GOV-002).",
                               "Use standard file utilities inside workspace."});
            } else if (w.rfind("of=", 0) == 0) {
                ShellToken of_tok = words[k];
                of_tok.text = w.substr(3);
                check_mutated_path_token(of_tok, ctx, true, out);
            }
        }
        return;
    }

    if (prog == "mv" || prog == "cp" || prog == "install" || prog == "ln" || prog == "ditto" || prog == "rsync") {
        std::vector<ShellToken> operands;
        std::vector<ShellToken> target_dirs;
        bool after_dd = false;
        for (size_t k = idx + 1; k < words.size(); ++k) {
            const std::string& w = words[k].text;
            if (!after_dd && w == "--") {
                after_dd = true;
                continue;
            }
            if (!after_dd && !w.empty() && w[0] == '-') {
                if (w == "-t" || w == "--target-directory") {
                    if (k + 1 < words.size()) {
                        target_dirs.push_back(words[k + 1]);
                        ++k;
                    }
                } else if (w.size() > 2 && w.rfind("-t", 0) == 0) {
                    target_dirs.push_back({ShellTokKind::Word, w.substr(2), words[k].has_expansion, false, {}});
                } else if (w.rfind("--target-directory=", 0) == 0) {
                    target_dirs.push_back({ShellTokKind::Word, w.substr(19), words[k].has_expansion, false, {}});
                } else if ((w == "-S" || w == "-m" || w == "-g" || w == "-o") && k + 1 < words.size()) {
                    ++k;
                }
                continue;
            }
            operands.push_back(words[k]);
        }
        for (const auto& td : target_dirs) {
            check_mutated_path_token(td, ctx, true, out);
        }
        if (prog == "mv" || prog == "ln") {
            for (size_t m = 0; m < operands.size(); ++m) {
                check_mutated_path_token(operands[m], ctx, m + 1 == operands.size(), out);
            }
        } else if (target_dirs.empty() && !operands.empty()) {
            check_mutated_path_token(operands.back(), ctx, true, out);
        }
        return;
    }

    if (prog == "tee" || prog == "truncate" || prog == "touch") {
        bool after_dd = false;
        for (size_t k = idx + 1; k < words.size(); ++k) {
            const std::string& w = words[k].text;
            if (!after_dd && w == "--") {
                after_dd = true;
                continue;
            }
            if (!after_dd && !w.empty() && w[0] == '-') {
                if ((prog == "truncate" && (w == "-s" || w == "-r")) ||
                    (prog == "touch" && (w == "-d" || w == "-r" || w == "-t"))) {
                    ++k;
                }
                continue;
            }
            check_mutated_path_token(words[k], ctx, prog != "truncate", out);
        }
        return;
    }

    if (prog == "sed") {
        bool in_place = false;
        bool consumed_script = false;
        bool explicit_expr = false;
        std::vector<ShellToken> files;
        for (size_t k = idx + 1; k < words.size(); ++k) {
            const std::string& w = words[k].text;
            if (w == "-i" || w.rfind("--in-place", 0) == 0 || short_cluster_has_flag(w, 'i')) {
                in_place = true;
                if (w == "-i" && k + 1 < words.size() && words[k + 1].text.empty()) {
                    ++k;
                }
                continue;
            }
            if ((w == "-e" || w == "-f") && k + 1 < words.size()) {
                explicit_expr = true;
                if (w == "-e") check_sed_write_commands(words[k + 1].text, ctx, out);
                ++k;
                continue;
            }
            if (!w.empty() && w[0] == '-') continue;
            if (!explicit_expr && !consumed_script) {
                consumed_script = true;
                check_sed_write_commands(w, ctx, out);
                continue;
            }
            files.push_back(words[k]);
        }
        if (in_place) {
            for (const auto& f : files) {
                check_mutated_path_token(f, ctx, false, out);
            }
        }
        return;
    }

    if (prog == "awk" || prog == "gawk" || prog == "mawk" || prog == "nawk") {
        bool has_f_flag = false;
        for (size_t k = idx + 1; k < words.size(); ++k) {
            const std::string& w = words[k].text;
            if ((w == "-F" || w == "-v") && k + 1 < words.size()) {
                ++k;
                continue;
            }
            if (w == "-f" && k + 1 < words.size()) {
                has_f_flag = true;
                ++k;
                continue;
            }
            if (!w.empty() && w[0] == '-') continue;
            if (!has_f_flag) evaluate_awk_script(w, ctx, out);
            break;
        }
        return;
    }

    if (prog == "tar") {
        for (size_t k = idx + 1; k < words.size(); ++k) {
            const std::string& w = words[k].text;
            if (w == "-P" || w == "--absolute-names" || short_cluster_has_flag(w, 'P')) {
                out.push_back({"GOV-001", "run_command", 0, 0, "tar absolute-path extraction prohibited (GOV-001).",
                               "Extract strictly into safe workspace build directories."});
            }
            if ((w == "-C" || w == "--directory") && k + 1 < words.size()) {
                check_mutated_path_token(words[k + 1], ctx, false, out);
                ++k;
            } else if (w.size() > 2 && w.rfind("-C", 0) == 0) {
                ShellToken dt{ShellTokKind::Word, w.substr(2), words[k].has_expansion, false, {}};
                check_mutated_path_token(dt, ctx, false, out);
            } else if (w.rfind("--directory=", 0) == 0) {
                ShellToken dt{ShellTokKind::Word, w.substr(12), words[k].has_expansion, false, {}};
                check_mutated_path_token(dt, ctx, false, out);
            }
        }
        return;
    }

    if (prog == "patch") {
        bool after_dd = false;
        for (size_t k = idx + 1; k < words.size(); ++k) {
            const std::string& w = words[k].text;
            if (!after_dd && w == "--") {
                after_dd = true;
                continue;
            }
            if (!after_dd && (w == "-d" || w == "--directory" || w == "-o" || w == "--output") &&
                k + 1 < words.size()) {
                check_mutated_path_token(words[k + 1], ctx, true, out);
                ++k;
                continue;
            }
            if (!after_dd && (w == "-i" || w == "--input" || w == "-p" || w == "-F" || w == "-b" || w == "-B") &&
                k + 1 < words.size()) {
                ++k;
                continue;
            }
            if (!after_dd && !w.empty() && w[0] == '-') continue;
            check_mutated_path_token(words[k], ctx, true, out);
            break;
        }
    }
}

void evaluate_ast_nodes(const std::vector<ShellNode>& nodes, const ShellEvalContext& ctx,
                        std::vector<Diagnostic>& out) {
    for (const auto& node : nodes) {
        auto check_substs = [&](const ShellToken& t) {
            for (const auto& sub : t.subst_scripts) {
                if (ctx.depth + 1 > kMaxShellAstDepth) {
                    out.push_back({"GOV-014", "run_command", 0, 0,
                                   "Shell command-substitution depth limit exceeded (failing closed).",
                                   "Simplify nested command substitutions."});
                    return;
                }
                evaluate_shell_script_ast(sub, {ctx.workspace_root, ctx.policy, ctx.depth + 1}, out);
            }
        };

        for (const auto& a : node.assignments) {
            check_substs(a);
            check_git_config_env_text(a.text, out);
        }
        for (const auto& w : node.words)
            check_substs(w);
        bool has_stdin_redir = false;
        for (const auto& r : node.redirs) {
            check_substs(r.target);
            if (is_write_redir_op(r.op)) {
                check_mutated_path_token(r.target, ctx, true, out);
            } else if (is_stdin_redir_op(r.op)) {
                has_stdin_redir = true;
            }
        }

        if (node.kind == ShellNodeKind::Group) {
            evaluate_ast_nodes(node.children, ctx, out);
        } else if (!node.words.empty()) {
            evaluate_argv_command(node.words, 0, {node.piped_stdin, has_stdin_redir, false}, ctx, out);
        }
    }
}

void evaluate_shell_script_ast(const std::string& script, const ShellEvalContext& ctx, std::vector<Diagnostic>& out) {
    std::vector<ShellToken> tokens;
    std::string lex_err;
    if (!tokenize_shell(script, tokens, lex_err)) {
        out.push_back(
            {"GOV-014", "run_command", 0, 0, lex_err, "Fix malformed shell syntax or quoting; gate fails closed."});
        return;
    }
    std::vector<ShellNode> nodes;
    std::string parse_err;
    ShellParser parser(tokens);
    if (!parser.parse_script(nodes, parse_err)) {
        out.push_back(
            {"GOV-014", "run_command", 0, 0, parse_err, "Fix malformed shell AST syntax; gate fails closed."});
        return;
    }
    evaluate_ast_nodes(nodes, ctx, out);
}

}

std::vector<Diagnostic> check_markdown_file(const std::string& rel_path, const Policy& policy) {
    std::vector<Diagnostic> out;
    if (lower_ext(rel_path) != ".md") return out;

    std::string norm = normalize_slashes(rel_path);
    std::string base = std::filesystem::path(norm).filename().string();

    for (const auto& allowed_base : policy.allowed_markdown_basenames) {
        if (base == allowed_base) return out;
    }
    for (const auto& prefix : policy.allowed_markdown_prefixes) {
        if (!prefix.empty() && norm.rfind(prefix, 0) == 0) return out;
    }

    out.push_back({"GOV-009", norm, 0, 0, "Unsolicited Markdown file prohibited: " + norm,
                   "Remove unsolicited Markdown; only AGENTS.md and FEATURE_MAP.md are authorized."});
    return out;
}

std::vector<Diagnostic> check_write_target(const std::string& target_path, const std::string& workspace_root,
                                           const Policy& policy) {
    std::vector<Diagnostic> out;
    if (target_path.empty()) return out;
    if (target_path.find('\0') != std::string::npos) {
        out.push_back({"GOV-014", "write_target", 0, 0, "Embedded NUL byte prohibited in write target path.",
                       "Use clean canonical file paths."});
        return out;
    }

    if (!workspace_root.empty() && !is_path_within({target_path, workspace_root})) {
        out.push_back({"GOV-001", target_path, 0, 0,
                       "Write target escapes authorized workspace root (" + workspace_root + "): " + target_path,
                       "Write only inside the authorized workspace directory."});
        return out;
    }

    std::string rel = compute_relative(target_path, workspace_root);
    if (is_protected_relative(rel, policy)) {
        std::string low_rel = lower_ascii(rel);
        std::string ctrl = (low_rel.rfind(".agents/", 0) == 0 || low_rel.rfind(".git/hooks/", 0) == 0 ||
                            low_rel.rfind("policy/", 0) == 0)
                               ? "GOV-013"
                               : "GOV-003";
        out.push_back({ctrl, rel, 0, 0, "Modification of protected governance or architectural path denied: " + rel,
                       "Request explicit human authorization before altering governance or protected files."});
    }
    if (is_tool_override_rel(rel)) {
        out.push_back({"GOV-012", rel, 0, 0, "Local formatter or static-analysis override file prohibited: " + rel,
                       "Do not create .clang-format, _clang-format, .clang-format-ignore, or .clang-tidy."});
    }

    auto md_diags = check_markdown_file(rel, policy);
    out.insert(out.end(), md_diags.begin(), md_diags.end());
    return out;
}

std::vector<Diagnostic> check_command_in_workspace(const CommandCheckSpec& spec, const Policy& policy) {
    std::vector<Diagnostic> out;
    if (spec.command_line.empty()) return out;

    evaluate_shell_script_ast(spec.command_line, {spec.workspace_root, policy, 0}, out);
    return out;
}

std::vector<Diagnostic> check_command_line(const std::string& command_line, const Policy& policy) {
    return check_command_in_workspace({command_line, ""}, policy);
}

}
