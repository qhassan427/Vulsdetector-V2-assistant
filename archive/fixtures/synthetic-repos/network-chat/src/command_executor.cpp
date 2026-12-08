/**
 * CommandExecutor implementation - Processes admin commands.
 *
 * VULNERABILITY (CWE-78): OS Command Injection
 * Admin commands like /kick and /ban construct shell commands using the
 * user-supplied target username, then pass them to system(). An attacker
 * with admin access can inject arbitrary OS commands via the username field
 * (e.g., "user & del /s /q C:\*").
 *
 * Taint path: recv() in client_handler -> parse in message_parser ->
 *             execute in command_executor -> system()
 */

#include "command_executor.h"
#include "server.h"
#include "user_db.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>

namespace netchat {

CommandExecutor::CommandExecutor(Server* server)
    : server_(server) {
}

CommandExecutor::~CommandExecutor() {
}

bool CommandExecutor::execute(const std::string& command_str) {
    if (command_str.empty() || command_str[0] != '/') {
        fprintf(stderr, "[cmd] Invalid command format: %s\n",
                command_str.c_str());
        return false;
    }

    AdminCommand cmd = parse_command(command_str);

    if (cmd.name == "kick") {
        execute_kick(cmd);
        return true;
    } else if (cmd.name == "ban") {
        execute_ban(cmd);
        return true;
    } else if (cmd.name == "stats") {
        execute_stats(cmd);
        return true;
    }

    fprintf(stderr, "[cmd] Unknown command: /%s\n", cmd.name.c_str());
    return false;
}

AdminCommand CommandExecutor::parse_command(const std::string& command_str) {
    AdminCommand cmd;

    // Skip the leading '/'
    size_t pos = 1;

    // Extract command name (until space or end)
    size_t space_pos = command_str.find(' ', pos);
    if (space_pos == std::string::npos) {
        cmd.name = command_str.substr(pos);
        return cmd;
    }
    cmd.name = command_str.substr(pos, space_pos - pos);
    pos = space_pos + 1;

    // Extract target username
    space_pos = command_str.find(' ', pos);
    if (space_pos == std::string::npos) {
        cmd.target = command_str.substr(pos);
        return cmd;
    }
    cmd.target = command_str.substr(pos, space_pos - pos);
    pos = space_pos + 1;

    // Rest is the reason
    cmd.reason = command_str.substr(pos);

    return cmd;
}

void CommandExecutor::execute_kick(const AdminCommand& cmd) {
    printf("[cmd] Kicking user: %s (reason: %s)\n",
           cmd.target.c_str(), cmd.reason.c_str());

    // VULNERABILITY (CWE-78): OS Command Injection
    // The target username comes directly from network input (the admin's
    // command payload, which references another user). It is interpolated
    // into a shell command string without any sanitization or escaping.
    // An attacker can craft a username like: user & calc.exe
    // which would execute calc.exe on the server.
    char log_cmd[512];
    snprintf(log_cmd, sizeof(log_cmd),
             "echo [%s] Kicked user: %s >> server_actions.log",
             "ADMIN", cmd.target.c_str());
    system(log_cmd);

    // Disconnect the target user
    server_->get_user_db()->remove_user(cmd.target);
    server_->broadcast("[" + cmd.target + " was kicked: " + cmd.reason + "]");
}

void CommandExecutor::execute_ban(const AdminCommand& cmd) {
    printf("[cmd] Banning user: %s (reason: %s)\n",
           cmd.target.c_str(), cmd.reason.c_str());

    // VULNERABILITY (CWE-78): OS Command Injection
    // Same pattern as execute_kick - the target username is embedded directly
    // into a shell command passed to system(). The ban list is appended via
    // shell redirection, making it trivial to inject commands.
    char ban_cmd[512];
    snprintf(ban_cmd, sizeof(ban_cmd),
             "echo %s >> banned_users.txt && echo Banned %s",
             cmd.target.c_str(), cmd.target.c_str());
    system(ban_cmd);

    // Mark user as banned in the database
    server_->get_user_db()->ban_user(cmd.target);
    server_->broadcast("[" + cmd.target + " was banned: " + cmd.reason + "]");
}

void CommandExecutor::execute_stats(const AdminCommand& cmd) {
    size_t user_count = server_->get_user_db()->get_user_count();

    printf("[cmd] Server stats - Registered users: %zu\n", user_count);

    char stats_msg[256];
    snprintf(stats_msg, sizeof(stats_msg),
             "[Server Stats] Users: %zu", user_count);

    server_->broadcast(std::string(stats_msg));
}

void CommandExecutor::log_command(const std::string& admin,
                                  const AdminCommand& cmd) {
    printf("[cmd] Admin '%s' executed /%s on '%s'\n",
           admin.c_str(), cmd.name.c_str(), cmd.target.c_str());
}

bool CommandExecutor::is_admin(const std::string& username) const {
    return std::find(admin_list_.begin(), admin_list_.end(), username)
           != admin_list_.end();
}

void CommandExecutor::add_admin(const std::string& username) {
    if (!is_admin(username)) {
        admin_list_.push_back(username);
        printf("[cmd] Added admin: %s\n", username.c_str());
    }
}

} // namespace netchat
