#pragma once

#include <string>
#include <vector>

namespace netchat {

class Server;

// Represents a parsed admin command
struct AdminCommand {
    std::string name;       // e.g., "kick", "ban", "stats"
    std::string target;     // target username
    std::string reason;     // optional reason
};

class CommandExecutor {
public:
    CommandExecutor(Server* server);
    ~CommandExecutor();

    // Execute an admin command string (e.g., "/kick username reason")
    bool execute(const std::string& command_str);

    // Check if a user has admin privileges
    bool is_admin(const std::string& username) const;

    // Add an admin user
    void add_admin(const std::string& username);

private:
    Server* server_;
    std::vector<std::string> admin_list_;

    // Parse command string into AdminCommand struct
    AdminCommand parse_command(const std::string& command_str);

    // Execute the /kick command
    void execute_kick(const AdminCommand& cmd);

    // Execute the /ban command
    void execute_ban(const AdminCommand& cmd);

    // Execute the /stats command
    void execute_stats(const AdminCommand& cmd);

    // Log the command execution to the system log
    void log_command(const std::string& admin, const AdminCommand& cmd);
};

} // namespace netchat
