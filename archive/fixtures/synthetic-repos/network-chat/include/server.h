#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include <vector>
#include <string>
#include <mutex>

namespace netchat {

class ClientHandler;
class UserDB;
class CommandExecutor;

class Server {
public:
    Server(int port);
    ~Server();

    // Initialize Winsock and create listening socket
    bool initialize();

    // Main accept loop
    void run();

    // Broadcast a message to all connected clients
    void broadcast(const std::string& message, SOCKET exclude_socket = INVALID_SOCKET);

    // Remove a client from the active list
    void remove_client(SOCKET client_socket);

    // Get the user database
    UserDB* get_user_db() const { return user_db_; }

    // Get the command executor
    CommandExecutor* get_command_executor() const { return cmd_executor_; }

private:
    int port_;
    SOCKET listen_socket_;
    std::vector<ClientHandler*> active_clients_;
    std::mutex clients_mutex_;
    UserDB* user_db_;
    CommandExecutor* cmd_executor_;
    bool running_;

    // Accept a single incoming connection
    void accept_connection();

    // Clean up Winsock resources
    void cleanup();
};

} // namespace netchat
