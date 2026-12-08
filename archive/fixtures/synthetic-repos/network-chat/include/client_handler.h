#pragma once

#include <winsock2.h>
#include <string>
#include <thread>

namespace netchat {

class Server;
class MessageParser;

class ClientHandler {
public:
    ClientHandler(SOCKET socket, Server* server);
    ~ClientHandler();

    // Start the client receive loop in a new thread
    void start();

    // Send a message to this client
    void send_message(const std::string& message);

    // Get the client socket
    SOCKET get_socket() const { return socket_; }

    // Get the client's username
    const std::string& get_username() const { return username_; }

    // Set the client's username
    void set_username(const std::string& name) { username_ = name; }

    // Check if the client is still connected
    bool is_connected() const { return connected_; }

private:
    SOCKET socket_;
    Server* server_;
    MessageParser* parser_;
    std::string username_;
    bool connected_;
    std::thread recv_thread_;

    // Main receive loop
    void receive_loop();

    // Log a message to the server console
    void log_message(const char* msg);

    // Handle file transfer from client
    void handle_file_transfer(const char* data, int data_len);
};

} // namespace netchat
