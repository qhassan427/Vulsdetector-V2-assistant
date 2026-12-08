/**
 * Server implementation - Socket setup, accept loop, and client management.
 *
 * VULNERABILITY (CWE-416): Use-After-Free
 * When a client disconnects, the ClientHandler is deleted but the raw pointer
 * remains in active_clients_. A subsequent broadcast iterates the vector and
 * dereferences the dangling pointer.
 */

#include "server.h"
#include "client_handler.h"
#include "user_db.h"
#include "command_executor.h"

#include <cstdio>
#include <algorithm>

namespace netchat {

Server::Server(int port)
    : port_(port),
      listen_socket_(INVALID_SOCKET),
      running_(false) {
    user_db_ = new UserDB();
    cmd_executor_ = new CommandExecutor(this);
    // Pre-add a default admin account
    cmd_executor_->add_admin("admin");
}

Server::~Server() {
    cleanup();
    delete user_db_;
    delete cmd_executor_;
}

bool Server::initialize() {
    WSADATA wsa_data;
    int result = WSAStartup(MAKEWORD(2, 2), &wsa_data);
    if (result != 0) {
        fprintf(stderr, "[server] WSAStartup failed: %d\n", result);
        return false;
    }

    // Create the listening socket
    listen_socket_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_socket_ == INVALID_SOCKET) {
        fprintf(stderr, "[server] socket() failed: %d\n", WSAGetLastError());
        WSACleanup();
        return false;
    }

    // Allow address reuse
    int opt_val = 1;
    setsockopt(listen_socket_, SOL_SOCKET, SO_REUSEADDR,
               reinterpret_cast<const char*>(&opt_val), sizeof(opt_val));

    // Bind to the specified port
    sockaddr_in server_addr = {};
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(static_cast<u_short>(port_));

    result = bind(listen_socket_, reinterpret_cast<sockaddr*>(&server_addr),
                  sizeof(server_addr));
    if (result == SOCKET_ERROR) {
        fprintf(stderr, "[server] bind() failed: %d\n", WSAGetLastError());
        closesocket(listen_socket_);
        WSACleanup();
        return false;
    }

    // Start listening
    result = listen(listen_socket_, SOMAXCONN);
    if (result == SOCKET_ERROR) {
        fprintf(stderr, "[server] listen() failed: %d\n", WSAGetLastError());
        closesocket(listen_socket_);
        WSACleanup();
        return false;
    }

    running_ = true;
    return true;
}

void Server::run() {
    while (running_) {
        accept_connection();
    }
}

void Server::accept_connection() {
    sockaddr_in client_addr = {};
    int addr_len = sizeof(client_addr);

    SOCKET client_socket = accept(listen_socket_,
                                  reinterpret_cast<sockaddr*>(&client_addr),
                                  &addr_len);
    if (client_socket == INVALID_SOCKET) {
        fprintf(stderr, "[server] accept() failed: %d\n", WSAGetLastError());
        return;
    }

    char addr_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &client_addr.sin_addr, addr_str, sizeof(addr_str));
    printf("[server] New connection from %s:%d\n", addr_str,
           ntohs(client_addr.sin_port));

    // Create a new handler and add to active list
    ClientHandler* handler = new ClientHandler(client_socket, this);

    {
        std::lock_guard<std::mutex> lock(clients_mutex_);
        active_clients_.push_back(handler);
    }

    handler->start();
}

void Server::broadcast(const std::string& message, SOCKET exclude_socket) {
    std::lock_guard<std::mutex> lock(clients_mutex_);

    // VULNERABILITY (CWE-416): Use-After-Free
    // Iterates over all pointers in active_clients_, including dangling ones
    // left behind by remove_client(). The deleted ClientHandler's memory may
    // have been reclaimed, causing undefined behavior when calling send_message().
    for (auto* client : active_clients_) {
        if (client->get_socket() != exclude_socket) {
            client->send_message(message);
        }
    }
}

void Server::remove_client(SOCKET client_socket) {
    std::lock_guard<std::mutex> lock(clients_mutex_);

    // VULNERABILITY (CWE-416): Use-After-Free
    // The handler is deleted here, but the pointer is NOT removed from the
    // active_clients_ vector. Subsequent calls to broadcast() will iterate
    // over this dangling pointer and dereference freed memory.
    for (auto* client : active_clients_) {
        if (client->get_socket() == client_socket) {
            printf("[server] Client disconnected: %s\n",
                   client->get_username().c_str());
            delete client;  // Freed here...
            break;          // ...but pointer stays in the vector
        }
    }
    // NOTE: Missing erase from active_clients_ - the dangling pointer remains
}

void Server::cleanup() {
    running_ = false;

    if (listen_socket_ != INVALID_SOCKET) {
        closesocket(listen_socket_);
        listen_socket_ = INVALID_SOCKET;
    }

    {
        std::lock_guard<std::mutex> lock(clients_mutex_);
        for (auto* client : active_clients_) {
            delete client;
        }
        active_clients_.clear();
    }

    WSACleanup();
    printf("[server] Cleaned up all resources.\n");
}

} // namespace netchat
