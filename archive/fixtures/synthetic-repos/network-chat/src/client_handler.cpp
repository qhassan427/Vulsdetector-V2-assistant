/**
 * ClientHandler implementation - Per-client message receive loop and dispatch.
 *
 * VULNERABILITY (CWE-134): Format String
 * Received messages are logged using printf(msg) without a format specifier,
 * allowing an attacker to inject format string sequences (%x, %n, etc.).
 *
 * VULNERABILITY (CWE-401): Memory Leak
 * In handle_file_transfer(), a heap buffer is allocated for file data but is
 * not freed on early-return error paths.
 */

#include "client_handler.h"
#include "server.h"
#include "message_parser.h"
#include "command_executor.h"
#include "user_db.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace netchat {

ClientHandler::ClientHandler(SOCKET socket, Server* server)
    : socket_(socket),
      server_(server),
      parser_(new MessageParser()),
      connected_(true) {
}

ClientHandler::~ClientHandler() {
    connected_ = false;
    if (socket_ != INVALID_SOCKET) {
        closesocket(socket_);
        socket_ = INVALID_SOCKET;
    }
    delete parser_;
    if (recv_thread_.joinable()) {
        recv_thread_.detach();
    }
}

void ClientHandler::start() {
    recv_thread_ = std::thread(&ClientHandler::receive_loop, this);
}

void ClientHandler::send_message(const std::string& message) {
    if (socket_ == INVALID_SOCKET || !connected_) return;

    int total_sent = 0;
    int msg_len = static_cast<int>(message.length());

    while (total_sent < msg_len) {
        int sent = send(socket_, message.c_str() + total_sent,
                        msg_len - total_sent, 0);
        if (sent == SOCKET_ERROR) {
            fprintf(stderr, "[handler] send() failed for %s: %d\n",
                    username_.c_str(), WSAGetLastError());
            connected_ = false;
            return;
        }
        total_sent += sent;
    }
}

void ClientHandler::receive_loop() {
    char recv_buffer[1024];

    // First message is expected to be a JOIN with the username
    int bytes = recv(socket_, recv_buffer, sizeof(recv_buffer) - 1, 0);
    if (bytes <= 0) {
        connected_ = false;
        server_->remove_client(socket_);
        return;
    }
    recv_buffer[bytes] = '\0';

    ParsedMessage join_msg = parser_->parse(recv_buffer, bytes);
    if (join_msg.valid && join_msg.type == MessageType::JOIN) {
        username_ = join_msg.payload;
        server_->get_user_db()->register_user(username_);
        printf("[handler] User '%s' joined the chat.\n", username_.c_str());

        std::string announcement = "[" + username_ + " has joined the chat]";
        server_->broadcast(announcement, socket_);
    }

    // Main receive loop
    while (connected_) {
        bytes = recv(socket_, recv_buffer, sizeof(recv_buffer) - 1, 0);
        if (bytes <= 0) {
            break;
        }
        recv_buffer[bytes] = '\0';

        // VULNERABILITY (CWE-134): Format String
        // User-controlled message content is passed directly as the format
        // string to printf(). An attacker sending "%x%x%x%x" or "%n" can
        // read from or write to the stack.
        log_message(recv_buffer);

        ParsedMessage msg = parser_->parse(recv_buffer, bytes);
        if (!msg.valid) {
            send_message("Error: Invalid message format.\n");
            continue;
        }

        switch (msg.type) {
            case MessageType::TEXT: {
                std::string broadcast_msg = username_ + ": " + msg.payload;
                server_->broadcast(broadcast_msg, socket_);
                break;
            }
            case MessageType::CMD: {
                if (server_->get_command_executor()->is_admin(username_)) {
                    server_->get_command_executor()->execute(msg.payload);
                } else {
                    send_message("Error: You do not have admin privileges.\n");
                }
                break;
            }
            case MessageType::PROFILE: {
                server_->get_user_db()->set_user_bio(username_,
                                                      msg.payload.c_str());
                send_message("Profile updated.\n");
                break;
            }
            case MessageType::FILE: {
                handle_file_transfer(msg.payload.c_str(),
                                     static_cast<int>(msg.payload.size()));
                break;
            }
            default:
                send_message("Error: Unsupported message type.\n");
                break;
        }
    }

    // Client disconnected
    connected_ = false;
    std::string leave_msg = "[" + username_ + " has left the chat]";
    server_->broadcast(leave_msg, socket_);
    server_->remove_client(socket_);
}

void ClientHandler::log_message(const char* msg) {
    // VULNERABILITY (CWE-134): Format String
    // The raw message bytes are used as the format string. If the client sends
    // data containing printf format specifiers (e.g., "%s", "%x", "%n"), they
    // will be interpreted by printf, leading to information disclosure or crashes.
    printf("[");
    printf(msg);
    printf("]\n");
}

void ClientHandler::handle_file_transfer(const char* data, int data_len) {
    // VULNERABILITY (CWE-401): Memory Leak
    // A buffer is allocated for the file chunk, but on error paths (validation
    // failures), the function returns without freeing the buffer.
    char* file_buffer = new char[data_len + 256];

    // Parse file metadata from the data
    if (data_len < 4) {
        // Error: data too short, missing file header
        fprintf(stderr, "[handler] File transfer data too short from %s\n",
                username_.c_str());
        return;  // LEAK: file_buffer is never freed
    }

    // Extract filename length from first 2 bytes
    uint16_t name_len = *reinterpret_cast<const uint16_t*>(data);

    if (name_len > 255 || name_len + 2 > data_len) {
        fprintf(stderr, "[handler] Invalid filename length in file transfer\n");
        return;  // LEAK: file_buffer is never freed
    }

    // Copy file data into the buffer for processing
    memcpy(file_buffer, data + 2 + name_len, data_len - 2 - name_len);

    printf("[handler] File transfer received from %s (%d bytes)\n",
           username_.c_str(), data_len);

    // Broadcast file availability notification
    std::string notification = "[File from " + username_ + "]";
    server_->broadcast(notification, socket_);

    delete[] file_buffer;
}

} // namespace netchat
