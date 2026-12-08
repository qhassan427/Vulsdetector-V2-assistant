/**
 * Network Chat Server - Entry Point
 *
 * A simple TCP-based multi-client chat server for Windows.
 * Supports text messaging, admin commands, user profiles,
 * and file transfers.
 *
 * Usage: netchat.exe [port]
 *   port - TCP port to listen on (default: 9090)
 */

#include "server.h"

#include <cstdio>
#include <cstdlib>
#include <csignal>

static netchat::Server* g_server = nullptr;

// Signal handler for graceful shutdown
void signal_handler(int signum) {
    printf("[main] Caught signal %d, shutting down...\n", signum);
    if (g_server) {
        delete g_server;
        g_server = nullptr;
    }
    exit(0);
}

int main(int argc, char* argv[]) {
    int port = 9090;

    // Parse optional port argument
    if (argc > 1) {
        port = atoi(argv[1]);
        if (port <= 0 || port > 65535) {
            fprintf(stderr, "Error: Invalid port number '%s'. Must be 1-65535.\n", argv[1]);
            return 1;
        }
    }

    printf("===========================================\n");
    printf("   Network Chat Server v1.0.0\n");
    printf("===========================================\n");
    printf("[main] Starting server on port %d...\n", port);

    // Set up signal handlers
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    // Create and initialize the server
    g_server = new netchat::Server(port);

    if (!g_server->initialize()) {
        fprintf(stderr, "[main] Failed to initialize server.\n");
        delete g_server;
        return 1;
    }

    printf("[main] Server initialized successfully.\n");
    printf("[main] Waiting for connections...\n");

    // Run the main accept loop (blocks until shutdown)
    g_server->run();

    // Cleanup
    delete g_server;
    g_server = nullptr;

    printf("[main] Server shut down cleanly.\n");
    return 0;
}
