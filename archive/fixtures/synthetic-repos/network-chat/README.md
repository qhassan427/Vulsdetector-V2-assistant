# Network Chat Server

A simple TCP-based chat server for Windows using Winsock2.

## Features

- Multi-client TCP chat with broadcast messaging
- User registration with profile/bio support
- Admin commands (`/kick`, `/ban`, `/stats`)
- Binary protocol with length-prefixed messages
- File transfer support between clients
- In-memory user database with lookup

## Building

```bash
mkdir build && cd build
cmake .. -G "Visual Studio 17 2022"
cmake --build . --config Release
```

## Usage

```bash
# Start the server on default port 9090
netchat.exe

# Start on a custom port
netchat.exe 8080
```

## Protocol Format

Messages follow a simple binary protocol:

| Field    | Size     | Description            |
|----------|----------|------------------------|
| type     | 1 byte   | Message type enum      |
| length   | 2 bytes  | Payload length         |
| payload  | variable | Message content (UTF-8)|

### Message Types

- `0x01` - TEXT: Regular chat message
- `0x02` - CMD: Admin command
- `0x03` - JOIN: User join notification
- `0x04` - LEAVE: User leave notification
- `0x05` - FILE: File transfer chunk
- `0x06` - PROFILE: Set user profile/bio

## Project Structure

```
network-chat/
├── CMakeLists.txt
├── README.md
├── include/
│   ├── server.h
│   ├── client_handler.h
│   ├── message_parser.h
│   ├── command_executor.h
│   └── user_db.h
└── src/
    ├── main.cpp
    ├── server.cpp
    ├── client_handler.cpp
    ├── message_parser.cpp
    ├── command_executor.cpp
    └── user_db.cpp
```

## License

MIT License
