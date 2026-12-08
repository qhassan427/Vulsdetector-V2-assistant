#include <iostream>
#include <string>

// CWE-798: Use of Hardcoded Credentials
#define DB_PASSWORD "superSecretPasswd123!"

const char* my_aws_key = "AKIAIOSFODNN7EXAMPLE";
const char* api_key = "d41d8cd98f00b204e9800998ecf8427e"; // high entropy hex md5

const char* private_key = 
"-----BEGIN RSA PRIVATE KEY-----\n"
"MIIEowIBAAKCAQEA0yGsmH0rA...\n"
"-----END RSA PRIVATE KEY-----";

void connectToDatabase() {
    std::cout << "Connecting with password: " << DB_PASSWORD << std::endl;
    std::cout << "AWS Key: " << my_aws_key << std::endl;
    std::cout << "API Key: " << api_key << std::endl;
}

int main() {
    connectToDatabase();
    return 0;
}
