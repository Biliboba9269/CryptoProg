#include <cryptopp/files.h>
#include <cryptopp/filters.h>
#include <cryptopp/hex.h>
#include <cryptopp/sha.h>

#include <fstream>
#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    if (argc != 2) {
        std::cerr << "Usage: hash INPUT\n";
        return 1;
    }

    std::ifstream input(argv[1], std::ios::binary);
    if (!input) {
        std::cerr << "Cannot open input: " << argv[1] << '\n';
        return 1;
    }

    try {
        CryptoPP::SHA1 sha1;
        std::string digest;
        CryptoPP::FileSource source(input, true,
            new CryptoPP::HashFilter(sha1,
                new CryptoPP::HexEncoder(new CryptoPP::StringSink(digest), false)));
        std::cout << digest << '\n';
    } catch (const CryptoPP::Exception& error) {
        std::cerr << "Hash error: " << error.what() << '\n';
        return 1;
    }
}
