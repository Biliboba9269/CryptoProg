#include <cryptopp/aes.h>
#include <cryptopp/files.h>
#include <cryptopp/filters.h>
#include <cryptopp/modes.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/secblock.h>
#include <cryptopp/sha.h>

#include <array>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {
constexpr std::string_view magic = "TIMP4CBC";
constexpr std::size_t saltSize = 16;
constexpr std::size_t blockSize = CryptoPP::AES::BLOCKSIZE;
constexpr unsigned iterations = 200000;

std::string convert(std::istream& input, bool encrypt, std::string_view password) {
    std::array<CryptoPP::byte, saltSize> salt{};
    std::array<CryptoPP::byte, blockSize> iv{};
    std::string result;
    if (encrypt) {
        CryptoPP::AutoSeededRandomPool random;
        random.GenerateBlock(salt.data(), salt.size());
        random.GenerateBlock(iv.data(), iv.size());
        result.append(magic);
        result.append(reinterpret_cast<const char*>(salt.data()), salt.size());
        result.append(reinterpret_cast<const char*>(iv.data()), iv.size());
    } else {
        std::array<char, magic.size()> signature{};
        input.read(signature.data(), signature.size());
        input.read(reinterpret_cast<char*>(salt.data()), salt.size());
        input.read(reinterpret_cast<char*>(iv.data()), iv.size());
        if (!input || std::string_view(signature.data(), signature.size()) != magic) {
            throw std::runtime_error("Invalid encrypted file header");
        }
    }

    CryptoPP::SecByteBlock key(CryptoPP::AES::MAX_KEYLENGTH);
    CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA256> pbkdf2;
    pbkdf2.DeriveKey(key.data(), key.size(), 0,
        reinterpret_cast<const CryptoPP::byte*>(password.data()), password.size(),
        salt.data(), salt.size(), iterations);

    if (encrypt) {
        CryptoPP::CBC_Mode<CryptoPP::AES>::Encryption aes;
        aes.SetKeyWithIV(key.data(), key.size(), iv.data());
        CryptoPP::FileSource source(input, true,
            new CryptoPP::StreamTransformationFilter(aes,
                new CryptoPP::StringSink(result)));
    } else {
        CryptoPP::CBC_Mode<CryptoPP::AES>::Decryption aes;
        aes.SetKeyWithIV(key.data(), key.size(), iv.data());
        CryptoPP::FileSource source(input, true,
            new CryptoPP::StreamTransformationFilter(aes,
                new CryptoPP::StringSink(result)));
    }
    return result;
}
}

int main(int argc, char* argv[]) {
    if (argc != 5 || (std::string_view(argv[1]) != "encrypt" &&
                      std::string_view(argv[1]) != "decrypt")) {
        std::cerr << "Usage: cipher encrypt|decrypt INPUT OUTPUT PASSWORD\n";
        return 1;
    }
    if (argv[4][0] == '\0') {
        std::cerr << "Password cannot be empty\n";
        return 1;
    }

    try {
        std::ifstream input(argv[2], std::ios::binary);
        if (!input) {
            throw std::runtime_error(std::string("Cannot open input: ") + argv[2]);
        }
        const auto result = convert(input, std::string_view(argv[1]) == "encrypt", argv[4]);
        input.close();
        std::ofstream output(argv[3], std::ios::binary);
        output.write(result.data(), result.size());
        output.close();
        if (!output) {
            throw std::runtime_error(std::string("Cannot write output: ") + argv[3]);
        }
    } catch (const std::exception& error) {
        std::cerr << "Cipher error: " << error.what() << '\n';
        return 1;
    }
}
