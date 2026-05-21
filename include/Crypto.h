#ifndef CRYPTO_H
#define CRYPTO_H

#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>
#include <string>

namespace Crypto {

    using ByteVec = std::vector<uint8_t>;

    ByteVec randomBytes(size_t size);

    ByteVec aesEncrypt(
        const ByteVec& plaintext,
        const ByteVec& key,
        const ByteVec& iv
    );

    ByteVec aesDecrypt(
        const ByteVec& ciphertext,
        const ByteVec& key
    );

    ByteVec hmacSHA256(
        const ByteVec& key,
        const std::string& data
    );

    ByteVec sha256(
        const ByteVec& data
    );

    std::string toHex(const ByteVec& data);

    ByteVec fromHex(const std::string& hex);

}

#endif // CRYPTO_H