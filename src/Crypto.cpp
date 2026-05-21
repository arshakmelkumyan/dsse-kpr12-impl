// Crypto.cpp

#include "Crypto.h"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#include <stdexcept>
#include <sstream>
#include <iomanip>

namespace Crypto {

static constexpr size_t GCM_IV_SIZE = 12;
static constexpr size_t GCM_TAG_SIZE = 16;

// ------------------------------------------------------------
// Random Bytes
// ------------------------------------------------------------

ByteVec randomBytes(size_t size)
{
    ByteVec buffer(size);

    if (RAND_bytes(buffer.data(), static_cast<int>(size)) != 1)
    {
        throw std::runtime_error("RAND_bytes failed");
    }

    return buffer;
}

// ------------------------------------------------------------
// AES-256-GCM Encrypt
// Output format:
// [12-byte IV][ciphertext][16-byte TAG]
// ------------------------------------------------------------

ByteVec aesEncrypt(
    const ByteVec& plaintext,
    const ByteVec& key,
    const ByteVec& ivInput
)
{
    if (key.size() != 32)
    {
        throw std::runtime_error("AES-256 requires 32-byte key");
    }

    ByteVec iv = ivInput;

    if (iv.empty())
    {
        iv = randomBytes(GCM_IV_SIZE);
    }

    if (iv.size() != GCM_IV_SIZE)
    {
        throw std::runtime_error("GCM IV must be 12 bytes");
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();

    if (!ctx)
    {
        throw std::runtime_error("Failed to create EVP context");
    }

    ByteVec ciphertext(plaintext.size());

    int len = 0;
    int ciphertextLen = 0;

    // Initialize AES-256-GCM
    if (EVP_EncryptInit_ex(
            ctx,
            EVP_aes_256_gcm(),
            nullptr,
            nullptr,
            nullptr
        ) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EncryptInit failed");
    }

    // Set IV length
    if (EVP_CIPHER_CTX_ctrl(
            ctx,
            EVP_CTRL_GCM_SET_IVLEN,
            static_cast<int>(iv.size()),
            nullptr
        ) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Set IV length failed");
    }

    // Set key + IV
    if (EVP_EncryptInit_ex(
            ctx,
            nullptr,
            nullptr,
            key.data(),
            iv.data()
        ) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Set key/IV failed");
    }

    // Encrypt plaintext
    if (EVP_EncryptUpdate(
            ctx,
            ciphertext.data(),
            &len,
            plaintext.data(),
            static_cast<int>(plaintext.size())
        ) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EncryptUpdate failed");
    }

    ciphertextLen = len;

    // Finalize
    if (EVP_EncryptFinal_ex(
            ctx,
            ciphertext.data() + len,
            &len
        ) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EncryptFinal failed");
    }

    ciphertextLen += len;

    ciphertext.resize(ciphertextLen);

    // Get authentication tag
    ByteVec tag(GCM_TAG_SIZE);

    if (EVP_CIPHER_CTX_ctrl(
            ctx,
            EVP_CTRL_GCM_GET_TAG,
            GCM_TAG_SIZE,
            tag.data()
        ) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Get TAG failed");
    }

    EVP_CIPHER_CTX_free(ctx);

    // Final output:
    // [IV][ciphertext][tag]
    ByteVec result;

    result.insert(result.end(), iv.begin(), iv.end());
    result.insert(result.end(), ciphertext.begin(), ciphertext.end());
    result.insert(result.end(), tag.begin(), tag.end());

    return result;
}

// ------------------------------------------------------------
// AES-256-GCM Decrypt
// Input format:
// [12-byte IV][ciphertext][16-byte TAG]
// ------------------------------------------------------------

ByteVec aesDecrypt(
    const ByteVec& encryptedData,
    const ByteVec& key
)
{
    if (key.size() != 32)
    {
        throw std::runtime_error("AES-256 requires 32-byte key");
    }

    if (encryptedData.size() < GCM_IV_SIZE + GCM_TAG_SIZE)
    {
        throw std::runtime_error("Encrypted data too small");
    }

    // Extract IV
    ByteVec iv(
        encryptedData.begin(),
        encryptedData.begin() + GCM_IV_SIZE
    );

    // Extract TAG
    ByteVec tag(
        encryptedData.end() - GCM_TAG_SIZE,
        encryptedData.end()
    );

    // Extract ciphertext
    ByteVec ciphertext(
        encryptedData.begin() + GCM_IV_SIZE,
        encryptedData.end() - GCM_TAG_SIZE
    );

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();

    if (!ctx)
    {
        throw std::runtime_error("Failed to create EVP context");
    }

    ByteVec plaintext(ciphertext.size());

    int len = 0;
    int plaintextLen = 0;

    // Initialize AES-256-GCM
    if (EVP_DecryptInit_ex(
            ctx,
            EVP_aes_256_gcm(),
            nullptr,
            nullptr,
            nullptr
        ) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("DecryptInit failed");
    }

    // Set IV length
    if (EVP_CIPHER_CTX_ctrl(
            ctx,
            EVP_CTRL_GCM_SET_IVLEN,
            static_cast<int>(iv.size()),
            nullptr
        ) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Set IV length failed");
    }

    // Set key + IV
    if (EVP_DecryptInit_ex(
            ctx,
            nullptr,
            nullptr,
            key.data(),
            iv.data()
        ) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Set key/IV failed");
    }

    // Decrypt ciphertext
    if (EVP_DecryptUpdate(
            ctx,
            plaintext.data(),
            &len,
            ciphertext.data(),
            static_cast<int>(ciphertext.size())
        ) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("DecryptUpdate failed");
    }

    plaintextLen = len;

    // Set expected TAG
    if (EVP_CIPHER_CTX_ctrl(
            ctx,
            EVP_CTRL_GCM_SET_TAG,
            GCM_TAG_SIZE,
            tag.data()
        ) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Set TAG failed");
    }

    // Finalize + authenticate
    int ret = EVP_DecryptFinal_ex(
        ctx,
        plaintext.data() + len,
        &len
    );

    EVP_CIPHER_CTX_free(ctx);

    if (ret <= 0)
    {
        throw std::runtime_error("Authentication failed");
    }

    plaintextLen += len;

    plaintext.resize(plaintextLen);

    return plaintext;
}

// ------------------------------------------------------------
// HMAC-SHA256
// ------------------------------------------------------------

ByteVec hmacSHA256(
    const ByteVec& key,
    const std::string& data
)
{
    unsigned int len = EVP_MAX_MD_SIZE;

    ByteVec result(len);

    HMAC(
        EVP_sha256(),
        key.data(),
        static_cast<int>(key.size()),
        reinterpret_cast<const unsigned char*>(data.data()),
        data.size(),
        result.data(),
        &len
    );

    result.resize(len);

    return result;
}

// ------------------------------------------------------------
// SHA256
// ------------------------------------------------------------

ByteVec sha256(const ByteVec& data)
{
    ByteVec hash(SHA256_DIGEST_LENGTH);

    SHA256(
        data.data(),
        data.size(),
        hash.data()
    );

    return hash;
}

// ------------------------------------------------------------
// HEX ENCODING
// ------------------------------------------------------------

std::string toHex(const ByteVec& data)
{
    std::stringstream ss;

    for (uint8_t byte : data)
    {
        ss << std::hex
           << std::setw(2)
           << std::setfill('0')
           << static_cast<int>(byte);
    }

    return ss.str();
}

ByteVec fromHex(const std::string& hex)
{
    if (hex.size() % 2 != 0)
    {
        throw std::runtime_error("Invalid hex string");
    }

    ByteVec data;

    for (size_t i = 0; i < hex.size(); i += 2)
    {
        std::string byteString = hex.substr(i, 2);

        uint8_t byte = static_cast<uint8_t>(
            std::stoi(byteString, nullptr, 16)
        );

        data.push_back(byte);
    }

    return data;
}

} // namespace Crypto