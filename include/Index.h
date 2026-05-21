#ifndef INDEX_H
#define INDEX_H

#pragma once

#include <cstdint>
#include <string>
#include <unordered_set>
#include <unordered_map>
#include <vector>

#include "Crypto.h"

// -----------------------------------------------------------------------------
// KPR12-style dynamic SSE demo implementation.
//
// This class is still a single-process educational model: the client and server
// roles are collapsed into one class. However, the internal state now mirrors the
// original construction much more closely than a simple token -> vector index:
//   - As: encrypted search-array nodes, one keyword-list node per (keyword,file)
//   - Ad: encrypted deletion-array dual nodes, one dual per As node
//   - Ts: encrypted/masked keyword-head table
//   - Td: encrypted/masked file deletion-list-head table
//   - freeList: reusable addresses for physical memory cleanup
//
// Public search/add/delete methods remain convenient for your project, while the
// data structure corresponds to KPR12's linked-list design.
// -----------------------------------------------------------------------------
class SecureIndex {
public:
    using Address = std::uint64_t;

    explicit SecureIndex(std::size_t initialCapacity = 4096);

    // KPR12-style file insertion: one file id with its unique keyword set.
    void addDocument(int docID, const std::vector<std::string>& keywords);

    // Compatibility overload for your earlier API: insert one (keyword, docID).
    void addDocument(const std::string& keyword, int docID);

    // KPR12-style deletion: delete the whole file by following Td[file].
    void deleteDocument(int docID);

    // Compatibility helper: delete only one (keyword, docID) pair.
    // This is not the primary KPR12 operation, but is useful for experiments.
    void deleteDocument(const std::string& keyword, int docID);

    // Search follows the encrypted linked list L_w in As.
    std::vector<int> search(const std::string& keyword) const;

private:
    using Token = std::string;
    static constexpr Address NIL = 0;

    // ----------------------------- encrypted arrays --------------------------
    struct EncSearchNode {
        std::string maskedPayloadHex; // XOR-masked plaintext payload
        Crypto::ByteVec r;            // public randomness used to derive pad
        bool occupied = false;        // local demo bookkeeping
    };

    struct EncDeleteNode {
        std::string maskedPayloadHex; // XOR-masked plaintext payload
        Crypto::ByteVec r;            // public randomness used to derive pad
        bool occupied = false;        // local demo bookkeeping
    };

    // Plain forms exist only transiently after token-authorized decoding.
    struct SearchNodePlain {
        int docID = 0;
        Address next = NIL;
        Address dual = NIL;
        std::string keyword;
    };

    struct DeleteNodePlain {
        int docID = 0;
        std::string keyword;
        Address searchAddr = NIL;
        Address prevSearch = NIL;
        Address nextSearch = NIL;
        Address prevFile = NIL;
        Address nextFile = NIL;
    };

    std::vector<EncSearchNode> As;
    std::vector<EncDeleteNode> Ad;

    // Ts[PRF(K1, w)] = head(L_w) XOR PRF(K2, w)
    std::unordered_map<Token, std::string> Ts;

    // Td[PRF(K1, f)] = head(L_f) XOR PRF(K2, f)
    std::unordered_map<Token, std::string> Td;

    // Demo ciphertext store. In a full SSE system this would be encrypted files.
    std::unordered_map<int, std::string> ciphertextStore;

    // Physical memory recycling, corresponding to KPR12's free list.
    std::vector<Address> freeList;

    // KPR12 separates PRF keys and file-encryption key.
    Crypto::ByteVec K1; // table tokens
    Crypto::ByteVec K2; // masked table-head addresses
    Crypto::ByteVec K3; // node masking keys
    Crypto::ByteVec K4; // file/doc encryption key

private:
    // ----------------------------- PRF helpers --------------------------------
    Crypto::ByteVec prf(const Crypto::ByteVec& key, const std::string& label) const;
    Token prfHex(const Crypto::ByteVec& key, const std::string& label) const;
    Crypto::ByteVec prfStream(const Crypto::ByteVec& key,
                              const Crypto::ByteVec& r,
                              std::size_t len) const;

    Token keywordTableToken(const std::string& keyword) const;
    Crypto::ByteVec keywordHeadMaskKey(const std::string& keyword) const;
    Crypto::ByteVec keywordNodeKey(const std::string& keyword) const;

    Token fileTableToken(int docID) const;
    Crypto::ByteVec fileHeadMaskKey(int docID) const;
    Crypto::ByteVec fileNodeKey(int docID) const;

    std::string maskAddress(Address addr, const Crypto::ByteVec& maskKey) const;
    Address unmaskAddress(const std::string& masked, const Crypto::ByteVec& maskKey) const;
    Address readKeywordHead(const std::string& keyword) const;
    Address readFileHead(int docID) const;
    void writeKeywordHead(const std::string& keyword, Address addr);
    void writeFileHead(int docID, Address addr);

    // ----------------------------- node encoding ------------------------------
    std::string protectPayload(const std::string& plain,
                               const Crypto::ByteVec& nodeKey,
                               const Crypto::ByteVec& r) const;
    std::string revealPayload(const std::string& maskedHex,
                              const Crypto::ByteVec& nodeKey,
                              const Crypto::ByteVec& r) const;

    std::string serializeSearchNode(const SearchNodePlain& node) const;
    SearchNodePlain parseSearchNode(const std::string& s) const;
    std::string serializeDeleteNode(const DeleteNodePlain& node) const;
    DeleteNodePlain parseDeleteNode(const std::string& s) const;

    SearchNodePlain readSearchNode(Address addr, const std::string& keyword) const;
    DeleteNodePlain readDeleteNode(Address addr, int docID) const;
    void writeSearchNode(Address addr, const SearchNodePlain& node);
    void writeDeleteNode(Address addr, const DeleteNodePlain& node);

    // ----------------------------- update helpers -----------------------------
    Address allocateAddress();
    void releaseAddress(Address addr);
    EncSearchNode randomSearchPadding() const;
    EncDeleteNode randomDeletePadding() const;

    bool pairExists(const std::string& keyword, int docID) const;
    void unlinkFromKeywordList(const DeleteNodePlain& dnode);
    void unlinkFromFileList(const DeleteNodePlain& dnode);

    std::string encryptDocID(int docID) const;
    int decryptDocID(const std::string& enc) const;
};

#endif // INDEX_H
