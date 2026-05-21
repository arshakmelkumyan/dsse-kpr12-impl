#include "Index.h"

#include <algorithm>
#include <cstring>
#include <sstream>
#include <stdexcept>

namespace {
constexpr std::size_t RANDOMNESS_BYTES = 16;

std::vector<std::string> split(const std::string& s, char delim) {
    std::vector<std::string> out;
    std::stringstream ss(s);
    std::string item;
    while (std::getline(ss, item, delim)) out.push_back(item);
    return out;
}

std::string hexString(const std::string& s) {
    Crypto::ByteVec v(s.begin(), s.end());
    return Crypto::toHex(v);
}

std::string fromHexString(const std::string& h) {
    Crypto::ByteVec v = Crypto::fromHex(h);
    return std::string(v.begin(), v.end());
}

std::string u64ToString(std::uint64_t x) {
    return std::to_string(x);
}

std::uint64_t stringToU64(const std::string& s) {
    return static_cast<std::uint64_t>(std::stoull(s));
}

std::uint64_t firstEightBytesToU64(const Crypto::ByteVec& v) {
    if (v.size() < 8) throw std::runtime_error("PRF output too short");

    std::uint64_t x = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        x = (x << 8) | static_cast<std::uint64_t>(v[i]);
    }
    return x;
}
} // namespace

// ============================================================
// Init / Gen
// ============================================================
SecureIndex::SecureIndex(std::size_t initialCapacity) {
    K1 = Crypto::randomBytes(32);
    K2 = Crypto::randomBytes(32);
    K3 = Crypto::randomBytes(32);
    K4 = Crypto::randomBytes(32);

    // Address 0 is NIL, matching linked-list convention.
    As.reserve(initialCapacity + 1);
    Ad.reserve(initialCapacity + 1);
    As.push_back(randomSearchPadding());
    Ad.push_back(randomDeletePadding());

    for (Address addr = 1; addr <= initialCapacity; ++addr) {
        As.push_back(randomSearchPadding());
        Ad.push_back(randomDeletePadding());
        freeList.push_back(initialCapacity + 1 - addr); // pop_back returns 1 first
    }
}

// ============================================================
// PRF helpers
// ============================================================
Crypto::ByteVec SecureIndex::prf(const Crypto::ByteVec& key, const std::string& label) const {
    return Crypto::hmacSHA256(key, label);
}

SecureIndex::Token SecureIndex::prfHex(const Crypto::ByteVec& key, const std::string& label) const {
    return Crypto::toHex(prf(key, label));
}

Crypto::ByteVec SecureIndex::prfStream(const Crypto::ByteVec& key,
                                        const Crypto::ByteVec& r,
                                        std::size_t len) const {
    Crypto::ByteVec stream;
    stream.reserve(len);

    std::uint64_t counter = 0;
    while (stream.size() < len) {
        std::string input(r.begin(), r.end());
        input.append(reinterpret_cast<const char*>(&counter), sizeof(counter));
        Crypto::ByteVec block = Crypto::hmacSHA256(key, input);

        const std::size_t take = std::min(block.size(), len - stream.size());
        stream.insert(stream.end(), block.begin(), block.begin() + static_cast<std::ptrdiff_t>(take));
        ++counter;
    }

    return stream;
}

SecureIndex::Token SecureIndex::keywordTableToken(const std::string& keyword) const {
    return prfHex(K1, "kw:" + keyword);
}

Crypto::ByteVec SecureIndex::keywordHeadMaskKey(const std::string& keyword) const {
    return prf(K2, "kw:" + keyword);
}

Crypto::ByteVec SecureIndex::keywordNodeKey(const std::string& keyword) const {
    return prf(K3, "kw:" + keyword);
}

SecureIndex::Token SecureIndex::fileTableToken(int docID) const {
    return prfHex(K1, "file:" + std::to_string(docID));
}

Crypto::ByteVec SecureIndex::fileHeadMaskKey(int docID) const {
    return prf(K2, "file:" + std::to_string(docID));
}

Crypto::ByteVec SecureIndex::fileNodeKey(int docID) const {
    return prf(K3, "file:" + std::to_string(docID));
}

// ============================================================
// Masked Ts/Td heads
// ============================================================
std::string SecureIndex::maskAddress(Address addr, const Crypto::ByteVec& maskKey) const {
    const std::uint64_t mask = firstEightBytesToU64(maskKey);
    return u64ToString(static_cast<std::uint64_t>(addr) ^ mask);
}

SecureIndex::Address SecureIndex::unmaskAddress(const std::string& masked,
                                                 const Crypto::ByteVec& maskKey) const {
    const std::uint64_t mask = firstEightBytesToU64(maskKey);
    return static_cast<Address>(stringToU64(masked) ^ mask);
}

SecureIndex::Address SecureIndex::readKeywordHead(const std::string& keyword) const {
    auto it = Ts.find(keywordTableToken(keyword));
    if (it == Ts.end()) return NIL;
    return unmaskAddress(it->second, keywordHeadMaskKey(keyword));
}

SecureIndex::Address SecureIndex::readFileHead(int docID) const {
    auto it = Td.find(fileTableToken(docID));
    if (it == Td.end()) return NIL;
    return unmaskAddress(it->second, fileHeadMaskKey(docID));
}

void SecureIndex::writeKeywordHead(const std::string& keyword, Address addr) {
    Token t = keywordTableToken(keyword);
    if (addr == NIL) {
        Ts.erase(t);
        return;
    }
    Ts[t] = maskAddress(addr, keywordHeadMaskKey(keyword));
}

void SecureIndex::writeFileHead(int docID, Address addr) {
    Token t = fileTableToken(docID);
    if (addr == NIL) {
        Td.erase(t);
        return;
    }
    Td[t] = maskAddress(addr, fileHeadMaskKey(docID));
}

// ============================================================
// Node masking / unmasking
// ============================================================
std::string SecureIndex::protectPayload(const std::string& plain,
                                        const Crypto::ByteVec& nodeKey,
                                        const Crypto::ByteVec& r) const {
    Crypto::ByteVec data(plain.begin(), plain.end());
    Crypto::ByteVec pad = prfStream(nodeKey, r, data.size());

    for (std::size_t i = 0; i < data.size(); ++i) {
        data[i] ^= pad[i];
    }

    return Crypto::toHex(data);
}

std::string SecureIndex::revealPayload(const std::string& maskedHex,
                                       const Crypto::ByteVec& nodeKey,
                                       const Crypto::ByteVec& r) const {
    Crypto::ByteVec data = Crypto::fromHex(maskedHex);
    Crypto::ByteVec pad = prfStream(nodeKey, r, data.size());

    for (std::size_t i = 0; i < data.size(); ++i) {
        data[i] ^= pad[i];
    }

    return std::string(data.begin(), data.end());
}

// ============================================================
// Serialization
// ============================================================
std::string SecureIndex::serializeSearchNode(const SearchNodePlain& node) const {
    // docID | next | dual | hex(keyword)
    return std::to_string(node.docID) + "|" +
           std::to_string(node.next) + "|" +
           std::to_string(node.dual) + "|" +
           hexString(node.keyword);
}

SecureIndex::SearchNodePlain SecureIndex::parseSearchNode(const std::string& s) const {
    auto parts = split(s, '|');
    if (parts.size() != 4) throw std::runtime_error("Corrupt search node");

    SearchNodePlain node;
    node.docID = std::stoi(parts[0]);
    node.next = stringToU64(parts[1]);
    node.dual = stringToU64(parts[2]);
    node.keyword = fromHexString(parts[3]);
    return node;
}

std::string SecureIndex::serializeDeleteNode(const DeleteNodePlain& node) const {
    // docID | hex(keyword) | searchAddr | prevSearch | nextSearch | prevFile | nextFile
    return std::to_string(node.docID) + "|" +
           hexString(node.keyword) + "|" +
           std::to_string(node.searchAddr) + "|" +
           std::to_string(node.prevSearch) + "|" +
           std::to_string(node.nextSearch) + "|" +
           std::to_string(node.prevFile) + "|" +
           std::to_string(node.nextFile);
}

SecureIndex::DeleteNodePlain SecureIndex::parseDeleteNode(const std::string& s) const {
    auto parts = split(s, '|');
    if (parts.size() != 7) throw std::runtime_error("Corrupt delete node");

    DeleteNodePlain node;
    node.docID = std::stoi(parts[0]);
    node.keyword = fromHexString(parts[1]);
    node.searchAddr = stringToU64(parts[2]);
    node.prevSearch = stringToU64(parts[3]);
    node.nextSearch = stringToU64(parts[4]);
    node.prevFile = stringToU64(parts[5]);
    node.nextFile = stringToU64(parts[6]);
    return node;
}

SecureIndex::SearchNodePlain SecureIndex::readSearchNode(Address addr,
                                                          const std::string& keyword) const {
    if (addr == NIL || addr >= As.size() || !As[addr].occupied) {
        throw std::runtime_error("Invalid search-node address");
    }

    std::string plain = revealPayload(As[addr].maskedPayloadHex,
                                      keywordNodeKey(keyword),
                                      As[addr].r);
    SearchNodePlain node = parseSearchNode(plain);

    if (node.keyword != keyword) {
        throw std::runtime_error("Search-node keyword/key mismatch");
    }
    return node;
}

SecureIndex::DeleteNodePlain SecureIndex::readDeleteNode(Address addr, int docID) const {
    if (addr == NIL || addr >= Ad.size() || !Ad[addr].occupied) {
        throw std::runtime_error("Invalid delete-node address");
    }

    std::string plain = revealPayload(Ad[addr].maskedPayloadHex,
                                      fileNodeKey(docID),
                                      Ad[addr].r);
    DeleteNodePlain node = parseDeleteNode(plain);

    if (node.docID != docID) {
        throw std::runtime_error("Delete-node file/key mismatch");
    }
    return node;
}

void SecureIndex::writeSearchNode(Address addr, const SearchNodePlain& node) {
    if (addr == NIL || addr >= As.size()) {
        throw std::runtime_error("Invalid search-node write address");
    }

    As[addr].r = Crypto::randomBytes(RANDOMNESS_BYTES);
    As[addr].maskedPayloadHex = protectPayload(serializeSearchNode(node),
                                               keywordNodeKey(node.keyword),
                                               As[addr].r);
    As[addr].occupied = true;
}

void SecureIndex::writeDeleteNode(Address addr, const DeleteNodePlain& node) {
    if (addr == NIL || addr >= Ad.size()) {
        throw std::runtime_error("Invalid delete-node write address");
    }

    Ad[addr].r = Crypto::randomBytes(RANDOMNESS_BYTES);
    Ad[addr].maskedPayloadHex = protectPayload(serializeDeleteNode(node),
                                               fileNodeKey(node.docID),
                                               Ad[addr].r);
    Ad[addr].occupied = true;
}

// ============================================================
// Free list / padding
// ============================================================
SecureIndex::EncSearchNode SecureIndex::randomSearchPadding() const {
    EncSearchNode n;
    n.maskedPayloadHex = Crypto::toHex(Crypto::randomBytes(32));
    n.r = Crypto::randomBytes(RANDOMNESS_BYTES);
    n.occupied = false;
    return n;
}

SecureIndex::EncDeleteNode SecureIndex::randomDeletePadding() const {
    EncDeleteNode n;
    n.maskedPayloadHex = Crypto::toHex(Crypto::randomBytes(32));
    n.r = Crypto::randomBytes(RANDOMNESS_BYTES);
    n.occupied = false;
    return n;
}

SecureIndex::Address SecureIndex::allocateAddress() {
    if (!freeList.empty()) {
        Address addr = freeList.back();
        freeList.pop_back();
        return addr;
    }

    Address addr = static_cast<Address>(As.size());
    As.push_back(randomSearchPadding());
    Ad.push_back(randomDeletePadding());
    return addr;
}

void SecureIndex::releaseAddress(Address addr) {
    if (addr == NIL || addr >= As.size()) return;

    As[addr] = randomSearchPadding();
    Ad[addr] = randomDeletePadding();
    freeList.push_back(addr);
}

// ============================================================
// File/doc encryption demo
// ============================================================
std::string SecureIndex::encryptDocID(int docID) const {
    std::string plain = std::to_string(docID);
    Crypto::ByteVec pt(plain.begin(), plain.end());
    Crypto::ByteVec ct = Crypto::aesEncrypt(pt, K4, Crypto::ByteVec{});
    return Crypto::toHex(ct);
}

int SecureIndex::decryptDocID(const std::string& enc) const {
    Crypto::ByteVec ct = Crypto::fromHex(enc);
    Crypto::ByteVec pt = Crypto::aesDecrypt(ct, K4);
    return std::stoi(std::string(pt.begin(), pt.end()));
}

// ============================================================
// Utility: detect active pair to avoid duplicate keyword entries
// ============================================================
bool SecureIndex::pairExists(const std::string& keyword, int docID) const {
    Address curr = readKeywordHead(keyword);

    while (curr != NIL) {
        SearchNodePlain snode = readSearchNode(curr, keyword);
        if (snode.docID == docID) return true;
        curr = snode.next;
    }

    return false;
}

// ============================================================
// ADD: insert one file into multiple keyword lists and into L_f
// ============================================================
void SecureIndex::addDocument(int docID, const std::vector<std::string>& keywords) {
    if (keywords.empty()) return;

    // KPR12 treats the document keyword set as unique.
    std::vector<std::string> uniqueKeywords;
    std::unordered_set<std::string> seen;
    for (const auto& kw : keywords) {
        if (kw.empty()) continue;
        if (seen.insert(kw).second) uniqueKeywords.push_back(kw);
    }

    if (uniqueKeywords.empty()) return;

    // Store demo ciphertext once per file id.
    if (ciphertextStore.find(docID) == ciphertextStore.end()) {
        ciphertextStore[docID] = encryptDocID(docID);
    }

    for (const auto& keyword : uniqueKeywords) {
        // Preserve set semantics: a file should appear only once in L_w.
        if (pairExists(keyword, docID)) continue;

        Address phi = allocateAddress();

        // Insert at the head of keyword list L_w in As.
        Address oldKeywordHead = readKeywordHead(keyword);

        SearchNodePlain snode;
        snode.docID = docID;
        snode.next = oldKeywordHead;
        snode.dual = phi;       // parallel dual node in Ad
        snode.keyword = keyword;

        // Insert at the head of file deletion list L_f in Ad.
        Address oldFileHead = readFileHead(docID);

        DeleteNodePlain dnode;
        dnode.docID = docID;
        dnode.keyword = keyword;
        dnode.searchAddr = phi;
        dnode.prevSearch = NIL;
        dnode.nextSearch = oldKeywordHead;
        dnode.prevFile = NIL;
        dnode.nextFile = oldFileHead;

        writeSearchNode(phi, snode);
        writeDeleteNode(phi, dnode);

        // The old keyword head's dual node must now point back to phi.
        if (oldKeywordHead != NIL) {
            SearchNodePlain oldHeadSearch = readSearchNode(oldKeywordHead, keyword);
            DeleteNodePlain oldHeadDelete = readDeleteNode(oldHeadSearch.dual, oldHeadSearch.docID);
            oldHeadDelete.prevSearch = phi;
            writeDeleteNode(oldHeadSearch.dual, oldHeadDelete);
        }

        // The old file-list head must now point back to phi.
        if (oldFileHead != NIL) {
            DeleteNodePlain oldFileDelete = readDeleteNode(oldFileHead, docID);
            oldFileDelete.prevFile = phi;
            writeDeleteNode(oldFileHead, oldFileDelete);
        }

        writeKeywordHead(keyword, phi);
        writeFileHead(docID, phi);
    }
}

void SecureIndex::addDocument(const std::string& keyword, int docID) {
    addDocument(docID, std::vector<std::string>{keyword});
}

// ============================================================
// SEARCH: follow L_w in As
// ============================================================
std::vector<int> SecureIndex::search(const std::string& keyword) const {
    std::vector<int> result;

    Address curr = readKeywordHead(keyword);
    while (curr != NIL) {
        SearchNodePlain snode = readSearchNode(curr, keyword);

        // In a fuller system, the server would use the recovered id to return
        // ciphertextStore[id]. This demo returns plaintext ids for testing.
        result.push_back(snode.docID);
        curr = snode.next;
    }

    return result;
}

// ============================================================
// Linked-list unlink helpers
// ============================================================
void SecureIndex::unlinkFromKeywordList(const DeleteNodePlain& dnode) {
    const std::string& keyword = dnode.keyword;

    if (dnode.prevSearch == NIL) {
        writeKeywordHead(keyword, dnode.nextSearch);
    } else {
        SearchNodePlain prevSearch = readSearchNode(dnode.prevSearch, keyword);
        prevSearch.next = dnode.nextSearch;
        writeSearchNode(dnode.prevSearch, prevSearch);
    }

    if (dnode.nextSearch != NIL) {
        SearchNodePlain nextSearch = readSearchNode(dnode.nextSearch, keyword);
        DeleteNodePlain nextDelete = readDeleteNode(nextSearch.dual, nextSearch.docID);
        nextDelete.prevSearch = dnode.prevSearch;
        writeDeleteNode(nextSearch.dual, nextDelete);
    }
}

void SecureIndex::unlinkFromFileList(const DeleteNodePlain& dnode) {
    if (dnode.prevFile == NIL) {
        writeFileHead(dnode.docID, dnode.nextFile);
    } else {
        DeleteNodePlain prevFileDelete = readDeleteNode(dnode.prevFile, dnode.docID);
        prevFileDelete.nextFile = dnode.nextFile;
        writeDeleteNode(dnode.prevFile, prevFileDelete);
    }

    if (dnode.nextFile != NIL) {
        DeleteNodePlain nextFileDelete = readDeleteNode(dnode.nextFile, dnode.docID);
        nextFileDelete.prevFile = dnode.prevFile;
        writeDeleteNode(dnode.nextFile, nextFileDelete);
    }

    if (readFileHead(dnode.docID) == NIL) {
        ciphertextStore.erase(dnode.docID);
    }
}

// ============================================================
// DELETE: KPR12-style whole-file deletion via Td[file]
// ============================================================
void SecureIndex::deleteDocument(int docID) {
    Address curr = readFileHead(docID);
    if (curr == NIL) return;

    while (curr != NIL) {
        DeleteNodePlain dnode = readDeleteNode(curr, docID);
        Address nextFileNode = dnode.nextFile;

        // Remove corresponding As node from its keyword list.
        unlinkFromKeywordList(dnode);

        // Clear both As[phi] and Ad[phi], then return phi to the free list.
        releaseAddress(dnode.searchAddr);

        curr = nextFileNode;
    }

    writeFileHead(docID, NIL);
    ciphertextStore.erase(docID);
}

// ============================================================
// Compatibility deletion: remove only one (keyword, docID) pair
// ============================================================
void SecureIndex::deleteDocument(const std::string& keyword, int docID) {
    Address curr = readKeywordHead(keyword);

    while (curr != NIL) {
        SearchNodePlain snode = readSearchNode(curr, keyword);
        if (snode.docID == docID) {
            DeleteNodePlain dnode = readDeleteNode(snode.dual, docID);

            unlinkFromKeywordList(dnode);
            unlinkFromFileList(dnode);
            releaseAddress(dnode.searchAddr);
            return;
        }

        curr = snode.next;
    }
}
