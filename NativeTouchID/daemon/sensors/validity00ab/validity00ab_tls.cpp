//
// validity00ab_tls.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "validity00ab_tls.hpp"

#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonHMAC.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecRandom.h>
#include <algorithm>
#include <stdio.h>
#include <string.h>

#include "validity00ab_pair_tables.hpp"
#include "validity00ab_tables.hpp"

namespace validity00ab {

namespace {

inline uint16_t readLE16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t readLE32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

inline void appendLE16(std::vector<uint8_t> &v, uint16_t val) {
    v.push_back(static_cast<uint8_t>(val & 0xFFU));
    v.push_back(static_cast<uint8_t>((val >> 8) & 0xFFU));
}

inline void appendLE32(std::vector<uint8_t> &v, uint32_t val) {
    v.push_back(static_cast<uint8_t>(val & 0xFFU));
    v.push_back(static_cast<uint8_t>((val >> 8) & 0xFFU));
    v.push_back(static_cast<uint8_t>((val >> 16) & 0xFFU));
    v.push_back(static_cast<uint8_t>((val >> 24) & 0xFFU));
}

inline uint16_t readBE16(const uint8_t *p) {
    return (static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]);
}

inline void appendBE16(std::vector<uint8_t> &v, uint16_t val) {
    v.push_back(static_cast<uint8_t>((val >> 8) & 0xFFU));
    v.push_back(static_cast<uint8_t>(val & 0xFFU));
}

inline void appendBE24(std::vector<uint8_t> &v, uint32_t val) {
    v.push_back(static_cast<uint8_t>((val >> 16) & 0xFFU));
    v.push_back(static_cast<uint8_t>((val >> 8) & 0xFFU));
    v.push_back(static_cast<uint8_t>(val & 0xFFU));
}

void hmacSha256(const uint8_t *key, size_t keyLen, const uint8_t *data, size_t dataLen, uint8_t out[32]) {
    CCHmac(kCCHmacAlgSHA256, key, keyLen, data, dataLen, out);
}

bool constantTimeEqual(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++)
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

bool aes256CbcEncrypt(const uint8_t key[32],
                      const uint8_t iv[16],
                      const uint8_t *in,
                      size_t inLen,
                      std::vector<uint8_t> &out) {
    out.resize(inLen);
    size_t moved = 0;
    CCCryptorStatus st = CCCrypt(
        kCCEncrypt, kCCAlgorithmAES, 0, key, 32, iv, in, inLen, out.data(), out.size(), &moved);
    if (st != kCCSuccess || moved != inLen)
        return false;
    return true;
}

bool aes256CbcDecrypt(const uint8_t key[32],
                      const uint8_t iv[16],
                      const uint8_t *in,
                      size_t inLen,
                      std::vector<uint8_t> &out) {
    if (inLen == 0 || (inLen % 16) != 0)
        return false;
    out.resize(inLen);
    size_t moved = 0;
    CCCryptorStatus st = CCCrypt(
        kCCDecrypt, kCCAlgorithmAES, 0, key, 32, iv, in, inLen, out.data(), out.size(), &moved);
    if (st != kCCSuccess || moved != inLen)
        return false;
    return true;
}

std::string cfErrorDescription(CFErrorRef err) {
    if (!err)
        return "Security.framework error";
    CFStringRef desc = CFErrorCopyDescription(err);
    if (!desc)
        return "Security.framework error";
    char buf[256] {};
    std::string result;
    if (CFStringGetCString(desc, buf, sizeof(buf), kCFStringEncodingUTF8))
        result = buf;
    else
        result = "Security.framework error";
    CFRelease(desc);
    return result;
}

// -----------------------------------------------------------------------------
// Minimal NIST P-256 (secp256r1) scalar multiplication d * G in pure C++.
// Needed because newer Windows Synaptics drivers store x = y = 0 in the
// encrypted TLS private-key flash block, while macOS SecKeyCreateWithData
// requires the full 97-byte X9.63 representation (0x04 || X || Y || D).
// -----------------------------------------------------------------------------

struct U256 {
    uint64_t w[4]; // little-endian limbs: w[0] is least significant
};

// p = 2^256 - 2^224 + 2^192 + 2^96 - 1
static constexpr U256 kP256P = {{0xFFFFFFFFFFFFFFFFULL, 0x00000000FFFFFFFFULL,
                                 0x0000000000000000ULL, 0xFFFFFFFF00000001ULL}};

// Generator Gx, Gy
static constexpr U256 kP256Gx = {{0xF4A13945D898C296ULL, 0x77037D812DEB33A0ULL,
                                  0xF8BCE6E563A440F2ULL, 0x6B17D1F2E12C4247ULL}};
static constexpr U256 kP256Gy = {{0xCBB6406837BF51F5ULL, 0x2BCE33576B315ECEULL,
                                  0x8EE7EB4A7C0F9E16ULL, 0x4FE342E2FE1A7F9BULL}};

bool u256IsZero(const U256 &a) {
    return (a.w[0] | a.w[1] | a.w[2] | a.w[3]) == 0;
}

int u256Cmp(const U256 &a, const U256 &b) {
    for (int i = 3; i >= 0; i--) {
        if (a.w[i] < b.w[i])
            return -1;
        if (a.w[i] > b.w[i])
            return 1;
    }
    return 0;
}

U256 u256FromBE(const uint8_t be[32]) {
    U256 r {};
    for (int limb = 0; limb < 4; limb++) {
        uint64_t v = 0;
        int off = (3 - limb) * 8;
        for (int b = 0; b < 8; b++)
            v = (v << 8) | be[off + b];
        r.w[limb] = v;
    }
    return r;
}

void u256ToBE(const U256 &a, uint8_t be[32]) {
    for (int limb = 0; limb < 4; limb++) {
        uint64_t v = a.w[limb];
        int off = (3 - limb) * 8;
        for (int b = 7; b >= 0; b--) {
            be[off + b] = static_cast<uint8_t>(v & 0xFFU);
            v >>= 8;
        }
    }
}

uint64_t u256SubRaw(U256 &r, const U256 &a, const U256 &b) {
    unsigned __int128 borrow = 0;
    for (int i = 0; i < 4; i++) {
        unsigned __int128 ai = a.w[i];
        unsigned __int128 bi = static_cast<unsigned __int128>(b.w[i]) + borrow;
        r.w[i] = static_cast<uint64_t>(ai - bi);
        borrow = (ai < bi) ? 1 : 0;
    }
    return static_cast<uint64_t>(borrow);
}

uint64_t u256AddRaw(U256 &r, const U256 &a, const U256 &b) {
    unsigned __int128 carry = 0;
    for (int i = 0; i < 4; i++) {
        unsigned __int128 sum = static_cast<unsigned __int128>(a.w[i]) + b.w[i] + carry;
        r.w[i] = static_cast<uint64_t>(sum);
        carry = sum >> 64;
    }
    return static_cast<uint64_t>(carry);
}

U256 fpAdd(const U256 &a, const U256 &b) {
    U256 r {};
    uint64_t c = u256AddRaw(r, a, b);
    if (c || u256Cmp(r, kP256P) >= 0)
        u256SubRaw(r, r, kP256P);
    return r;
}

U256 fpSub(const U256 &a, const U256 &b) {
    U256 r {};
    if (u256SubRaw(r, a, b))
        u256AddRaw(r, r, kP256P);
    return r;
}

// Fast NIST P-256 Solinas reduction of a 512-bit product (16x uint32_t little-endian).
U256 fpReduce512(const uint32_t c[16]) {
    auto add32 = [](int64_t acc[9], int idx, int64_t v) { acc[idx] += v; };
    int64_t acc[9] {};
    for (int i = 0; i < 8; i++)
        acc[i] = c[i];

    // Standard FIPS 186-4 P-256 reduction:
    // s1 = (c15, c14, c13, c12, c11, 0, 0, 0) * 2
    add32(acc, 3, 2LL * c[11]);
    add32(acc, 4, 2LL * c[12]);
    add32(acc, 5, 2LL * c[13]);
    add32(acc, 6, 2LL * c[14]);
    add32(acc, 7, 2LL * c[15]);
    // s2 = (0, c15, c14, c13, c12, 0, 0, 0) * 2
    add32(acc, 3, 2LL * c[12]);
    add32(acc, 4, 2LL * c[13]);
    add32(acc, 5, 2LL * c[14]);
    add32(acc, 6, 2LL * c[15]);
    // s3 = (c15, c14, 0, 0, 0, c10, c9, c8)
    add32(acc, 0, c[8]);
    add32(acc, 1, c[9]);
    add32(acc, 2, c[10]);
    add32(acc, 6, c[14]);
    add32(acc, 7, c[15]);
    // s4 = (c8, c13, c15, c14, c13, c11, c10, c9)
    add32(acc, 0, c[9]);
    add32(acc, 1, c[10]);
    add32(acc, 2, c[11]);
    add32(acc, 3, c[13]);
    add32(acc, 4, c[14]);
    add32(acc, 5, c[15]);
    add32(acc, 6, c[13]);
    add32(acc, 7, c[8]);
    // -d1 = -(c10, c8, 0, 0, 0, c13, c12, c11)
    add32(acc, 0, -static_cast<int64_t>(c[11]));
    add32(acc, 1, -static_cast<int64_t>(c[12]));
    add32(acc, 2, -static_cast<int64_t>(c[13]));
    add32(acc, 6, -static_cast<int64_t>(c[8]));
    add32(acc, 7, -static_cast<int64_t>(c[10]));
    // -d2 = -(c11, c9, 0, 0, c15, c14, c13, c12)
    add32(acc, 0, -static_cast<int64_t>(c[12]));
    add32(acc, 1, -static_cast<int64_t>(c[13]));
    add32(acc, 2, -static_cast<int64_t>(c[14]));
    add32(acc, 3, -static_cast<int64_t>(c[15]));
    add32(acc, 6, -static_cast<int64_t>(c[9]));
    add32(acc, 7, -static_cast<int64_t>(c[11]));
    // -d3 = -(c12, 0, c10, c9, c8, c15, c14, c13)
    add32(acc, 0, -static_cast<int64_t>(c[13]));
    add32(acc, 1, -static_cast<int64_t>(c[14]));
    add32(acc, 2, -static_cast<int64_t>(c[15]));
    add32(acc, 3, -static_cast<int64_t>(c[8]));
    add32(acc, 4, -static_cast<int64_t>(c[9]));
    add32(acc, 5, -static_cast<int64_t>(c[10]));
    add32(acc, 7, -static_cast<int64_t>(c[12]));
    // -d4 = -(c13, 0, c11, c10, c9, 0, c15, c14)
    add32(acc, 0, -static_cast<int64_t>(c[14]));
    add32(acc, 1, -static_cast<int64_t>(c[15]));
    add32(acc, 3, -static_cast<int64_t>(c[9]));
    add32(acc, 4, -static_cast<int64_t>(c[10]));
    add32(acc, 5, -static_cast<int64_t>(c[11]));
    add32(acc, 7, -static_cast<int64_t>(c[13]));

    // Propagate signed carries across 32-bit limbs.
    int64_t carry = 0;
    for (int i = 0; i < 8; i++) {
        int64_t v = acc[i] + carry;
        acc[i] = v & 0xFFFFFFFFLL;
        carry = v >> 32;
    }

    U256 r {};
    for (int i = 0; i < 4; i++)
        r.w[i] = static_cast<uint64_t>(acc[2 * i]) | (static_cast<uint64_t>(acc[2 * i + 1]) << 32);

    while (carry > 0) {
        uint64_t b = u256SubRaw(r, r, kP256P);
        carry -= static_cast<int64_t>(b);
    }
    while (carry < 0) {
        uint64_t cc = u256AddRaw(r, r, kP256P);
        carry += static_cast<int64_t>(cc);
    }
    while (u256Cmp(r, kP256P) >= 0)
        u256SubRaw(r, r, kP256P);
    return r;
}

U256 fpMul(const U256 &a, const U256 &b) {
    uint64_t prod[8] {};
    for (int i = 0; i < 4; i++) {
        unsigned __int128 carry = 0;
        for (int j = 0; j < 4; j++) {
            unsigned __int128 cur = static_cast<unsigned __int128>(a.w[i]) * b.w[j] + prod[i + j] + carry;
            prod[i + j] = static_cast<uint64_t>(cur);
            carry = cur >> 64;
        }
        prod[i + 4] += static_cast<uint64_t>(carry);
    }
    uint32_t c[16] {};
    for (int i = 0; i < 8; i++) {
        c[2 * i] = static_cast<uint32_t>(prod[i] & 0xFFFFFFFFULL);
        c[2 * i + 1] = static_cast<uint32_t>(prod[i] >> 32);
    }
    return fpReduce512(c);
}

U256 fpSqr(const U256 &a) { return fpMul(a, a); }

// Fermat inversion: a^(p-2) mod p
U256 fpInv(const U256 &a) {
    U256 exp = kP256P;
    U256 two = {{2, 0, 0, 0}};
    u256SubRaw(exp, exp, two);

    U256 res = {{1, 0, 0, 0}};
    U256 base = a;
    for (int bit = 0; bit < 256; bit++) {
        if ((exp.w[bit / 64] >> (bit % 64)) & 1ULL)
            res = fpMul(res, base);
        base = fpSqr(base);
    }
    return res;
}

struct JacPoint {
    U256 x;
    U256 y;
    U256 z;
    bool inf {true};
};

JacPoint p256Double(const JacPoint &p) {
    if (p.inf || u256IsZero(p.y))
        return JacPoint {};
    // Since a = -3 mod p: M = 3*(X - Z^2)*(X + Z^2)
    U256 z2 = fpSqr(p.z);
    U256 m = fpMul(fpSub(p.x, z2), fpAdd(p.x, z2));
    m = fpAdd(fpAdd(m, m), m);

    U256 y2 = fpSqr(p.y);
    U256 s = fpMul(p.x, y2);
    s = fpAdd(s, s);
    s = fpAdd(s, s); // 4*X*Y^2

    U256 x3 = fpSub(fpSqr(m), fpAdd(s, s));
    U256 y4 = fpSqr(y2);
    U256 eightY4 = fpAdd(y4, y4);
    eightY4 = fpAdd(eightY4, eightY4);
    eightY4 = fpAdd(eightY4, eightY4);
    U256 y3 = fpSub(fpMul(m, fpSub(s, x3)), eightY4);
    U256 z3 = fpMul(p.y, p.z);
    z3 = fpAdd(z3, z3);

    JacPoint r {};
    r.x = x3;
    r.y = y3;
    r.z = z3;
    r.inf = false;
    return r;
}

JacPoint p256Add(const JacPoint &p, const JacPoint &q) {
    if (p.inf)
        return q;
    if (q.inf)
        return p;

    U256 z1z1 = fpSqr(p.z);
    U256 z2z2 = fpSqr(q.z);
    U256 u1 = fpMul(p.x, z2z2);
    U256 u2 = fpMul(q.x, z1z1);
    U256 s1 = fpMul(p.y, fpMul(q.z, z2z2));
    U256 s2 = fpMul(q.y, fpMul(p.z, z1z1));

    if (u256Cmp(u1, u2) == 0) {
        if (u256Cmp(s1, s2) == 0)
            return p256Double(p);
        return JacPoint {};
    }

    U256 h = fpSub(u2, u1);
    U256 r = fpSub(s2, s1);
    U256 h2 = fpSqr(h);
    U256 h3 = fpMul(h, h2);
    U256 u1h2 = fpMul(u1, h2);

    U256 x3 = fpSub(fpSub(fpSqr(r), h3), fpAdd(u1h2, u1h2));
    U256 y3 = fpSub(fpMul(r, fpSub(u1h2, x3)), fpMul(s1, h3));
    U256 z3 = fpMul(fpMul(p.z, q.z), h);

    JacPoint out {};
    out.x = x3;
    out.y = y3;
    out.z = z3;
    out.inf = false;
    return out;
}

bool p256DerivePublicFromPrivate(const uint8_t dBE[32], uint8_t xBE[32], uint8_t yBE[32]) {
    U256 d = u256FromBE(dBE);
    if (u256IsZero(d))
        return false;

    JacPoint base {};
    base.x = kP256Gx;
    base.y = kP256Gy;
    base.z = {{1, 0, 0, 0}};
    base.inf = false;

    JacPoint acc {};
    for (int bit = 255; bit >= 0; bit--) {
        acc = p256Double(acc);
        if ((d.w[bit / 64] >> (bit % 64)) & 1ULL)
            acc = p256Add(acc, base);
    }
    if (acc.inf)
        return false;

    U256 zInv = fpInv(acc.z);
    U256 zInv2 = fpSqr(zInv);
    U256 zInv3 = fpMul(zInv2, zInv);
    U256 ax = fpMul(acc.x, zInv2);
    U256 ay = fpMul(acc.y, zInv3);
    u256ToBE(ax, xBE);
    u256ToBE(ay, yBE);
    return true;
}

SecKeyRef createP256PublicKey(const uint8_t uncompressed[65], std::string *errorOut) {
    CFDataRef keyData = CFDataCreate(kCFAllocatorDefault, uncompressed, 65);
    if (!keyData)
        return nullptr;

    const void *keys[] = {kSecAttrKeyType, kSecAttrKeyClass, kSecAttrKeySizeInBits};
    int bits = 256;
    CFNumberRef bitsNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &bits);
    const void *vals[] = {kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClassPublic, bitsNum};
    CFDictionaryRef attrs = CFDictionaryCreate(
        kCFAllocatorDefault, keys, vals, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);

    CFErrorRef err = nullptr;
    SecKeyRef key = SecKeyCreateWithData(keyData, attrs, &err);
    CFRelease(attrs);
    CFRelease(bitsNum);
    CFRelease(keyData);
    if (!key) {
        if (errorOut)
            *errorOut = "SecKeyCreateWithData(P-256 public) failed: " + cfErrorDescription(err);
        if (err)
            CFRelease(err);
    }
    return key;
}

SecKeyRef createP256PrivateKey(const uint8_t x963Priv[97], std::string *errorOut) {
    CFDataRef keyData = CFDataCreate(kCFAllocatorDefault, x963Priv, 97);
    if (!keyData)
        return nullptr;

    const void *keys[] = {kSecAttrKeyType, kSecAttrKeyClass, kSecAttrKeySizeInBits};
    int bits = 256;
    CFNumberRef bitsNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &bits);
    const void *vals[] = {kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClassPrivate, bitsNum};
    CFDictionaryRef attrs = CFDictionaryCreate(
        kCFAllocatorDefault, keys, vals, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);

    CFErrorRef err = nullptr;
    SecKeyRef key = SecKeyCreateWithData(keyData, attrs, &err);
    CFRelease(attrs);
    CFRelease(bitsNum);
    CFRelease(keyData);
    if (!key) {
        if (errorOut)
            *errorOut = "SecKeyCreateWithData(P-256 private) failed: " + cfErrorDescription(err);
        if (err)
            CFRelease(err);
    }
    return key;
}

} // namespace

ValidityTls::~ValidityTls() { releaseKeys(); }

void ValidityTls::releaseKeys() {
    if (privKey_) {
        CFRelease(privKey_);
        privKey_ = nullptr;
    }
    if (ecdhPubKey_) {
        CFRelease(ecdhPubKey_);
        ecdhPubKey_ = nullptr;
    }
}

void ValidityTls::reset() {
    secureRx_ = false;
    secureTx_ = false;
    sessionPubUncompressed_.clear();
}

std::vector<uint8_t> ValidityTls::prf(
    const uint8_t *secret, size_t secretLen, const uint8_t *seed, size_t seedLen, size_t outLen) {
    std::vector<uint8_t> result;
    result.reserve(((outLen + 31) / 32) * 32);

    uint8_t a[32] {};
    hmacSha256(secret, secretLen, seed, seedLen, a);

    std::vector<uint8_t> aPlusSeed(32 + seedLen);
    memcpy(aPlusSeed.data() + 32, seed, seedLen);

    while (result.size() < outLen) {
        memcpy(aPlusSeed.data(), a, 32);
        uint8_t block[32] {};
        hmacSha256(secret, secretLen, aPlusSeed.data(), aPlusSeed.size(), block);
        result.insert(result.end(), block, block + 32);
        hmacSha256(secret, secretLen, a, 32, a);
    }
    result.resize(outLen);
    return result;
}

void ValidityTls::setHwKey(const std::string &productName, const std::string &serialNumber) {
    std::vector<uint8_t> gwkSeed;
    gwkSeed.reserve(3 + productName.size() + 1 + serialNumber.size() + 1);
    gwkSeed.push_back('G');
    gwkSeed.push_back('W');
    gwkSeed.push_back('K');
    gwkSeed.insert(gwkSeed.end(), productName.begin(), productName.end());
    gwkSeed.push_back(0x00);
    gwkSeed.insert(gwkSeed.end(), serialNumber.begin(), serialNumber.end());
    gwkSeed.push_back(0x00);

    std::vector<uint8_t> encKey =
        prf(kPasswordHardcoded, sizeof(kPasswordHardcoded), gwkSeed.data(), gwkSeed.size(), 32);
    memcpy(pskEncKey_, encKey.data(), 32);

    std::vector<uint8_t> valSeed;
    valSeed.reserve(8 + sizeof(kGwkSignHardcoded));
    const char *label = "GWK_SIGN";
    valSeed.insert(valSeed.end(), label, label + 8);
    valSeed.insert(valSeed.end(), kGwkSignHardcoded, kGwkSignHardcoded + sizeof(kGwkSignHardcoded));

    std::vector<uint8_t> valKey = prf(pskEncKey_, 32, valSeed.data(), valSeed.size(), 32);
    memcpy(pskValKey_, valKey.data(), 32);
}

bool ValidityTls::handlePrivBlob(const uint8_t *body, size_t len, std::string *errorOut) {
    if (len < 1 + 16 + 16 + 32) {
        if (errorOut)
            *errorOut = "TLS private key flash block is truncated";
        return false;
    }
    if (body[0] != 0x02U) {
        if (errorOut)
            *errorOut = "Unexpected TLS private key prefix (expected 0x02)";
        return false;
    }

    const uint8_t *c = body + 1;
    const size_t cLen = len - 1 - 32;
    const uint8_t *hs = body + len - 32;

    uint8_t sig[32] {};
    hmacSha256(pskValKey_, 32, c, cLen, sig);
    if (!constantTimeEqual(sig, hs, 32)) {
        if (errorOut)
            *errorOut = "TLS private key HMAC verification failed (check hw_product / hw_serial DMI values)";
        return false;
    }

    if (cLen < 32 || ((cLen - 16) % 16) != 0) {
        if (errorOut)
            *errorOut = "Invalid TLS private key ciphertext length";
        return false;
    }

    std::vector<uint8_t> plain;
    if (!aes256CbcDecrypt(pskEncKey_, c, c + 16, cLen - 16, plain)) {
        if (errorOut)
            *errorOut = "AES-256-CBC decrypt of TLS private key failed";
        return false;
    }

    // Standard PKCS#7 unpad
    if (plain.empty()) {
        if (errorOut)
            *errorOut = "Empty decrypted TLS private key";
        return false;
    }
    uint8_t padLen = plain.back();
    if (padLen == 0 || padLen > 16 || padLen > plain.size()) {
        if (errorOut)
            *errorOut = "Invalid PKCS#7 padding in decrypted TLS private key";
        return false;
    }
    plain.resize(plain.size() - padLen);
    if (plain.size() < 96) {
        if (errorOut)
            *errorOut = "Decrypted TLS private key payload too short (<96 bytes)";
        return false;
    }

    // Layout: x[32] || y[32] || d[32] in little-endian.
    uint8_t xBE[32] {};
    uint8_t yBE[32] {};
    uint8_t dBE[32] {};
    for (int i = 0; i < 32; i++) {
        xBE[i] = plain[31 - i];
        yBE[i] = plain[63 - i];
        dBE[i] = plain[95 - i];
    }

    // Always derive (X, Y) = d * G from d so zeroed X/Y from newer Windows drivers work reliably.
    if (!p256DerivePublicFromPrivate(dBE, xBE, yBE)) {
        if (errorOut)
            *errorOut = "Failed to derive P-256 public key from private scalar d";
        return false;
    }

    uint8_t x963Priv[97] {};
    x963Priv[0] = 0x04U;
    memcpy(x963Priv + 1, xBE, 32);
    memcpy(x963Priv + 33, yBE, 32);
    memcpy(x963Priv + 65, dBE, 32);

    if (privKey_) {
        CFRelease(privKey_);
        privKey_ = nullptr;
    }
    privKey_ = createP256PrivateKey(x963Priv, errorOut);
    if (!privKey_)
        return false;
    privBlob_.assign(body, body + len);
    return true;
}

bool ValidityTls::handleEcdhBlob(const uint8_t *body, size_t len, std::string *errorOut) {
    if (len < 0x94U) {
        if (errorOut)
            *errorOut = "ECDH flash block too short";
        return false;
    }

    const uint8_t *keyBlock = body;
    uint8_t uncompressed[65] {};
    uncompressed[0] = 0x04U;
    for (int i = 0; i < 32; i++) {
        uncompressed[1 + i] = keyBlock[0x08 + 31 - i];
        uncompressed[33 + i] = keyBlock[0x4C + 31 - i];
    }

    uint32_t sigLen = readLE32(body + 0x90);
    if (0x94U + sigLen > len) {
        if (errorOut)
            *errorOut = "ECDH signature length exceeds block size";
        return false;
    }

    // Verify signature using hardcoded Synaptics firmware public key.
    SecKeyRef fwPub = createP256PublicKey(kFwPubKeyUncompressed, errorOut);
    if (!fwPub)
        return false;

    CFDataRef msgData = CFDataCreate(kCFAllocatorDefault, keyBlock, 0x90);
    CFDataRef sigData = CFDataCreate(kCFAllocatorDefault, body + 0x94, sigLen);
    CFErrorRef err = nullptr;
    Boolean verified = SecKeyVerifySignature(
        fwPub, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, msgData, sigData, &err);
    CFRelease(sigData);
    CFRelease(msgData);
    CFRelease(fwPub);

    if (!verified) {
        if (errorOut)
            *errorOut = "ECDH flash key signature verification failed: " + cfErrorDescription(err);
        if (err)
            CFRelease(err);
        return false;
    }

    if (ecdhPubKey_) {
        CFRelease(ecdhPubKey_);
        ecdhPubKey_ = nullptr;
    }
    ecdhPubKey_ = createP256PublicKey(uncompressed, errorOut);
    if (!ecdhPubKey_)
        return false;
    ecdhBlob_.assign(body, body + len);
    return true;
}

bool ValidityTls::parseTlsFlash(const std::vector<uint8_t> &flashData, std::string *errorOut) {
    releaseKeys();
    tlsCert_.clear();
    privBlob_.clear();
    ecdhBlob_.clear();

    bool seenCert = false;
    bool seenPriv = false;
    bool seenEcdh = false;

    size_t pos = 0;
    while (pos + 36 <= flashData.size()) {
        uint16_t id = readLE16(flashData.data() + pos);
        uint16_t sz = readLE16(flashData.data() + pos + 2);
        const uint8_t *expectedHash = flashData.data() + pos + 4;
        pos += 36;

        if (id == 0xFFFFU)
            break;

        if (pos + sz > flashData.size()) {
            if (errorOut)
                *errorOut = "Truncated block in TLS flash partition";
            return false;
        }

        const uint8_t *body = flashData.data() + pos;
        pos += sz;

        uint8_t actualHash[32] {};
        CC_SHA256(body, static_cast<CC_LONG>(sz), actualHash);
        if (!constantTimeEqual(actualHash, expectedHash, 32)) {
            if (errorOut)
                *errorOut = "SHA-256 mismatch in TLS flash partition";
            return false;
        }

        if (id == 3) {
            tlsCert_.assign(body, body + sz);
            seenCert = true;
        } else if (id == 4) {
            if (!handlePrivBlob(body, sz, errorOut))
                return false;
            seenPriv = true;
        } else if (id == 6) {
            if (!handleEcdhBlob(body, sz, errorOut))
                return false;
            seenEcdh = true;
        }
    }

    if (!seenCert || !seenPriv || !seenEcdh) {
        if (errorOut) {
            *errorOut = "TLS partition on sensor is uninitialized or incomplete "
                        "(pair in Windows Hello, or run 'sudo /usr/local/libexec/ntidd "
                        "--sensor validity00ab --tool factory-pair confirm' on macOS-only machines)";
        }
        return false;
    }
    return true;
}

bool ValidityTls::rawCmd(NTIDUSBDevice &usb,
                         const uint8_t *payload,
                         size_t length,
                         std::vector<uint8_t> &responseOut,
                         uint32_t timeoutMs,
                         std::string *errorOut) {
    return usbRawCmd(usb, payload, length, responseOut, timeoutMs, errorOut);
}

bool ValidityTls::generateClientKeypair(uint8_t xBEOut[32],
                                        uint8_t yBEOut[32],
                                        uint8_t dBEOut[32],
                                        std::string *errorOut) const {
    const void *keys[] = {kSecAttrKeyType, kSecAttrKeySizeInBits};
    int bits = 256;
    CFNumberRef bitsNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &bits);
    const void *vals[] = {kSecAttrKeyTypeECSECPrimeRandom, bitsNum};
    CFDictionaryRef attrs = CFDictionaryCreate(
        kCFAllocatorDefault, keys, vals, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);

    CFErrorRef err = nullptr;
    SecKeyRef key = SecKeyCreateRandomKey(attrs, &err);
    CFRelease(attrs);
    CFRelease(bitsNum);
    if (!key) {
        if (errorOut)
            *errorOut = "SecKeyCreateRandomKey(P-256) failed: " + cfErrorDescription(err);
        if (err)
            CFRelease(err);
        return false;
    }

    CFDataRef raw = SecKeyCopyExternalRepresentation(key, &err);
    CFRelease(key);
    if (!raw) {
        if (errorOut)
            *errorOut = "SecKeyCopyExternalRepresentation(P-256) failed: " + cfErrorDescription(err);
        if (err)
            CFRelease(err);
        return false;
    }

    bool ok = false;
    if (CFDataGetLength(raw) == 97) {
        const uint8_t *p = CFDataGetBytePtr(raw);
        if (p && p[0] == 0x04U) {
            memcpy(xBEOut, p + 1, 32);
            memcpy(yBEOut, p + 33, 32);
            memcpy(dBEOut, p + 65, 32);
            ok = true;
        }
    }
    CFRelease(raw);
    if (!ok && errorOut)
        *errorOut = "Unexpected P-256 external key representation";
    return ok;
}

bool ValidityTls::buildHsSignedCert(const uint8_t xBE[32],
                                    const uint8_t yBE[32],
                                    std::vector<uint8_t> &certOut,
                                    std::string *errorOut) const {
    // Message layout (184 bytes): <LL(0x17, 0x20) + x_LE(32) + zeroes(0x24) + y_LE(32) + zeroes(0x4C).
    std::vector<uint8_t> msg;
    msg.reserve(444);
    appendLE32(msg, 0x17U);
    appendLE32(msg, 0x20U);
    for (int i = 0; i < 32; i++)
        msg.push_back(xBE[31 - i]);
    msg.insert(msg.end(), 0x24U, 0x00U);
    for (int i = 0; i < 32; i++)
        msg.push_back(yBE[31 - i]);
    msg.insert(msg.end(), 0x4CU, 0x00U);

    // Derive hardcoded HS signing key scalar: prf(pwd[0..15], "HS_KEY_PAIR_GEN" || pwd[16..31] || 0xAA 0xAA, 32) reversed.
    std::vector<uint8_t> seed;
    const char *label = "HS_KEY_PAIR_GEN";
    seed.insert(seed.end(), label, label + 15);
    seed.insert(seed.end(), kPasswordHardcoded + 16, kPasswordHardcoded + 32);
    seed.push_back(0xAAU);
    seed.push_back(0xAAU);

    std::vector<uint8_t> hsLE = prf(kPasswordHardcoded, 16, seed.data(), seed.size(), 32);
    uint8_t hsDBE[32] {};
    for (int i = 0; i < 32; i++)
        hsDBE[i] = hsLE[31 - i];

    uint8_t hsXBE[32] {};
    uint8_t hsYBE[32] {};
    if (!p256DerivePublicFromPrivate(hsDBE, hsXBE, hsYBE)) {
        if (errorOut)
            *errorOut = "Failed to derive HS signing public key";
        return false;
    }

    uint8_t x963Hs[97] {};
    x963Hs[0] = 0x04U;
    memcpy(x963Hs + 1, hsXBE, 32);
    memcpy(x963Hs + 33, hsYBE, 32);
    memcpy(x963Hs + 65, hsDBE, 32);

    SecKeyRef hsKey = createP256PrivateKey(x963Hs, errorOut);
    if (!hsKey)
        return false;

    CFDataRef msgData = CFDataCreate(kCFAllocatorDefault, msg.data(), static_cast<CFIndex>(msg.size()));
    CFErrorRef err = nullptr;
    CFDataRef sigData = SecKeyCreateSignature(
        hsKey, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, msgData, &err);
    CFRelease(msgData);
    CFRelease(hsKey);
    if (!sigData) {
        if (errorOut)
            *errorOut = "SecKeyCreateSignature(HS cert) failed: " + cfErrorDescription(err);
        if (err)
            CFRelease(err);
        return false;
    }

    const size_t sigLen = static_cast<size_t>(CFDataGetLength(sigData));
    const uint8_t *sigPtr = CFDataGetBytePtr(sigData);
    appendLE32(msg, static_cast<uint32_t>(sigLen));
    msg.insert(msg.end(), sigPtr, sigPtr + sigLen);
    CFRelease(sigData);

    if (msg.size() > 444U) {
        if (errorOut)
            *errorOut = "HS-signed client certificate exceeds 444 bytes";
        return false;
    }
    msg.resize(444U, 0x00U);
    certOut = std::move(msg);
    return true;
}

bool ValidityTls::encryptClientPrivateKey(const uint8_t xBE[32],
                                          const uint8_t yBE[32],
                                          const uint8_t dBE[32],
                                          std::vector<uint8_t> &privBlobOut,
                                          std::string *errorOut) const {
    // Plaintext: x_LE(32) || y_LE(32) || d_LE(32) + PKCS#7 pad (16 bytes of 0x10) = 112 bytes.
    std::vector<uint8_t> plain;
    plain.reserve(112);
    for (int i = 0; i < 32; i++)
        plain.push_back(xBE[31 - i]);
    for (int i = 0; i < 32; i++)
        plain.push_back(yBE[31 - i]);
    for (int i = 0; i < 32; i++)
        plain.push_back(dBE[31 - i]);
    const uint8_t padLen = static_cast<uint8_t>(16U - (plain.size() % 16U));
    plain.insert(plain.end(), padLen, padLen);

    uint8_t iv[16] {};
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(iv), iv) != errSecSuccess) {
        if (errorOut)
            *errorOut = "SecRandomCopyBytes(IV) failed";
        return false;
    }

    std::vector<uint8_t> ct;
    if (!aes256CbcEncrypt(pskEncKey_, iv, plain.data(), plain.size(), ct)) {
        if (errorOut)
            *errorOut = "AES-256-CBC encrypt of client private key failed";
        return false;
    }

    std::vector<uint8_t> c;
    c.reserve(16 + ct.size());
    c.insert(c.end(), iv, iv + 16);
    c.insert(c.end(), ct.begin(), ct.end());

    uint8_t sig[32] {};
    hmacSha256(pskValKey_, 32, c.data(), c.size(), sig);

    privBlobOut.clear();
    privBlobOut.reserve(1 + c.size() + 32);
    privBlobOut.push_back(0x02U);
    privBlobOut.insert(privBlobOut.end(), c.begin(), c.end());
    privBlobOut.insert(privBlobOut.end(), sig, sig + 32);
    return true;
}

void ValidityTls::setClientCert(const uint8_t *data, size_t len) {
    tlsCert_.assign(data, data + len);
}

bool ValidityTls::loadPrivBlob(const std::vector<uint8_t> &blob, std::string *errorOut) {
    return handlePrivBlob(blob.data(), blob.size(), errorOut);
}

bool ValidityTls::loadEcdhBlob(const std::vector<uint8_t> &blob, std::string *errorOut) {
    return handleEcdhBlob(blob.data(), blob.size(), errorOut);
}

bool ValidityTls::makeTlsFlash(std::vector<uint8_t> &flashOut, std::string *errorOut) const {
    if (privBlob_.empty() || tlsCert_.empty() || ecdhBlob_.empty()) {
        if (errorOut)
            *errorOut = "TLS flash build requires privBlob, tlsCert, and ecdhBlob";
        return false;
    }

    auto appendBlock = [](std::vector<uint8_t> &dst, uint16_t id, const uint8_t *body, size_t len) {
        appendLE16(dst, id);
        appendLE16(dst, static_cast<uint16_t>(len));
        uint8_t digest[32] {};
        CC_SHA256(body, static_cast<CC_LONG>(len), digest);
        dst.insert(dst.end(), digest, digest + 32);
        dst.insert(dst.end(), body, body + len);
    };

    std::vector<uint8_t> out;
    out.reserve(0x1000U);
    const uint8_t zero1[1] = {0x00U};
    const std::vector<uint8_t> zeroes256(0x100U, 0x00U);

    appendBlock(out, 0U, zero1, sizeof(zero1));
    appendBlock(out, 4U, privBlob_.data(), privBlob_.size());
    appendBlock(out, 3U, tlsCert_.data(), tlsCert_.size());
    appendBlock(out, 5U, kCrtHardcoded, sizeof(kCrtHardcoded));
    appendBlock(out, 1U, zeroes256.data(), zeroes256.size());
    appendBlock(out, 2U, zeroes256.data(), zeroes256.size());
    appendBlock(out, 6U, ecdhBlob_.data(), ecdhBlob_.size());

    if (out.size() > 0x1000U) {
        if (errorOut)
            *errorOut = "Constructed TLS flash partition exceeds 0x1000 bytes";
        return false;
    }
    out.resize(0x1000U, 0xFFU);
    flashOut = std::move(out);
    return true;
}

bool ValidityTls::usbRawCmd(NTIDUSBDevice &usb,
                            const uint8_t *tx,
                            size_t txLen,
                            std::vector<uint8_t> &rxOut,
                            uint32_t timeoutMs,
                            std::string *errorOut) {
    if (!usb.bulkWrite(tx, txLen, timeoutMs, errorOut))
        return false;

    std::vector<uint8_t> buf(102400);
    size_t got = 0;
    bool timedOut = false;
    if (!usb.bulkRead(buf.data(), buf.size(), got, timeoutMs, &timedOut, errorOut)) {
        if (timedOut && errorOut && errorOut->empty())
            *errorOut = "USB bulkRead timed out";
        return false;
    }
    rxOut.assign(buf.data(), buf.data() + got);
    return true;
}

std::vector<uint8_t> ValidityTls::withNegHdr(uint8_t type, const std::vector<uint8_t> &body) {
    std::vector<uint8_t> out;
    out.reserve(4 + body.size());
    out.push_back(type);
    appendBE24(out, static_cast<uint32_t>(body.size()));
    out.insert(out.end(), body.begin(), body.end());
    CC_SHA256_Update(&handshakeHash_, out.data(), static_cast<CC_LONG>(out.size()));
    return out;
}

std::vector<uint8_t> ValidityTls::makeClientHello() {
    (void)SecRandomCopyBytes(kSecRandomDefault, sizeof(clientRandom_), clientRandom_);

    std::vector<uint8_t> h;
    h.push_back(0x03);
    h.push_back(0x03);
    h.insert(h.end(), clientRandom_, clientRandom_ + 32);

    // 7-byte zero session ID
    h.push_back(0x07);
    for (int i = 0; i < 7; i++)
        h.push_back(0x00);

    // Cipher suites: 0xC005, 0x003D, 0x008D
    appendBE16(h, 6);
    appendBE16(h, 0xC005U);
    appendBE16(h, 0x003DU);
    appendBE16(h, 0x008DU);

    // No compression
    h.push_back(0x00);

    // Extensions with Synaptics quirk: length field = len(exts) - 2
    std::vector<uint8_t> exts;
    appendBE16(exts, 0x0004U);
    appendBE16(exts, 2);
    appendBE16(exts, 0x0017U);

    appendBE16(exts, 0x000BU);
    appendBE16(exts, 2);
    exts.push_back(0x01);
    exts.push_back(0x00);

    appendBE16(h, static_cast<uint16_t>(exts.size() - 2));
    h.insert(h.end(), exts.begin(), exts.end());

    return withNegHdr(0x01, h);
}

std::vector<uint8_t> ValidityTls::makeCerts() {
    // Synaptics non-standard certificate framing:
    // 00 <len16(tls_cert)> 00 <len16(tls_cert)> ac 16 <tls_cert>
    std::vector<uint8_t> cert;
    cert.reserve(8 + tlsCert_.size());
    const uint16_t rawLen = static_cast<uint16_t>(tlsCert_.size());
    cert.push_back(0x00);
    appendBE16(cert, rawLen);
    cert.push_back(0x00);
    appendBE16(cert, rawLen);
    cert.push_back(0xAC);
    cert.push_back(0x16);
    cert.insert(cert.end(), tlsCert_.begin(), tlsCert_.end());
    return withNegHdr(0x0B, cert);
}

std::vector<uint8_t> ValidityTls::makeClientKex() {
    // sessionPubUncompressed_ is already 0x04 || X_BE[32] || Y_BE[32].
    return withNegHdr(0x10, sessionPubUncompressed_);
}

bool ValidityTls::makeCertVerify(std::vector<uint8_t> &out, std::string *errorOut) {
    CC_SHA256_CTX copyCtx = handshakeHash_;
    uint8_t digest[32] {};
    CC_SHA256_Final(digest, &copyCtx);

    CFDataRef digestData = CFDataCreate(kCFAllocatorDefault, digest, sizeof(digest));
    CFErrorRef err = nullptr;
    CFDataRef sigData = SecKeyCreateSignature(
        privKey_, kSecKeyAlgorithmECDSASignatureDigestX962SHA256, digestData, &err);
    CFRelease(digestData);
    if (!sigData) {
        if (errorOut)
            *errorOut = "SecKeyCreateSignature(CertVerify) failed: " + cfErrorDescription(err);
        if (err)
            CFRelease(err);
        return false;
    }

    const uint8_t *sigPtr = CFDataGetBytePtr(sigData);
    const size_t sigLen = static_cast<size_t>(CFDataGetLength(sigData));
    std::vector<uint8_t> sigVec(sigPtr, sigPtr + sigLen);
    CFRelease(sigData);

    out = withNegHdr(0x0F, sigVec);
    return true;
}

std::vector<uint8_t> ValidityTls::makeChangeCipherSpec() {
    return {0x14, 0x03, 0x03, 0x00, 0x01, 0x01};
}

std::vector<uint8_t> ValidityTls::makeFinish() {
    secureTx_ = true;
    CC_SHA256_CTX copyCtx = handshakeHash_;
    uint8_t hsHash[32] {};
    CC_SHA256_Final(hsHash, &copyCtx);

    std::vector<uint8_t> seed;
    const char *label = "client finished";
    seed.insert(seed.end(), label, label + 15);
    seed.insert(seed.end(), hsHash, hsHash + 32);

    std::vector<uint8_t> verifyData = prf(masterSecret_, 48, seed.data(), seed.size(), 12);
    std::vector<uint8_t> out;
    out.push_back(0x14);
    appendBE24(out, static_cast<uint32_t>(verifyData.size()));
    out.insert(out.end(), verifyData.begin(), verifyData.end());
    return out;
}

bool ValidityTls::makeKeys(std::string *errorOut) {
    const void *keys[] = {kSecAttrKeyType, kSecAttrKeySizeInBits};
    int bits = 256;
    CFNumberRef bitsNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &bits);
    const void *vals[] = {kSecAttrKeyTypeECSECPrimeRandom, bitsNum};
    CFDictionaryRef attrs = CFDictionaryCreate(
        kCFAllocatorDefault, keys, vals, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);

    CFErrorRef err = nullptr;
    SecKeyRef ephemPriv = SecKeyCreateRandomKey(attrs, &err);
    CFRelease(attrs);
    CFRelease(bitsNum);
    if (!ephemPriv) {
        if (errorOut)
            *errorOut = "SecKeyCreateRandomKey(P-256) failed: " + cfErrorDescription(err);
        if (err)
            CFRelease(err);
        return false;
    }

    SecKeyRef ephemPub = SecKeyCopyPublicKey(ephemPriv);
    if (!ephemPub) {
        CFRelease(ephemPriv);
        if (errorOut)
            *errorOut = "SecKeyCopyPublicKey failed";
        return false;
    }

    CFDataRef pubData = SecKeyCopyExternalRepresentation(ephemPub, &err);
    CFRelease(ephemPub);
    if (!pubData) {
        CFRelease(ephemPriv);
        if (errorOut)
            *errorOut = "SecKeyCopyExternalRepresentation failed: " + cfErrorDescription(err);
        if (err)
            CFRelease(err);
        return false;
    }

    sessionPubUncompressed_.assign(
        CFDataGetBytePtr(pubData), CFDataGetBytePtr(pubData) + CFDataGetLength(pubData));
    CFRelease(pubData);

    CFDictionaryRef emptyParams = CFDictionaryCreate(
        kCFAllocatorDefault, nullptr, nullptr, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDataRef pmsData = SecKeyCopyKeyExchangeResult(
        ephemPriv, kSecKeyAlgorithmECDHKeyExchangeStandard, ecdhPubKey_, emptyParams, &err);
    CFRelease(emptyParams);
    CFRelease(ephemPriv);
    if (!pmsData) {
        if (errorOut)
            *errorOut = "SecKeyCopyKeyExchangeResult(ECDH) failed: " + cfErrorDescription(err);
        if (err)
            CFRelease(err);
        return false;
    }

    const uint8_t *pmsPtr = CFDataGetBytePtr(pmsData);
    const size_t pmsLen = static_cast<size_t>(CFDataGetLength(pmsData));

    uint8_t randoms[64] {};
    memcpy(randoms, clientRandom_, 32);
    memcpy(randoms + 32, serverRandom_, 32);

    std::vector<uint8_t> msSeed;
    const char *msLabel = "master secret";
    msSeed.insert(msSeed.end(), msLabel, msLabel + 13);
    msSeed.insert(msSeed.end(), randoms, randoms + 64);

    std::vector<uint8_t> ms = prf(pmsPtr, pmsLen, msSeed.data(), msSeed.size(), 48);
    CFRelease(pmsData);
    memcpy(masterSecret_, ms.data(), 48);

    std::vector<uint8_t> kbSeed;
    const char *kbLabel = "key expansion";
    kbSeed.insert(kbSeed.end(), kbLabel, kbLabel + 13);
    kbSeed.insert(kbSeed.end(), randoms, randoms + 64);

    std::vector<uint8_t> keyBlock = prf(masterSecret_, 48, kbSeed.data(), kbSeed.size(), 0x120);
    memcpy(signKey_, keyBlock.data() + 0x00, 32);
    memcpy(validationKey_, keyBlock.data() + 0x20, 32);
    memcpy(encryptionKey_, keyBlock.data() + 0x40, 32);
    memcpy(decryptionKey_, keyBlock.data() + 0x60, 32);
    return true;
}

bool ValidityTls::signAndEncrypt(uint8_t recordType,
                                 const std::vector<uint8_t> &plaintext,
                                 std::vector<uint8_t> &out,
                                 std::string *errorOut) {
    // HMAC-SHA256(sign_key, type || 03 || 03 || len16 || plaintext)
    std::vector<uint8_t> macInput;
    macInput.reserve(5 + plaintext.size());
    macInput.push_back(recordType);
    macInput.push_back(0x03);
    macInput.push_back(0x03);
    appendBE16(macInput, static_cast<uint16_t>(plaintext.size()));
    macInput.insert(macInput.end(), plaintext.begin(), plaintext.end());

    uint8_t mac[32] {};
    hmacSha256(signKey_, 32, macInput.data(), macInput.size(), mac);

    std::vector<uint8_t> toPad = plaintext;
    toPad.insert(toPad.end(), mac, mac + 32);

    // TLS 1.2 block padding: l = 16 - (len % 16), append l bytes of (l - 1).
    const size_t padCount = 16 - (toPad.size() % 16);
    const uint8_t padVal = static_cast<uint8_t>(padCount - 1);
    for (size_t i = 0; i < padCount; i++)
        toPad.push_back(padVal);

    uint8_t iv[16] {};
    (void)SecRandomCopyBytes(kSecRandomDefault, sizeof(iv), iv);

    std::vector<uint8_t> ct;
    if (!aes256CbcEncrypt(encryptionKey_, iv, toPad.data(), toPad.size(), ct)) {
        if (errorOut)
            *errorOut = "TLS AES-256-CBC encrypt failed";
        return false;
    }

    out.clear();
    out.reserve(16 + ct.size());
    out.insert(out.end(), iv, iv + 16);
    out.insert(out.end(), ct.begin(), ct.end());
    return true;
}

bool ValidityTls::decryptAndValidate(uint8_t recordType,
                                     const uint8_t *ciphertext,
                                     size_t len,
                                     std::vector<uint8_t> &plaintextOut,
                                     std::string *errorOut) {
    if (len < 32 || ((len - 16) % 16) != 0) {
        if (errorOut)
            *errorOut = "Invalid TLS ciphertext length";
        return false;
    }

    std::vector<uint8_t> dec;
    if (!aes256CbcDecrypt(decryptionKey_, ciphertext, ciphertext + 16, len - 16, dec)) {
        if (errorOut)
            *errorOut = "TLS AES-256-CBC decrypt failed";
        return false;
    }

    if (dec.empty()) {
        if (errorOut)
            *errorOut = "Empty decrypted TLS record";
        return false;
    }
    const size_t padCount = static_cast<size_t>(dec.back()) + 1;
    if (padCount > dec.size() || dec.size() < padCount + 32) {
        if (errorOut)
            *errorOut = "Invalid TLS padding in decrypted record";
        return false;
    }
    dec.resize(dec.size() - padCount);

    const size_t bodyLen = dec.size() - 32;
    const uint8_t *rxMac = dec.data() + bodyLen;

    std::vector<uint8_t> macInput;
    macInput.reserve(5 + bodyLen);
    macInput.push_back(recordType);
    macInput.push_back(0x03);
    macInput.push_back(0x03);
    appendBE16(macInput, static_cast<uint16_t>(bodyLen));
    macInput.insert(macInput.end(), dec.data(), dec.data() + bodyLen);

    uint8_t expectedMac[32] {};
    hmacSha256(validationKey_, 32, macInput.data(), macInput.size(), expectedMac);
    if (!constantTimeEqual(expectedMac, rxMac, 32)) {
        if (errorOut)
            *errorOut = "TLS record HMAC validation failed";
        return false;
    }

    plaintextOut.assign(dec.data(), dec.data() + bodyLen);
    return true;
}

bool ValidityTls::wrapRecord(uint8_t type,
                             const std::vector<uint8_t> &payload,
                             bool encryptIt,
                             std::vector<uint8_t> &recordOut,
                             std::string *errorOut) {
    std::vector<uint8_t> body;
    if (encryptIt) {
        if (!signAndEncrypt(type, payload, body, errorOut))
            return false;
    } else {
        body = payload;
    }

    recordOut.clear();
    recordOut.reserve(5 + body.size());
    recordOut.push_back(type);
    recordOut.push_back(0x03);
    recordOut.push_back(0x03);
    appendBE16(recordOut, static_cast<uint16_t>(body.size()));
    recordOut.insert(recordOut.end(), body.begin(), body.end());
    return true;
}

bool ValidityTls::handleServerHello(const uint8_t *data, size_t len, std::string *errorOut) {
    if (len < 38 || data[0] != 0x03 || data[1] != 0x03) {
        if (errorOut)
            *errorOut = "Unexpected TLS ServerHello version or length";
        return false;
    }
    memcpy(serverRandom_, data + 2, 32);
    size_t pos = 34;
    uint8_t sessLen = data[pos++];
    if (pos + sessLen + 3 > len) {
        if (errorOut)
            *errorOut = "Truncated TLS ServerHello";
        return false;
    }
    pos += sessLen;
    uint16_t suite = readBE16(data + pos);
    pos += 2;
    if (suite != 0xC005U) {
        if (errorOut)
            *errorOut = "Sensor selected unsupported TLS cipher suite";
        return false;
    }
    if (data[pos++] != 0x00) {
        if (errorOut)
            *errorOut = "Sensor selected unsupported TLS compression";
        return false;
    }
    return true;
}

bool ValidityTls::handleCertReq(const uint8_t *data, size_t len, std::string *errorOut) {
    if (len < 4) {
        if (errorOut)
            *errorOut = "Truncated TLS CertificateRequest";
        return false;
    }
    uint16_t sigHash = readBE16(data);
    uint16_t caLen = readBE16(data + 2);
    if (sigHash != 0x0140U || caLen != 0) {
        if (errorOut)
            *errorOut = "Unexpected TLS CertificateRequest parameters";
        return false;
    }
    return true;
}

bool ValidityTls::handleServerHelloDone(const uint8_t *data, size_t len, std::string *errorOut) {
    (void)data;
    if (len != 0) {
        if (errorOut)
            *errorOut = "Non-empty TLS ServerHelloDone";
        return false;
    }
    return true;
}

bool ValidityTls::handleFinish(const uint8_t *data, size_t len, std::string *errorOut) {
    CC_SHA256_CTX copyCtx = handshakeHash_;
    uint8_t hsHash[32] {};
    CC_SHA256_Final(hsHash, &copyCtx);

    std::vector<uint8_t> seed;
    const char *label = "server finished";
    seed.insert(seed.end(), label, label + 15);
    seed.insert(seed.end(), hsHash, hsHash + 32);

    std::vector<uint8_t> expected = prf(masterSecret_, 48, seed.data(), seed.size(), 12);
    if (len != expected.size() || !constantTimeEqual(data, expected.data(), expected.size())) {
        if (errorOut)
            *errorOut = "TLS ServerFinished verification failed";
        return false;
    }
    return true;
}

bool ValidityTls::handleHandshake(const uint8_t *data, size_t len, std::string *errorOut) {
    std::vector<uint8_t> buf;
    if (secureRx_) {
        if (!decryptAndValidate(0x16, data, len, buf, errorOut))
            return false;
    } else {
        buf.assign(data, data + len);
    }

    size_t pos = 0;
    while (pos < buf.size()) {
        if (pos + 4 > buf.size())
            buf.resize(pos + 4, 0);
        uint8_t t = buf[pos];
        uint32_t msgLen = (static_cast<uint32_t>(buf[pos + 1]) << 16) |
                          (static_cast<uint32_t>(buf[pos + 2]) << 8) |
                          static_cast<uint32_t>(buf[pos + 3]);
        if (pos + 4 + msgLen > buf.size()) {
            if (errorOut)
                *errorOut = "Truncated TLS handshake message";
            return false;
        }
        const uint8_t *msg = buf.data() + pos + 4;
        bool ok = false;
        if (t == 0x02)
            ok = handleServerHello(msg, msgLen, errorOut);
        else if (t == 0x0D)
            ok = handleCertReq(msg, msgLen, errorOut);
        else if (t == 0x0E)
            ok = handleServerHelloDone(msg, msgLen, errorOut);
        else if (t == 0x14)
            ok = handleFinish(msg, msgLen, errorOut);
        else {
            if (errorOut)
                *errorOut = "Unknown TLS handshake message type";
            return false;
        }
        if (!ok)
            return false;

        CC_SHA256_Update(&handshakeHash_, buf.data() + pos, static_cast<CC_LONG>(4 + msgLen));
        pos += 4 + msgLen;
    }
    return true;
}

bool ValidityTls::parseTlsResponse(const std::vector<uint8_t> &rsp,
                                   std::vector<uint8_t> &appDataOut,
                                   std::string *errorOut) {
    appDataOut.clear();
    size_t pos = 0;
    while (pos < rsp.size()) {
        if (pos + 5 > rsp.size()) {
            if (errorOut)
                *errorOut = "Truncated TLS record header";
            return false;
        }
        uint8_t t = rsp[pos];
        uint8_t mj = rsp[pos + 1];
        uint8_t mn = rsp[pos + 2];
        uint16_t sz = readBE16(rsp.data() + pos + 3);
        pos += 5;
        if (mj != 3 || mn != 3) {
            if (errorOut)
                *errorOut = "Unexpected TLS record version";
            return false;
        }
        if (pos + sz > rsp.size()) {
            if (errorOut)
                *errorOut = "Truncated TLS record body";
            return false;
        }
        const uint8_t *pkt = rsp.data() + pos;
        pos += sz;

        if (t == 0x16) {
            if (!handleHandshake(pkt, sz, errorOut))
                return false;
        } else if (t == 0x14) {
            if (sz != 1 || pkt[0] != 0x01) {
                if (errorOut)
                    *errorOut = "Unexpected TLS ChangeCipherSpec payload";
                return false;
            }
            secureRx_ = true;
        } else if (t == 0x17) {
            if (!secureRx_) {
                if (errorOut)
                    *errorOut = "Received TLS AppData before handshake completed";
                return false;
            }
            std::vector<uint8_t> plain;
            if (!decryptAndValidate(0x17, pkt, sz, plain, errorOut))
                return false;
            appDataOut.insert(appDataOut.end(), plain.begin(), plain.end());
        } else {
            if (errorOut) {
                char msg[64];
                snprintf(msg, sizeof(msg), "Unexpected TLS record type 0x%02x", t);
                *errorOut = msg;
            }
            return false;
        }
    }
    return true;
}

bool ValidityTls::open(NTIDUSBDevice &usb, std::string *errorOut) {
    if (!privKey_ || !ecdhPubKey_ || tlsCert_.empty()) {
        if (errorOut)
            *errorOut = "TLS flash keys have not been loaded";
        return false;
    }

    secureRx_ = false;
    secureTx_ = false;
    CC_SHA256_Init(&handshakeHash_);

    // Round 1: ClientHello
    std::vector<uint8_t> chRecord;
    if (!wrapRecord(0x16, makeClientHello(), false, chRecord, errorOut))
        return false;

    std::vector<uint8_t> round1 = {0x44, 0x00, 0x00, 0x00};
    round1.insert(round1.end(), chRecord.begin(), chRecord.end());

    std::vector<uint8_t> rx1;
    if (!usbRawCmd(usb, round1.data(), round1.size(), rx1, 5000, errorOut))
        return false;

    std::vector<uint8_t> unused;
    if (!parseTlsResponse(rx1, unused, errorOut))
        return false;

    // Derive ECDH keys & session key block
    if (!makeKeys(errorOut))
        return false;

    // Round 2: Certificate + ClientKeyExchange + CertificateVerify + ChangeCipherSpec + ClientFinished
    std::vector<uint8_t> certs = makeCerts();
    std::vector<uint8_t> kex = makeClientKex();
    std::vector<uint8_t> certVerify;
    if (!makeCertVerify(certVerify, errorOut))
        return false;

    std::vector<uint8_t> hsGroup;
    hsGroup.insert(hsGroup.end(), certs.begin(), certs.end());
    hsGroup.insert(hsGroup.end(), kex.begin(), kex.end());
    hsGroup.insert(hsGroup.end(), certVerify.begin(), certVerify.end());

    std::vector<uint8_t> hsRecord;
    if (!wrapRecord(0x16, hsGroup, false, hsRecord, errorOut))
        return false;

    std::vector<uint8_t> ccsRecord = makeChangeCipherSpec();
    std::vector<uint8_t> finMsg = makeFinish(); // sets secureTx_ = true
    std::vector<uint8_t> finRecord;
    if (!wrapRecord(0x16, finMsg, true, finRecord, errorOut))
        return false;

    std::vector<uint8_t> round2 = {0x44, 0x00, 0x00, 0x00};
    round2.insert(round2.end(), hsRecord.begin(), hsRecord.end());
    round2.insert(round2.end(), ccsRecord.begin(), ccsRecord.end());
    round2.insert(round2.end(), finRecord.begin(), finRecord.end());

    std::vector<uint8_t> rx2;
    if (!usbRawCmd(usb, round2.data(), round2.size(), rx2, 5000, errorOut))
        return false;

    if (!parseTlsResponse(rx2, unused, errorOut))
        return false;

    return secureRx_ && secureTx_;
}

bool ValidityTls::cmd(NTIDUSBDevice &usb,
                      const uint8_t *payload,
                      size_t length,
                      std::vector<uint8_t> &responseOut,
                      uint32_t timeoutMs,
                      std::string *errorOut) {
    if (secureRx_ && secureTx_) {
        std::vector<uint8_t> plain(payload, payload + length);
        std::vector<uint8_t> appRec;
        if (!wrapRecord(0x17, plain, true, appRec, errorOut))
            return false;

        std::vector<uint8_t> rx;
        if (!usbRawCmd(usb, appRec.data(), appRec.size(), rx, timeoutMs, errorOut))
            return false;

        return parseTlsResponse(rx, responseOut, errorOut);
    }

    return usbRawCmd(usb, payload, length, responseOut, timeoutMs, errorOut);
}

} // namespace validity00ab
