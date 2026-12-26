//
// validity00ab_tls.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
// TLS 1.2 ECDH-ECDSA (0xC005) transport for Synaptics/Validity 0xd51 / 0x969 / 0x199.
//

#ifndef VALIDITY00AB_TLS_HPP
#define VALIDITY00AB_TLS_HPP

#include <CommonCrypto/CommonDigest.h>
#include <Security/Security.h>
#include <stdint.h>
#include <string>
#include <vector>

#include "../../transport/ntid_usb_iokit.hpp"

namespace validity00ab {

class ValidityTls {
public:
    ValidityTls() = default;
    ~ValidityTls();

    ValidityTls(const ValidityTls &) = delete;
    ValidityTls &operator=(const ValidityTls &) = delete;

    void reset();

    // Derive pre-TLS GWK encryption/validation keys from host DMI product_name + product_serial.
    void setHwKey(const std::string &productName, const std::string &serialNumber);

    // Parse plaintext TLS flash partition (partition 1, 0x1000 bytes) to extract device cert,
    // encrypted client private key (decrypted using GWK), and signed ECDH public key.
    bool parseTlsFlash(const std::vector<uint8_t> &flashData, std::string *errorOut = nullptr);

    // Perform full Validity TLS 1.2 handshake over USB.
    bool open(NTIDUSBDevice &usb, std::string *errorOut = nullptr);

    // Send a raw (pre-TLS) or encrypted (post-TLS) command over USB Bulk OUT 0x01 / Bulk IN 0x81.
    bool cmd(NTIDUSBDevice &usb,
             const uint8_t *payload,
             size_t length,
             std::vector<uint8_t> &responseOut,
             uint32_t timeoutMs = 5000,
             std::string *errorOut = nullptr);

    bool cmd(NTIDUSBDevice &usb,
             const std::vector<uint8_t> &payload,
             std::vector<uint8_t> &responseOut,
             uint32_t timeoutMs = 5000,
             std::string *errorOut = nullptr) {
        return cmd(usb, payload.data(), payload.size(), responseOut, timeoutMs, errorOut);
    }

    // Send a raw unencrypted command over USB Bulk OUT 0x01 / Bulk IN 0x81 (bypasses TLS).
    bool rawCmd(NTIDUSBDevice &usb,
                const uint8_t *payload,
                size_t length,
                std::vector<uint8_t> &responseOut,
                uint32_t timeoutMs = 5000,
                std::string *errorOut = nullptr);

    // Pairing / flash-init helpers (used by factory-pair on blank or factory-reset sensors).
    bool generateClientKeypair(uint8_t xBEOut[32],
                               uint8_t yBEOut[32],
                               uint8_t dBEOut[32],
                               std::string *errorOut = nullptr) const;
    bool buildHsSignedCert(const uint8_t xBE[32],
                           const uint8_t yBE[32],
                           std::vector<uint8_t> &certOut,
                           std::string *errorOut = nullptr) const;
    bool encryptClientPrivateKey(const uint8_t xBE[32],
                                 const uint8_t yBE[32],
                                 const uint8_t dBE[32],
                                 std::vector<uint8_t> &privBlobOut,
                                 std::string *errorOut = nullptr) const;
    void setClientCert(const uint8_t *data, size_t len);
    bool loadPrivBlob(const std::vector<uint8_t> &blob, std::string *errorOut = nullptr);
    bool loadEcdhBlob(const std::vector<uint8_t> &blob, std::string *errorOut = nullptr);
    bool makeTlsFlash(std::vector<uint8_t> &flashOut, std::string *errorOut = nullptr) const;

    bool isSecure() const { return secureRx_ && secureTx_; }

    static std::vector<uint8_t> prf(const uint8_t *secret,
                                    size_t secretLen,
                                    const uint8_t *seed,
                                    size_t seedLen,
                                    size_t outLen);

private:
    bool usbRawCmd(NTIDUSBDevice &usb,
                   const uint8_t *tx,
                   size_t txLen,
                   std::vector<uint8_t> &rxOut,
                   uint32_t timeoutMs,
                   std::string *errorOut);

    bool handlePrivBlob(const uint8_t *body, size_t len, std::string *errorOut);
    bool handleEcdhBlob(const uint8_t *body, size_t len, std::string *errorOut);

    std::vector<uint8_t> makeClientHello();
    std::vector<uint8_t> makeCerts();
    std::vector<uint8_t> makeClientKex();
    bool makeCertVerify(std::vector<uint8_t> &out, std::string *errorOut);
    std::vector<uint8_t> makeChangeCipherSpec();
    std::vector<uint8_t> makeFinish();

    bool makeKeys(std::string *errorOut);
    bool parseTlsResponse(const std::vector<uint8_t> &rsp,
                          std::vector<uint8_t> &appDataOut,
                          std::string *errorOut);
    bool handleHandshake(const uint8_t *data, size_t len, std::string *errorOut);
    bool handleServerHello(const uint8_t *data, size_t len, std::string *errorOut);
    bool handleCertReq(const uint8_t *data, size_t len, std::string *errorOut);
    bool handleServerHelloDone(const uint8_t *data, size_t len, std::string *errorOut);
    bool handleFinish(const uint8_t *data, size_t len, std::string *errorOut);

    std::vector<uint8_t> withNegHdr(uint8_t type, const std::vector<uint8_t> &body);
    bool wrapRecord(uint8_t type,
                    const std::vector<uint8_t> &payload,
                    bool encryptIt,
                    std::vector<uint8_t> &recordOut,
                    std::string *errorOut);

    bool signAndEncrypt(uint8_t recordType,
                        const std::vector<uint8_t> &plaintext,
                        std::vector<uint8_t> &out,
                        std::string *errorOut);
    bool decryptAndValidate(uint8_t recordType,
                            const uint8_t *ciphertext,
                            size_t len,
                            std::vector<uint8_t> &plaintextOut,
                            std::string *errorOut);

    void releaseKeys();

    bool secureRx_ {false};
    bool secureTx_ {false};

    uint8_t pskEncKey_[32] {};
    uint8_t pskValKey_[32] {};

    std::vector<uint8_t> tlsCert_;
    std::vector<uint8_t> privBlob_;
    std::vector<uint8_t> ecdhBlob_;
    SecKeyRef privKey_ {nullptr};
    SecKeyRef ecdhPubKey_ {nullptr};
    std::vector<uint8_t> sessionPubUncompressed_; // 65 bytes: 0x04 || X || Y

    CC_SHA256_CTX handshakeHash_ {};
    uint8_t clientRandom_[32] {};
    uint8_t serverRandom_[32] {};
    uint8_t masterSecret_[48] {};
    uint8_t signKey_[32] {};
    uint8_t validationKey_[32] {};
    uint8_t encryptionKey_[32] {};
    uint8_t decryptionKey_[32] {};
};

} // namespace validity00ab

#endif
