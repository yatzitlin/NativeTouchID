//
// validity00ab_proto.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
// Sensor protocol, calibration, capture, and StgWindsor on-chip DB for Validity 0xd51 / 0x969 / 0x199.
//

#ifndef VALIDITY00AB_PROTO_HPP
#define VALIDITY00AB_PROTO_HPP

#include <atomic>
#include <functional>
#include <stdint.h>
#include <string>
#include <vector>

#include "../../transport/ntid_usb_iokit.hpp"
#include "validity00ab_tls.hpp"

namespace validity00ab {

enum class CaptureMode {
    Calibrate = 1,
    Identify = 2,
    Enroll = 3
};

struct RomInfo {
    uint32_t timestamp {0};
    uint32_t build {0};
    uint8_t major {0};
    uint8_t minor {0};
    uint8_t product {0};
    uint8_t u1 {0};
};

struct DeviceInfo {
    uint16_t major {0};
    uint16_t type {0};
    uint16_t realType {0};
    uint8_t version {0};
    std::string name;
};

struct DbInfo {
    uint32_t total {0};
    uint32_t used {0};
    uint32_t free {0};
    uint16_t records {0};
    std::vector<uint16_t> roots;
};

struct FingerRecord {
    uint16_t dbid {0};
    uint16_t subtype {0};
    uint16_t storage {0};
    uint16_t valueSize {0};
};

struct UserRecord {
    uint16_t dbid {0};
    std::vector<uint8_t> identityBytes;
    std::vector<FingerRecord> fingers;
};

struct UserStorage {
    uint16_t dbid {0};
    std::string name;
    std::vector<uint16_t> userDbids;
};

struct CaptureResult {
    bool ok {false};
    bool cancelled {false};
    bool noFinger {false};
    uint16_t x {0};
    uint16_t y {0};
    uint16_t w1 {0};
    uint16_t w2 {0};
    uint32_t scanError {0};
    std::string error;
};

struct MatchResult {
    bool matched {false};
    bool noMatch {false};
    bool cancelled {false};
    uint32_t userId {0};
    uint16_t subtype {0};
    std::vector<uint8_t> hash;
    std::string error;
};

struct EnrollStepResult {
    bool ok {false};
    bool cancelled {false};
    bool completed {false};
    std::vector<uint8_t> header;
    std::vector<uint8_t> templateData;
    std::vector<uint8_t> tid;
    std::string error;
};

struct FlashPartitionInfo {
    uint8_t id {0};
    uint8_t type {0};
    uint16_t accessLvl {0};
    uint32_t offset {0};
    uint32_t size {0};
};

struct FlashInfo {
    std::string icName;
    uint32_t size {0};
    uint32_t sectorSize {0};
    uint8_t sectorEraseCmd {0};
    uint16_t jid0 {0};
    uint16_t jid1 {0};
    uint16_t blocks {0};
    uint16_t blockSize {0};
    std::vector<FlashPartitionInfo> partitions;
};

class ValidityProto {
public:
    using LogFn = std::function<void(const std::string &)>;
    using FingerEventFn = std::function<void()>;

    ValidityProto(NTIDUSBDevice &usb, ValidityTls &tls, std::atomic<bool> &cancelFlag, LogFn logFn = nullptr);

    // Pre-TLS initialization sequence (cmd 0x01, 0x19, 0x43 0x02, init_hardcoded).
    bool sendInit(std::string *errorOut = nullptr);

    // Read plaintext TLS flash partition 1 (0x1000 bytes).
    bool readTlsFlash(std::vector<uint8_t> &flashOut, std::string *errorOut = nullptr);

    // Inspect SPI flash IC and partition table (cmd 0x3E; works pre-TLS and post-TLS).
    bool getFlashInfo(FlashInfo &out, std::string *errorOut = nullptr);

    // Factory-reset sensor flash (wipes partitions, TLS pairing, and all fingerprints) and reboot.
    bool factoryReset(std::string *errorOut = nullptr);

    // Partition a blank/factory-reset sensor and pair it with the current GWK (hw_product + hw_serial),
    // writing partition 1 TLS certs/keys and rebooting.
    bool initFlashAndPair(std::string *errorOut = nullptr);

    // Post-TLS sensor initialization, geometry resolution, factory bits, and calibration.
    bool openSensor(const std::string &calibFilePath,
                    std::string *errorOut = nullptr,
                    bool skipCleanSlateVerify = false,
                    bool skipEnsureStorage = false);

    // Cleanly reboot the sensor (cmd 0x05 0x02 0x00) to avoid leaking TLS sessions.
    bool reboot(std::string *errorOut = nullptr);

    // LED indicator helpers.
    bool glowStartScan(std::string *errorOut = nullptr);
    bool glowEndScan(std::string *errorOut = nullptr);

    // Capture a single frame in Identify or Enroll mode.
    CaptureResult capture(CaptureMode mode, FingerEventFn onFingerDown = nullptr);

    // Run on-chip match after CaptureMode::Identify succeeded.
    // Pass non-zero storageDbId + userDbId to scope matching to a single on-chip user
    // (0 = unfiltered).
    MatchResult matchFinger(uint16_t storageDbId = 0,
                            uint16_t userDbId = 0,
                            uint8_t subtypeFilter = 0xFFU);

    // Enrollment primitives.
    bool createEnrollment(std::string *errorOut = nullptr);
    bool enrollmentUpdateStart(uint32_t &keyInOut, std::string *errorOut = nullptr);
    EnrollStepResult appendNewImage(const std::vector<uint8_t> &prevTemplate);
    bool enrollmentUpdateEnd(std::string *errorOut = nullptr);
    bool commitEnrolledFinger(const std::vector<uint8_t> &identityBytes,
                              uint16_t subtype,
                              const std::vector<uint8_t> &finalTemplate,
                              const std::vector<uint8_t> &tid,
                              uint16_t &userDbIdOut,
                              uint16_t &fingerDbIdOut,
                              std::string *errorOut = nullptr);

    // On-chip StgWindsor database operations.
    bool ensureUserStorage(uint16_t &storageDbIdOut, std::string *errorOut = nullptr);
    bool getUserStorage(const std::string &name, UserStorage &storageOut, bool &foundOut, std::string *errorOut = nullptr);
    bool lookupUser(const std::vector<uint8_t> &identityBytes, UserRecord &userOut, bool &foundOut, std::string *errorOut = nullptr);
    bool getUser(uint16_t userDbId, UserRecord &userOut, std::string *errorOut = nullptr);
    bool getDbInfo(DbInfo &infoOut, std::string *errorOut = nullptr);
    bool newUser(const std::vector<uint8_t> &identityBytes, uint16_t &userDbIdOut, std::string *errorOut = nullptr);
    bool newFinger(uint16_t userDbId, const std::vector<uint8_t> &fingerData, uint16_t &fingerDbIdOut, std::string *errorOut = nullptr);
    bool delRecord(uint16_t dbid, std::string *errorOut = nullptr);

    // Build a 76-byte Windows-SID-compatible identity reserved for NativeTouchID macOS UIDs
    // (never collides with Windows Hello SIDs).
    static std::vector<uint8_t> makeMacOsIdentityBytes(uint32_t uid);
    static bool isMacOsIdentityBytes(const std::vector<uint8_t> &identityBytes);

    // Accessors populated after openSensor().
    const DeviceInfo &deviceInfo() const { return devInfo_; }
    const RomInfo &romInfo() const { return romInfo_; }

private:
    void log(const std::string &msg) const;
    bool checkStatus(const std::vector<uint8_t> &rsp, const char *ctx, std::string *errorOut = nullptr) const;
    bool waitInterrupt(std::vector<uint8_t> &pktOut, uint32_t maxWaitMs, bool &cancelledOut, std::string *errorOut = nullptr);

    bool getRomInfo(RomInfo &out, std::string *errorOut = nullptr);
    bool identifySensor(DeviceInfo &out, std::string *errorOut = nullptr);
    bool getFactoryBits(uint16_t tag, std::vector<uint8_t> &subtag3Out, std::string *errorOut = nullptr);

    // Flash helpers
    bool writeEnable(std::string *errorOut = nullptr);
    bool callCleanups(std::string *errorOut = nullptr);
    bool readFlash(uint8_t partition, uint32_t addr, uint32_t size, std::vector<uint8_t> &out, std::string *errorOut = nullptr);
    bool readFlashAll(uint8_t partition, uint32_t addr, uint32_t size, std::vector<uint8_t> &out, std::string *errorOut = nullptr);
    bool writeFlashAll(uint8_t partition, uint32_t addr, const std::vector<uint8_t> &data, std::string *errorOut = nullptr);
    bool eraseFlash(uint8_t partition, std::string *errorOut = nullptr);

    // Calibration & cmd 0x02 builder
    bool checkCleanSlate(std::string *errorOut = nullptr);
    bool persistCleanSlate(const std::vector<uint8_t> &cleanSlate, std::string *errorOut = nullptr);
    bool calibrate(const std::string &calibFilePath, bool skipCleanSlateVerify, std::string *errorOut = nullptr);
    bool readCalibEndpoint(std::vector<uint8_t> &rawOut, std::string *errorOut = nullptr);
    std::vector<uint8_t> averageCalibFrames(const std::vector<uint8_t> &raw) const;
    void processCalibrationResults(const std::vector<uint8_t> &cooked);
    std::vector<uint8_t> getKeyLine() const;
    std::vector<uint8_t> buildCmd02(CaptureMode mode) const;

    bool newRecord(uint16_t parent,
                   uint16_t type,
                   uint16_t storage,
                   const std::vector<uint8_t> &data,
                   uint16_t &recIdOut,
                   std::string *errorOut = nullptr);

    static std::vector<uint8_t> makeFingerData(uint16_t subtype,
                                               const std::vector<uint8_t> &templateData,
                                               const std::vector<uint8_t> &tid);

    NTIDUSBDevice &usb_;
    ValidityTls &tls_;
    std::atomic<bool> &cancelFlag_;
    LogFn logFn_;

    DeviceInfo devInfo_ {};
    RomInfo romInfo_ {};
    uint32_t linesPerFrame_ {224};
    uint16_t bytesPerLine_ {0x78};
    std::vector<uint8_t> factoryCalibValues_;
    std::vector<uint8_t> calibData_;
    std::vector<uint8_t> cachedCmd02Identify_;
    std::vector<uint8_t> cachedCmd02Enroll_;
};

} // namespace validity00ab

#endif
