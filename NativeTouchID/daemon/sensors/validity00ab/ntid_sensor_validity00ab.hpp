//
// ntid_sensor_validity00ab.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
// Synaptics/Validity VFS7552 (138a:00ab / 06cb:00b7, sensor type 0xd51/0x969/0x199) driver.
//

#ifndef NTID_SENSOR_VALIDITY00AB_HPP
#define NTID_SENSOR_VALIDITY00AB_HPP

#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <set>
#include <stdint.h>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "../../transport/ntid_usb_iokit.hpp"
#include "../ntid_sensor.hpp"
#include "validity00ab_proto.hpp"
#include "validity00ab_tls.hpp"

class NTIDValidity00abSensor final : public INTIDSensorDriver {
public:
    NTIDValidity00abSensor() = default;
    ~NTIDValidity00abSensor() override;

    static const NTIDSensorDescriptor &staticDescriptor();
    const NTIDSensorDescriptor &descriptor() const override { return staticDescriptor(); }

    bool probe(std::string *detailOut = nullptr) const override;
    bool open(const NTIDSensorInitOptions &options,
              const NTIDSensorCallbacks &callbacks,
              std::string *errorOut = nullptr) override;
    void close() override;
    bool isOpen() const override;

    std::string serialNumber() const override;
    std::string statusSummary() const override;

    bool startEnroll(uint64_t opId,
                     uint32_t uid,
                     const uint8_t identityUUID[16],
                     std::string *errorOut = nullptr) override;
    bool continueEnroll(uint64_t opId, std::string *errorOut = nullptr) override;
    bool startMatch(uint64_t opId,
                    const std::vector<NTIDIdentityBlob> &gallery,
                    bool extendEnroll,
                    bool allowAdaptiveUpdate,
                    std::string *errorOut = nullptr) override;
    bool startPresenceDetect(uint64_t opId, std::string *errorOut = nullptr) override;
    void cancelOperation(uint64_t opId) override;

    void onIdentityRemoved(uint32_t uid, const uint8_t uuid[16], const std::vector<uint8_t> &templateBlob) override;
    void onAllIdentitiesCleared() override;

    void prepareForSleep() override;
    void handleWake() override;

    bool handleControlCommand(const std::string &cmd, const std::string &arg, std::string &replyOut) override;
    bool probeHardwareSummary(std::string &summaryOut, std::string *errorOut = nullptr) const override;
    bool runStandaloneTool(const std::string &tool,
                           const std::string &arg,
                           std::string &outputOut,
                           std::string *errorOut = nullptr) const override;

private:
    enum class OpMode {
        Idle,
        Enroll,
        Match,
        PresenceDetect
    };

    struct TemplateMeta {
        uint16_t userDbId {0};
        uint16_t fingerDbId {0};
        uint16_t subtype {0};
        uint32_t uid {0};
    };

    bool openHardwareSession(std::string *errorOut);
    bool openHardwareSessionLocked(std::string *errorOut);
    bool ensureHardwareSessionLocked(int maxAttempts, uint32_t delayUs, std::string *errorOut);
    void closeHardwareSession(bool sendReboot);
    bool waitInterruptibleMs(uint32_t ms);
    bool handleCaptureScanError(uint64_t opId,
                                const char *context,
                                const std::string &err,
                                bool fingerDownSent,
                                int &consecutiveScanErrors);
    bool trySelfHealReopenLocked(const char *context, int &consecutiveErrors);
    void workerMain();
    void runEnrollLoop(uint64_t opId, uint32_t uid);
    void runMatchLoop(uint64_t opId, const std::vector<NTIDIdentityBlob> &gallery, bool extendEnroll);
    void runPresenceLoop(uint64_t opId);
    void log(const std::string &msg) const;

    static bool loadDmiConfig(const NTIDSensorInitOptions &options,
                              std::string &productOut,
                              std::string &serialOut,
                              std::string &configPathOut,
                              bool *allowWinHelloMatchOut = nullptr,
                              bool *autoPruneStaleDbOut = nullptr);
    bool collectLiveSlotsStrictLocked(uint16_t &storageDbIdOut,
                                      std::set<std::pair<uint16_t, uint16_t>> &liveSlotsOut,
                                      bool &storageMissingOut);
    void checkGallerySyncLocked(std::vector<NTIDIdentityBlob> &gallery);
    static std::vector<uint8_t> encodeTemplateBlob(const TemplateMeta &meta);
    static bool decodeTemplateBlob(const std::vector<uint8_t> &blob, TemplateMeta &metaOut);

    NTIDSensorInitOptions initOptions_ {};
    NTIDSensorCallbacks callbacks_ {};

    std::string hwProduct_;
    std::string hwSerial_;
    std::string calibFilePath_;
    bool allowWindowsHelloMatch_ {false};
    bool autoPruneStaleDb_ {true};
    uint16_t storageDbId_ {0};
    bool gallerySyncValid_ {false};
    bool cleanSlateVerified_ {false};
    size_t lastSyncedGallerySize_ {0};
    std::vector<uint8_t> cachedTlsFlash_;
    uint16_t activeVendorID_ {0};
    uint16_t activeProductID_ {0};
    std::string serialStr_;
    std::string statusSummary_;
    std::atomic<uint32_t> staleDbCount_ {0};

    mutable std::mutex hwMutex_;
    NTIDUSBDevice usb_;
    validity00ab::ValidityTls tls_;
    std::unique_ptr<validity00ab::ValidityProto> proto_;
    std::atomic<bool> opened_ {false};
    std::atomic<bool> sleeping_ {false};
    std::atomic<bool> selfReEnumerating_ {false};
    std::atomic<bool> wakeInProgress_ {false};

    std::mutex opMutex_;
    std::condition_variable opCv_;
    std::thread workerThread_;
    std::atomic<bool> stopWorker_ {false};
    std::atomic<bool> cancelRequested_ {false};

    OpMode opMode_ {OpMode::Idle};
    uint64_t activeOpId_ {0};
    uint32_t enrollUid_ {0};
    std::vector<NTIDIdentityBlob> matchGallery_;
    bool matchExtendEnroll_ {false};
};

#endif
