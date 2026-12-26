//
// ntid_sensor.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_SENSOR_HPP
#define NTID_SENSOR_HPP

#include <functional>
#include <stdint.h>
#include <string>
#include <unordered_map>
#include <vector>

enum NTIDSensorCapabilities : uint32_t {
    kNTIDSensorCapMatchOnHost = (1U << 0),
    kNTIDSensorCapMatchOnChip = (1U << 1),
    kNTIDSensorCapEncryptedTransport = (1U << 2)
};

struct NTIDUSBMatchID {
    uint16_t vendorID {0};
    uint16_t productID {0};
};

struct NTIDSensorDescriptor {
    const char *id {nullptr};
    const char *displayName {nullptr};
    const char *vendor {nullptr};
    std::vector<NTIDUSBMatchID> usbMatches;
    uint32_t capabilities {0};
    uint32_t enrollSamples {12};
    std::vector<const char *> spiAcpiMatches;
};

struct NTIDSensorInitOptions {
    bool verbose {false};
    uint16_t matchedVendorID {0};
    uint16_t matchedProductID {0};
    uint64_t matchedRegistryEntryID {0};
    std::unordered_map<std::string, std::string> driverOptions;

    std::string driverOption(const std::string &key) const {
        auto it = driverOptions.find(key);
        return it != driverOptions.end() ? it->second : std::string();
    }
};

struct NTIDIdentityBlob {
    uint32_t uid {0};
    uint8_t uuid[16] {};
    std::vector<uint8_t> data;
};

enum class NTIDCaptureFeedback : uint32_t {
    PoorQuality = 0,
    TooShort = 1,
    InsufficientArea = 2,
    Moved = 3,
    LiftFinger = 4
};

struct NTIDSensorCallbacks {
    std::function<void()> onFingerDown;
    std::function<void()> onFingerUp;
    std::function<void(uint64_t opId, NTIDCaptureFeedback feedback)> onCaptureFeedback;
    std::function<void(uint64_t opId, uint32_t completedSamples, uint32_t targetSamples)> onEnrollProgress;
    std::function<void(uint64_t opId, const std::vector<uint8_t> &templateBlob)> onEnrollCompleted;
    std::function<void(uint64_t opId, const std::string &reason)> onEnrollFailed;
    std::function<void(uint64_t opId, uint32_t uid, const uint8_t uuid[16], const std::vector<uint8_t> *updatedBlob)>
        onMatchResult;
    std::function<void(uint64_t opId)> onNoMatch;
    std::function<void(uint32_t uid, const uint8_t uuid[16])> onStaleIdentity;
    std::function<void(const std::string &message)> onLog;
};

class INTIDSensorDriver {
public:
    virtual ~INTIDSensorDriver() = default;

    virtual const NTIDSensorDescriptor &descriptor() const = 0;

    virtual bool probe(std::string *detailOut = nullptr) const = 0;
    virtual bool open(const NTIDSensorInitOptions &options,
                      const NTIDSensorCallbacks &callbacks,
                      std::string *errorOut = nullptr) = 0;
    virtual void close() = 0;
    virtual bool isOpen() const = 0;

    virtual std::string serialNumber() const = 0;
    virtual std::string statusSummary() const = 0;

    // Each start* call supplies a fresh non-zero opId that callbacks must echo back.
    // Drivers stay armed across touches in enroll and extendEnroll until cancelOperation().
    // Passing opId == 0 cancels whatever is currently active (client disconnect or reset).
    virtual bool startEnroll(uint64_t opId,
                             uint32_t uid,
                             const uint8_t identityUUID[16],
                             std::string *errorOut = nullptr) = 0;
    virtual bool continueEnroll(uint64_t opId, std::string *errorOut = nullptr) = 0;
    virtual bool startMatch(uint64_t opId,
                            const std::vector<NTIDIdentityBlob> &gallery,
                            bool extendEnroll,
                            bool allowAdaptiveUpdate,
                            std::string *errorOut = nullptr) = 0;
    virtual bool startPresenceDetect(uint64_t opId, std::string *errorOut = nullptr) = 0;
    virtual void cancelOperation(uint64_t opId) = 0;

    virtual void onIdentityRemoved(uint32_t uid, const uint8_t uuid[16], const std::vector<uint8_t> &templateBlob) {
        (void)uid;
        (void)uuid;
        (void)templateBlob;
    }
    virtual void onAllIdentitiesCleared() {}

    virtual void prepareForSleep() {}
    virtual void handleWake() {}

    virtual bool handleControlCommand(const std::string &cmd, const std::string &arg, std::string &replyOut) {
        (void)cmd;
        (void)arg;
        (void)replyOut;
        return false;
    }

    virtual bool probeHardwareSummary(std::string &summaryOut, std::string *errorOut = nullptr) const {
        if (!probe(&summaryOut)) {
            if (errorOut)
                *errorOut = "sensor not detected";
            return false;
        }
        return true;
    }

    virtual bool runStandaloneTool(const std::string &tool,
                                   const std::string &arg,
                                   std::string &outputOut,
                                   std::string *errorOut = nullptr) const {
        (void)arg;
        (void)outputOut;
        if (errorOut)
            *errorOut = "unsupported tool '" + tool + "' for sensor '" + std::string(descriptor().id) + "'";
        return false;
    }
};

#endif
