//
// ntid_bridge_responder.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_BRIDGE_RESPONDER_HPP
#define NTID_BRIDGE_RESPONDER_HPP

#include <dispatch/dispatch.h>
#include <memory>
#include <stdint.h>
#include <string>
#include <unordered_set>
#include <vector>

#include "bm_wire.h"
#include "ntid_cf_util.hpp"

#define NTID_CONTROL_SOCKET_PATH "/var/run/ntid.sock"

class NTIDKernelClient;
class INTIDSensorDriver;
class NTIDTemplateStore;
enum class NTIDCaptureFeedback : uint32_t;

struct NTIDResponderConfig {
    bool verbose {false};
};

class NTIDBridgeResponder {
public:
    NTIDBridgeResponder(NTIDKernelClient *kernelClient, INTIDSensorDriver *sensor, const NTIDResponderConfig &config);
    ~NTIDBridgeResponder();

    NTIDBridgeResponder(const NTIDBridgeResponder &) = delete;
    NTIDBridgeResponder &operator=(const NTIDBridgeResponder &) = delete;

    bool start();
    void stop();

    void handleSensorFingerDown();
    void handleSensorFingerUp();
    void handleSensorCaptureFeedback(NTIDCaptureFeedback feedback, uint64_t opId);
    void handleSensorEnrollProgress(uint32_t completed, uint32_t target, uint64_t opId);
    void handleSensorEnrollCompleted(std::vector<uint8_t> templateBlob, uint64_t opId);
    void handleSensorEnrollFailed(std::string reason, uint64_t opId);
    void handleSensorMatch(uint32_t uid, const uint8_t uuid[16], std::vector<uint8_t> updatedBlob, uint64_t opId);
    void handleSensorNoMatch(uint64_t opId);
    void handleSensorStaleIdentity(uint32_t uid, const uint8_t uuid[16]);

private:
    enum class ActiveBioOp : uint32_t { None = 0, Enroll = 1, Match = 2, PresenceDetect = 3 };

    void logInfo(const char *fmt, ...) const __attribute__((format(printf, 2, 3)));
    void logError(const char *fmt, ...) const __attribute__((format(printf, 2, 3)));
    uint64_t nextMonotonicTimestamp();

    bool startTCPListener();
    bool startControlSocket();
    void stopOnQueue();
    void resetActiveOp();
    void acceptBridgeClientFd(int clientFd);
    void closeActiveClient();
    void drainClientFrames();

    bool sendFrameType(uint32_t msgType, const void *body, size_t len);
    void sendPlistMessage(CFArrayRef envelope);
    void handleEnvelope(CFTypeRef envelope);
    CFRef<CFArrayRef> dispatchBridgeMethod(uint32_t method, CFArrayRef args);
    int32_t handleBMCommand(const uint8_t *inBuf, size_t inLen, size_t outCap, std::vector<uint8_t> &outData);

    void sendServiceStatus(uint32_t status, uint32_t version, uint64_t ordinal, const void *payload, size_t payloadLen);
    void sendStatusOrdinal(uint64_t ordinal);
    void sendFingerEvent(bool fingerOn);
    void completeMatchForUID(uint32_t uid, const uint8_t identityUUID[16]);
    void emitNoMatch();

    void onQueueSensorFingerDown();
    void onQueueSensorFingerUp();
    void onQueueSensorCaptureFeedback(NTIDCaptureFeedback feedback, uint64_t opId);
    void onQueueSensorEnrollProgress(uint32_t completed, uint32_t target, uint64_t opId);
    void onQueueSensorEnrollCompleted(const std::vector<uint8_t> &templateBlob, uint64_t opId);
    void onQueueSensorEnrollFailed(const std::string &reason, uint64_t opId);
    void onQueueSensorMatch(uint32_t uid,
                            const uint8_t uuid[16],
                            const std::vector<uint8_t> &updatedBlob,
                            uint64_t opId);
    void onQueueSensorNoMatch(uint64_t opId);
    void onQueueSensorStaleIdentity(uint32_t uid, const uint8_t uuid[16]);

    std::string handleControlCommand(const std::string &cmdLine);

    NTIDKernelClient *kernelClient_ {nullptr};
    INTIDSensorDriver *sensor_ {nullptr};
    NTIDResponderConfig config_ {};
    dispatch_queue_t queue_ {nullptr};

    int listenFd_ {-1};
    dispatch_source_t listenSource_ {nullptr};
    int clientFd_ {-1};
    dispatch_source_t clientSource_ {nullptr};
    std::vector<uint8_t> rxBuf_;

    int ctrlFd_ {-1};
    dispatch_source_t ctrlSource_ {nullptr};

    std::unique_ptr<NTIDTemplateStore> store_;
    BMSystemProtectedConfigV2 sysCfg_ {};
    bool stopped_ {false};

    uint64_t lastTimestamp_ {0};
    int64_t daemonBootTimeSec_ {0};
    ActiveBioOp activeOp_ {ActiveBioOp::None};
    uint64_t activeOpId_ {0};
    uint64_t nextOpId_ {0};
    uint32_t activeEnrollUID_ {0};
    uint8_t activeEnrollUUID_[16] {};

    uint32_t activeMatchUID_ {0};
    uint32_t activeMatchFlags_ {0};
    uint32_t consecutiveNoMatch_ {0};
    uint8_t activeAcmContext_[32] {};
    uint32_t activeAcmLen_ {0};
    uint32_t activeExtendEnrollUID_ {0};
    uint8_t activeExtendEnrollUUID_[16] {};
    std::unordered_set<uint32_t> dirtyCatacombUIDs_;
};

#endif
