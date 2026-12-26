//
// ntid_bridge_responder.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_bridge_responder.hpp"

#include <arpa/inet.h>
#include <array>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <uuid/uuid.h>

#include "NativeTouchIDShared.h"
#include "ntid_kernel_client.hpp"
#include "ntid_template_store.hpp"
#include "../sensors/ntid_sensor.hpp"
#include "../sensors/ntid_sensor_registry.hpp"

static constexpr uint32_t kMaxIdentitiesPerUser = 5U;
static constexpr int kSendPollTimeoutMs = 2000;
static const char kBridgeQueueKey = 0;

static std::string currentOSBuild() {
    char buf[64] {};
    size_t len = sizeof(buf) - 1;
    if (sysctlbyname("kern.osversion", buf, &len, nullptr, 0) == 0 && len > 0) {
        buf[len] = '\0';
        return std::string(buf);
    }
    return "22A380";
}

static std::string buildBridgeXPCHeloJSON() {
    return std::string("{\"MaxSupportedProtocolVersion\":1,\"OSBuild\":\"") +
           currentOSBuild() +
           "\",\"BridgeXPCVersion\":39,\"ProcessName\":\"biometrickitd\"}";
}

static bool sendAll(int fd, const void *buf, size_t len) {
    const auto *p = static_cast<const uint8_t *>(buf);
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd pfd {};
                pfd.fd = fd;
                pfd.events = POLLOUT;
                int pr = poll(&pfd, 1, kSendPollTimeoutMs);
                if (pr > 0 && (pfd.revents & POLLOUT) != 0)
                    continue;
                if (pr < 0 && errno == EINTR)
                    continue;
            }
            return false;
        }
        if (n == 0)
            return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

static uint64_t feedbackToBMOrdinal(NTIDCaptureFeedback feedback) {
    switch (feedback) {
    case NTIDCaptureFeedback::TooShort:
        return BM_ORDINAL_SCAN_TOO_SHORT;
    case NTIDCaptureFeedback::InsufficientArea:
        return BM_ORDINAL_CAPTURE_ERROR_SMALL_COVERAGE;
    case NTIDCaptureFeedback::Moved:
        return BM_ORDINAL_IMAGE_REJECTED_MOVEMENT;
    case NTIDCaptureFeedback::LiftFinger:
        return BM_ORDINAL_REQUEST_FINGER_OFF;
    case NTIDCaptureFeedback::PoorQuality:
    default:
        return BM_ORDINAL_IMAGE_REJECTED;
    }
}

static void appendBytes(std::vector<uint8_t> &dst, const void *src, size_t len) {
    if (!src || len == 0)
        return;
    const auto *p = static_cast<const uint8_t *>(src);
    dst.insert(dst.end(), p, p + len);
}

static void assignBytes(std::vector<uint8_t> &dst, const void *src, size_t len) {
    dst.clear();
    appendBytes(dst, src, len);
}

static uint32_t readPayloadU32(const uint8_t *payload, size_t payloadLen, uint32_t fallback = 0) {
    uint32_t value = fallback;
    if (payload && payloadLen >= sizeof(value))
        memcpy(&value, payload, sizeof(value));
    return value;
}

static void closeDispatchFd(dispatch_source_t &source, int &fd) {
    if (source) {
        dispatch_source_cancel(source);
        dispatch_release(source);
        source = nullptr;
        fd = -1;
    } else if (fd >= 0) {
        close(fd);
        fd = -1;
    }
}

NTIDBridgeResponder::NTIDBridgeResponder(NTIDKernelClient *kernelClient,
                                         INTIDSensorDriver *sensor,
                                         const NTIDResponderConfig &config)
    : kernelClient_(kernelClient),
      sensor_(sensor),
      config_(config),
      daemonBootTimeSec_(static_cast<int64_t>(time(nullptr))) {
    queue_ = dispatch_queue_create("com.lzhoang2801.ntid.bridge", DISPATCH_QUEUE_SERIAL);
    dispatch_queue_set_specific(queue_, &kBridgeQueueKey, const_cast<char *>(&kBridgeQueueKey), nullptr);
    rxBuf_.reserve(8192);

    const std::string driverID = (sensor_ && sensor_->descriptor().id) ? sensor_->descriptor().id : "";
    store_ = std::make_unique<NTIDTemplateStore>(driverID);
    store_->load();
    sysCfg_ = store_->systemConfig();
}

NTIDBridgeResponder::~NTIDBridgeResponder() {
    stop();
    if (queue_) {
        dispatch_sync_f(queue_, nullptr, [](void *) {});
        dispatch_release(queue_);
        queue_ = nullptr;
    }
}

void NTIDBridgeResponder::logInfo(const char *fmt, ...) const {
    if (!config_.verbose)
        return;
    char buf[512];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    fprintf(stderr, "[ntid] %s\n", buf);
}

void NTIDBridgeResponder::logError(const char *fmt, ...) const {
    char buf[512];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    fprintf(stderr, "[ntid:error] %s\n", buf);
}

uint64_t NTIDBridgeResponder::nextMonotonicTimestamp() {
    uint64_t now = mach_continuous_time();
    if (now <= lastTimestamp_)
        now = lastTimestamp_ + 1;
    lastTimestamp_ = now;
    return now;
}

bool NTIDBridgeResponder::sendFrameType(uint32_t msgType, const void *body, size_t len) {
    if (clientFd_ < 0)
        return false;
    BridgeXPCFrameHeader hdr {};
    hdr.magic = BRIDGEXPC_FRAME_MAGIC;
    hdr.version = BRIDGEXPC_FRAME_VERSION;
    hdr.msgType = msgType;
    hdr.bodyLen = len;
    if (!sendAll(clientFd_, &hdr, sizeof(hdr)))
        return false;
    if (len > 0 && !sendAll(clientFd_, body, len))
        return false;
    return true;
}

void NTIDBridgeResponder::sendPlistMessage(CFArrayRef envelope) {
    if (clientFd_ < 0 || !envelope)
        return;
    std::vector<uint8_t> bplist;
    if (!cfEncodeBinaryPlist(envelope, bplist)) {
        logError("plist encode failed");
        return;
    }
    if (!sendFrameType(BRIDGEXPC_MSG_DATA, bplist.data(), bplist.size())) {
        logInfo("BridgeXPC send failed; closing client");
        closeActiveClient();
    }
}

void NTIDBridgeResponder::resetActiveOp() {
    activeOp_ = ActiveBioOp::None;
    activeOpId_ = 0;
    activeMatchFlags_ = 0;
    memset(activeEnrollUUID_, 0, sizeof(activeEnrollUUID_));
}

void NTIDBridgeResponder::closeActiveClient() {
    if (sensor_)
        sensor_->cancelOperation(0);
    resetActiveOp();
    closeDispatchFd(clientSource_, clientFd_);
    rxBuf_.clear();
}

bool NTIDBridgeResponder::startTCPListener() {
    unsigned int ifIdx = if_nametoindex(BM_EOS_INTERFACE_NAME);
    if (ifIdx == 0) {
        logError("if_nametoindex(%s) failed: %s", BM_EOS_INTERFACE_NAME, strerror(errno));
        return false;
    }

    listenFd_ = socket(AF_INET6, SOCK_STREAM, 0);
    if (listenFd_ < 0) {
        logError("socket(AF_INET6) failed: %s", strerror(errno));
        return false;
    }

    int one = 1;
    setsockopt(listenFd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(listenFd_, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    (void)fcntl(listenFd_, F_SETFL, O_NONBLOCK);

    struct sockaddr_in6 addr {};
    addr.sin6_len = sizeof(addr);
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(BM_EOS_BIOMETRIC_PORT);
    addr.sin6_scope_id = ifIdx;
    if (inet_pton(AF_INET6, BM_EOS_LINK_LOCAL_ADDR, &addr.sin6_addr) != 1) {
        logError("invalid IPv6 address %s", BM_EOS_LINK_LOCAL_ADDR);
        close(listenFd_);
        listenFd_ = -1;
        return false;
    }

    if (bind(listenFd_, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        logError("bind([%s%%%s]:%u) failed: %s",
                 BM_EOS_LINK_LOCAL_ADDR,
                 BM_EOS_INTERFACE_NAME,
                 BM_EOS_BIOMETRIC_PORT,
                 strerror(errno));
        close(listenFd_);
        listenFd_ = -1;
        return false;
    }
    if (listen(listenFd_, 8) != 0) {
        logError("listen failed: %s", strerror(errno));
        close(listenFd_);
        listenFd_ = -1;
        return false;
    }

    int listenFd = listenFd_;
    listenSource_ = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, static_cast<uintptr_t>(listenFd), 0, queue_);
    dispatch_source_set_event_handler(listenSource_, ^{
        if (stopped_)
            return;
        for (;;) {
            struct sockaddr_in6 peer {};
            socklen_t peerLen = sizeof(peer);
            int client = accept(listenFd_, reinterpret_cast<struct sockaddr *>(&peer), &peerLen);
            if (client < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                    break;
                logError("accept failed: %s", strerror(errno));
                break;
            }
            acceptBridgeClientFd(client);
        }
    });
    dispatch_source_set_cancel_handler(listenSource_, ^{
        close(listenFd);
    });
    dispatch_resume(listenSource_);
    logInfo("listening on [%s%%%s]:%u (sensor=%s)",
            BM_EOS_LINK_LOCAL_ADDR,
            BM_EOS_INTERFACE_NAME,
            BM_EOS_BIOMETRIC_PORT,
            sensor_ ? sensor_->descriptor().id : "none");
    return true;
}

bool NTIDBridgeResponder::startControlSocket() {
    unlink(NTID_CONTROL_SOCKET_PATH);
    ctrlFd_ = socket(AF_UNIX, SOCK_STREAM, 0);
    if (ctrlFd_ < 0) {
        logError("socket(AF_UNIX) failed: %s", strerror(errno));
        return false;
    }

    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    strlcpy(addr.sun_path, NTID_CONTROL_SOCKET_PATH, sizeof(addr.sun_path));
    mode_t prevUmask = umask(0077);
    int bindRc = bind(ctrlFd_, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr));
    int bindErr = errno;
    umask(prevUmask);
    if (bindRc != 0) {
        logError("bind(%s) failed: %s", NTID_CONTROL_SOCKET_PATH, strerror(bindErr));
        close(ctrlFd_);
        ctrlFd_ = -1;
        return false;
    }
    chmod(NTID_CONTROL_SOCKET_PATH, 0600);
    (void)fcntl(ctrlFd_, F_SETFL, O_NONBLOCK);
    if (listen(ctrlFd_, 8) != 0) {
        logError("listen(%s) failed: %s", NTID_CONTROL_SOCKET_PATH, strerror(errno));
        close(ctrlFd_);
        ctrlFd_ = -1;
        return false;
    }

    int ctrlFd = ctrlFd_;
    ctrlSource_ = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, static_cast<uintptr_t>(ctrlFd), 0, queue_);
    dispatch_source_set_event_handler(ctrlSource_, ^{
        if (stopped_)
            return;
        for (;;) {
            int client = accept(ctrlFd_, nullptr, nullptr);
            if (client < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK)
                    logError("control accept failed: %s", strerror(errno));
                break;
            }
            int one = 1;
            setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
            struct timeval tv {};
            tv.tv_usec = 500000;
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            char buf[256] {};
            ssize_t n = read(client, buf, sizeof(buf) - 1);
            if (n > 0) {
                buf[n] = '\0';
                std::string reply = handleControlCommand(buf);
                (void)sendAll(client, reply.data(), reply.size());
            }
            close(client);
        }
    });
    dispatch_source_set_cancel_handler(ctrlSource_, ^{
        close(ctrlFd);
    });
    dispatch_resume(ctrlSource_);
    return true;
}

bool NTIDBridgeResponder::start() {
    stopped_ = false;
    if (!startTCPListener())
        return false;
    if (!startControlSocket()) {
        stop();
        return false;
    }
    return true;
}

void NTIDBridgeResponder::stopOnQueue() {
    if (stopped_)
        return;
    stopped_ = true;
    closeActiveClient();
    closeDispatchFd(listenSource_, listenFd_);
    closeDispatchFd(ctrlSource_, ctrlFd_);
    unlink(NTID_CONTROL_SOCKET_PATH);
}

void NTIDBridgeResponder::stop() {
    if (!queue_)
        return;
    if (dispatch_get_specific(&kBridgeQueueKey) == &kBridgeQueueKey) {
        stopOnQueue();
        return;
    }
    dispatch_sync(queue_, ^{
        stopOnQueue();
    });
}

void NTIDBridgeResponder::acceptBridgeClientFd(int clientFd) {
    int one = 1;
    setsockopt(clientFd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    int flags = fcntl(clientFd, F_GETFL, 0);
    if (flags >= 0)
        (void)fcntl(clientFd, F_SETFL, flags | O_NONBLOCK);

    closeActiveClient();
    clientFd_ = clientFd;
    rxBuf_.clear();

    std::string helo = buildBridgeXPCHeloJSON();
    if (!sendFrameType(BRIDGEXPC_MSG_HELO, helo.data(), helo.size())) {
        closeActiveClient();
        return;
    }

    clientSource_ = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, static_cast<uintptr_t>(clientFd), 0, queue_);
    dispatch_source_set_event_handler(clientSource_, ^{
        if (!stopped_)
            drainClientFrames();
    });
    dispatch_source_set_cancel_handler(clientSource_, ^{
        close(clientFd);
    });
    dispatch_resume(clientSource_);
    logInfo("accepted biometrickitd BridgeXPC connection (fd=%d)", clientFd);
}

void NTIDBridgeResponder::drainClientFrames() {
    if (clientFd_ < 0)
        return;

    uint8_t chunk[8192];
    for (;;) {
        ssize_t n = recv(clientFd_, chunk, sizeof(chunk), 0);
        if (n > 0) {
            rxBuf_.insert(rxBuf_.end(), chunk, chunk + n);
        } else if (n == 0) {
            logInfo("biometrickitd disconnected");
            closeActiveClient();
            return;
        } else {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;
            if (errno == EINTR)
                continue;
            logInfo("BridgeXPC recv error: %s", strerror(errno));
            closeActiveClient();
            return;
        }
    }

    while (rxBuf_.size() >= sizeof(BridgeXPCFrameHeader)) {
        BridgeXPCFrameHeader hdr {};
        memcpy(&hdr, rxBuf_.data(), sizeof(hdr));
        if (hdr.magic != BRIDGEXPC_FRAME_MAGIC ||
            hdr.version != BRIDGEXPC_FRAME_VERSION ||
            hdr.bodyLen > BRIDGEXPC_MAX_BODY_LEN) {
            logError("invalid BridgeXPC header magic=0x%x ver=%u len=%llu",
                     hdr.magic,
                     hdr.version,
                     static_cast<unsigned long long>(hdr.bodyLen));
            closeActiveClient();
            return;
        }
        const size_t total = sizeof(hdr) + static_cast<size_t>(hdr.bodyLen);
        if (rxBuf_.size() < total)
            break;

        std::vector<uint8_t> body(rxBuf_.begin() + sizeof(hdr), rxBuf_.begin() + static_cast<ptrdiff_t>(total));
        rxBuf_.erase(rxBuf_.begin(), rxBuf_.begin() + static_cast<ptrdiff_t>(total));

        if (hdr.msgType == BRIDGEXPC_MSG_HELO) {
            logInfo("received BridgeXPC HELO (%zu bytes)", body.size());
            continue;
        }
        if (hdr.msgType == BRIDGEXPC_MSG_DATA && !body.empty()) {
            CFRef<CFPropertyListRef> plist = cfDecodePlist(body.data(), body.size());
            if (plist)
                handleEnvelope(plist.get());
            else
                logError("plist decode failed");
        }
    }
}

void NTIDBridgeResponder::handleEnvelope(CFTypeRef envelope) {
    if (!envelope || CFGetTypeID(envelope) != CFArrayGetTypeID())
        return;
    auto arr = static_cast<CFArrayRef>(envelope);
    if (CFArrayGetCount(arr) != 4)
        return;

    int64_t envVersion = -1;
    bool isReply = false;
    std::string replyID;
    if (!cfGetInt64(CFArrayGetValueAtIndex(arr, 0), envVersion) ||
        !cfGetBool(CFArrayGetValueAtIndex(arr, 1), isReply) ||
        !cfGetString(CFArrayGetValueAtIndex(arr, 2), replyID))
        return;

    if (envVersion == 0) {
        CFRef<CFArrayRef> empty = cfArray({});
        CFRef<CFArrayRef> resp = cfArray({cfInt32(0).get(), kCFBooleanTrue, cfString(replyID).get(), empty.get()});
        sendPlistMessage(resp.get());
        return;
    }

    CFTypeRef payloadObj = CFArrayGetValueAtIndex(arr, 3);
    if (envVersion != 1 || isReply || !payloadObj || CFGetTypeID(payloadObj) != CFArrayGetTypeID())
        return;

    auto methodPayload = static_cast<CFArrayRef>(payloadObj);
    if (CFArrayGetCount(methodPayload) == 0)
        return;
    int64_t methodVal = -1;
    if (!cfGetInt64(CFArrayGetValueAtIndex(methodPayload, 0), methodVal) || methodVal < 0)
        return;

    CFRef<CFArrayRef> replyPayload = dispatchBridgeMethod(static_cast<uint32_t>(methodVal), methodPayload);
    if (replyPayload && !replyID.empty() && replyID != BM_BRIDGE_NO_REPLY_UUID) {
        CFRef<CFArrayRef> resp =
            cfArray({cfInt32(1).get(), kCFBooleanTrue, cfString(replyID).get(), replyPayload.get()});
        sendPlistMessage(resp.get());
    }
}

CFRef<CFArrayRef> NTIDBridgeResponder::dispatchBridgeMethod(uint32_t method, CFArrayRef args) {
    switch (method) {
    case kBMMethodGetBridgeVersion:
        return cfArray({cfInt32(0).get(), cfInt32(1).get()});
    case kBMMethodGetServiceOpened:
        return cfArray({cfInt32(0).get(), kCFBooleanTrue});
    case kBMMethodGetSystemBootTime:
        // Return our daemon start time so biometrickitd treats a restart as a fresh bridge boot and re-runs
        // serviceMatch.
        return cfArray({cfInt32(0).get(), cfInt64(daemonBootTimeSec_).get()});
    case kBMMethodPerformCommand: {
        if (CFArrayGetCount(args) < 4)
            return cfArray({cfInt32(-3).get(), cfData(nullptr, 0).get()});
        CFTypeRef inObj = CFArrayGetValueAtIndex(args, 2);
        int64_t outCapVal = 0;
        if (!inObj ||
            CFGetTypeID(inObj) != CFDataGetTypeID() ||
            !cfGetInt64(CFArrayGetValueAtIndex(args, 3), outCapVal) ||
            outCapVal < 0)
            return cfArray({cfInt32(-3).get(), cfData(nullptr, 0).get()});

        auto inData = static_cast<CFDataRef>(inObj);
        const uint8_t *inPtr = CFDataGetBytePtr(inData);
        const size_t inLen = static_cast<size_t>(CFDataGetLength(inData));
        std::vector<uint8_t> outBuf;
        int32_t err = handleBMCommand(inPtr, inLen, static_cast<size_t>(outCapVal), outBuf);
        return cfArray({cfInt32(err).get(), cfData(outBuf).get()});
    }
    case kBMMethodSetIORegistryProperty:
        return cfArray({cfInt32(0).get()});
    case kBMMethodCalibrationDataFromEEPROM:
    case kBMMethodCalibrationDataFromFDR:
        return cfArray({cfData(nullptr, 0).get()});
    case kBMMethodMachContinuousTime:
        return cfArray({cfInt64(static_cast<int64_t>(mach_continuous_time())).get()});
    case kBMMethodGetMachTimebaseInfo: {
        mach_timebase_info_data_t tb {};
        mach_timebase_info(&tb);
        return cfArray({cfInt32(0).get(), cfInt64(tb.numer).get(), cfInt64(tb.denom).get()});
    }
    case kBMMethodGetOSVersion:
        return cfArray({cfInt32(0).get(), cfString(currentOSBuild()).get()});
    case kBMMethodSetBridgeClientVersion:
    case kBMMethodSetOSTransactionRetained:
        return cfArray({cfInt32(0).get()});
    default:
        logInfo("unhandled bridge method %u", method);
        return cfArray({cfInt32(0).get()});
    }
}

int32_t NTIDBridgeResponder::handleBMCommand(const uint8_t *inBuf,
                                             size_t inLen,
                                             size_t outCap,
                                             std::vector<uint8_t> &outData) {
    outData.clear();
    if (!inBuf || inLen < sizeof(BMCommandHeader))
        return -3;

    BMCommandHeader hdr {};
    memcpy(&hdr, inBuf, sizeof(hdr));
    if (hdr.magic != BM_PACKET_MAGIC)
        return -3;

    const uint8_t *payload = inBuf + sizeof(BMCommandHeader);
    const size_t payloadLen = inLen - sizeof(BMCommandHeader);

    logInfo(
        "BM cmd=%u ver=%u inVal=%u inLen=%zu outCap=%zu", hdr.command, hdr.version, hdr.inValue, payloadLen, outCap);

    switch (hdr.command) {
    case kBMCmdGetCommProtocolVersion: {
        uint32_t protoVer = 1U;
        assignBytes(outData, &protoVer, sizeof(protoVer));
        return 0;
    }
    case kBMCmdResetSensor:
        resetActiveOp();
        if (sensor_)
            sensor_->cancelOperation(0);
        return 0;
    case kBMCmdCancel: {
        ActiveBioOp prevOp = activeOp_;
        uint64_t prevOpId = activeOpId_;
        resetActiveOp();
        if (sensor_)
            sensor_->cancelOperation(prevOpId);
        if (prevOp == ActiveBioOp::Enroll)
            sendStatusOrdinal(BM_ORDINAL_ENROLL_CANCELLED);
        else if (prevOp == ActiveBioOp::Match)
            sendStatusOrdinal(BM_ORDINAL_MATCH_CANCELLED);
        else if (prevOp == ActiveBioOp::PresenceDetect)
            sendStatusOrdinal(BM_ORDINAL_PRESENCE_DETECT_CANCELLED);
        return 0;
    }
    case kBMCmdEnroll: {
        if (payloadLen < sizeof(BMEnrollInitDataV1))
            return -3;
        BMEnrollInitDataV1 init {};
        memcpy(&init, payload, sizeof(init));
        if (store_->identityCountForUID(init.userID) >= kMaxIdentitiesPerUser) {
            logError("max identities reached for uid=%u", init.userID);
            return -1;
        }
        activeOp_ = ActiveBioOp::Enroll;
        activeOpId_ = ++nextOpId_;
        activeEnrollUID_ = init.userID;
        uuid_generate(activeEnrollUUID_);
        if (sensor_ && !sensor_->startEnroll(activeOpId_, activeEnrollUID_, activeEnrollUUID_, nullptr)) {
            resetActiveOp();
            return -1;
        }
        logInfo("enroll armed op=%llu uid=%u sensor=%s",
                static_cast<unsigned long long>(activeOpId_),
                activeEnrollUID_,
                sensor_ ? sensor_->descriptor().id : "none");
        return 0;
    }
    case kBMCmdEnrollContinue:
        if (activeOp_ == ActiveBioOp::Enroll && activeOpId_ != 0 && sensor_)
            (void)sensor_->continueEnroll(activeOpId_, nullptr);
        return 0;
    case kBMCmdMatch: {
        if (payloadLen < sizeof(BMMatchInitData))
            return -3;
        BMMatchInitData init {};
        memcpy(&init, payload, sizeof(init));
        activeOp_ = ActiveBioOp::Match;
        activeOpId_ = ++nextOpId_;
        activeMatchFlags_ = init.flags;
        activeMatchUID_ = init.userID;
        activeAcmLen_ = 0;
        memset(activeAcmContext_, 0, sizeof(activeAcmContext_));
        activeExtendEnrollUID_ = 0;
        memset(activeExtendEnrollUUID_, 0, sizeof(activeExtendEnrollUUID_));

        // Extend-enroll places target identity and auth data at offset 8 instead of an ACM context.
        if ((activeMatchFlags_ & BM_MATCH_INIT_FLAG_EXTEND_ENROLL) != 0U) {
            BMIdentityEntryV1 extId {};
            memcpy(&extId, payload + 8, sizeof(extId));
            activeExtendEnrollUID_ = extId.userID;
            memcpy(activeExtendEnrollUUID_, extId.identityUUID, 16);
            std::vector<NTIDIdentityBlob> targetGallery;
            if (NTIDStoredIdentity *targetRec = store_->findIdentity(activeExtendEnrollUID_, activeExtendEnrollUUID_)) {
                NTIDIdentityBlob blob {};
                blob.uid = targetRec->uid;
                memcpy(blob.uuid, targetRec->uuid, 16);
                blob.data = targetRec->templateBlob;
                targetGallery.push_back(std::move(blob));
            }
            if (sensor_ && !sensor_->startMatch(activeOpId_, targetGallery, true, true, nullptr)) {
                resetActiveOp();
                return -1;
            }
            logInfo("extend-enroll match armed op=%llu uid=%u uuid=%s flags=0x%x sensor=%s",
                    static_cast<unsigned long long>(activeOpId_),
                    activeExtendEnrollUID_,
                    NTIDTemplateStore::uuidToString(activeExtendEnrollUUID_).c_str(),
                    activeMatchFlags_,
                    sensor_ ? sensor_->descriptor().id : "none");
        } else {
            activeAcmLen_ =
                init.acmContextLen <= sizeof(init.acmContext) ? init.acmContextLen : sizeof(init.acmContext);
            if (activeAcmLen_ > 0)
                memcpy(activeAcmContext_, init.acmContext, activeAcmLen_);
            auto gallery = store_->identityBlobsForMatch(activeMatchUID_);
            if (sensor_ && !sensor_->startMatch(activeOpId_, gallery, false, true, nullptr)) {
                resetActiveOp();
                return -1;
            }
            logInfo("match armed op=%llu uid=0x%x flags=0x%x acmLen=%u gallery=%zu sensor=%s",
                    static_cast<unsigned long long>(activeOpId_),
                    activeMatchUID_,
                    activeMatchFlags_,
                    activeAcmLen_,
                    gallery.size(),
                    sensor_ ? sensor_->descriptor().id : "none");
        }
        return 0;
    }
    case kBMCmdPullAlignmentData:
    case kBMCmdGetNodeTopologyForIdentity:
        // Return unsupported when there is no Mesa node grid so BiometricKitUI falls back to percentage rings.
        return -1;
    case kBMCmdRemoveIdentity: {
        if (payloadLen < sizeof(BMRemoveIdentityIn))
            return -3;
        BMRemoveIdentityIn rem {};
        memcpy(&rem, payload, sizeof(rem));
        std::vector<uint8_t> removedBlob;
        if (store_->removeIdentity(rem.userID, rem.identityUUID, &removedBlob)) {
            if (sensor_)
                sensor_->onIdentityRemoved(rem.userID, rem.identityUUID, removedBlob);
            dirtyCatacombUIDs_.insert(rem.userID);
            dirtyCatacombUIDs_.insert(BM_CATACOMB_MASTER_UID);
        }
        return 0;
    }
    case kBMCmdGetMaxIdentityCount: {
        uint32_t maxIds = kMaxIdentitiesPerUser;
        assignBytes(outData, &maxIds, sizeof(maxIds));
        return 0;
    }
    case kBMCmdGetProvisioningState: {
        uint32_t prov = 1U;
        assignBytes(outData, &prov, sizeof(prov));
        return 0;
    }
    case kBMCmdGetCalibrationStatus: {
        uint32_t cal = 1U;
        assignBytes(outData, &cal, sizeof(cal));
        return 0;
    }
    case kBMCmdGetModuleSerialNumber: {
        if (!sensor_)
            return -1;
        std::string serial = sensor_->serialNumber();
        size_t len = serial.size() < outCap ? serial.size() : outCap;
        assignBytes(outData, serial.data(), len);
        return 0;
    }
    case kBMCmdPresenceDetect:
        activeOp_ = ActiveBioOp::PresenceDetect;
        activeOpId_ = ++nextOpId_;
        if (sensor_ && !sensor_->startPresenceDetect(activeOpId_, nullptr)) {
            resetActiveOp();
            return -1;
        }
        return 0;
    case kBMCmdGetSKSLockState: {
        uint32_t state = 0x28U;
        assignBytes(outData, &state, sizeof(state));
        return 0;
    }
    case kBMCmdGetBiometrickitdInfo: {
        BMBiometrickitdInfo info {};
        info.maxTemplatesPerUser = kMaxIdentitiesPerUser;
        info.maxSupportedUsers = 5U;
        assignBytes(outData, &info, sizeof(info));
        return 0;
    }
    case kBMCmdLoggingType: {
        uint8_t logType = 0;
        assignBytes(outData, &logType, sizeof(logType));
        return 0;
    }
    case kBMCmdRequestMessageData:
        return -1;
    case kBMCmdGetProtectedConfig: {
        uint32_t uid = readPayloadU32(payload, payloadLen);
        BMUserProtectedConfigHalf cfg = store_->userConfig(uid);
        BMUserProtectedConfigOut out {};
        out.setCfg = cfg;
        out.effectiveCfg = cfg;
        assignBytes(outData, &out, sizeof(out));
        return 0;
    }
    case kBMCmdSetProtectedConfig: {
        if (payloadLen < sizeof(uint32_t) + sizeof(BMUserProtectedConfigHalf))
            return -3;
        uint32_t uid = 0;
        BMUserProtectedConfigHalf delta {};
        memcpy(&uid, payload, sizeof(uid));
        memcpy(&delta, payload + sizeof(uid), sizeof(delta));
        BMUserProtectedConfigHalf cur = store_->userConfig(uid);
        if (delta.unlockEnabled >= 0)
            cur.unlockEnabled = delta.unlockEnabled;
        if (delta.identificationEnabled >= 0)
            cur.identificationEnabled = delta.identificationEnabled;
        if (delta.loginEnabled >= 0)
            cur.loginEnabled = delta.loginEnabled;
        if (delta.applePayEnabled >= 0)
            cur.applePayEnabled = delta.applePayEnabled;
        store_->setUserConfig(uid, cur);
        return 0;
    }
    case kBMCmdGetEnabledForUnlock: {
        uint8_t enabled = (sysCfg_.biometryEnabled && sysCfg_.unlockEnabled) ? 1 : 0;
        assignBytes(outData, &enabled, sizeof(enabled));
        return 0;
    }
    case kBMCmdGetTemplatesValidity: {
        uint32_t valid = 1U;
        size_t sz = outCap >= 4 ? 4 : (outCap > 0 ? outCap : 1);
        assignBytes(outData, &valid, sz);
        return 0;
    }
    case kBMCmdGetSensorInfo: {
        uint32_t info[3] {1U, 12U, 1U};
        size_t sz = outCap >= sizeof(info) ? sizeof(info) : outCap;
        assignBytes(outData, info, sz);
        return 0;
    }
    case kBMCmdGetCatacombUUID: {
        uint32_t uid = readPayloadU32(payload, payloadLen);
        uint8_t catUuid[16];
        store_->getCatacombUUID(uid, catUuid);
        assignBytes(outData, catUuid, sizeof(catUuid));
        return 0;
    }
    case kBMCmdGetCatacombHash: {
        uint32_t uid = readPayloadU32(payload, payloadLen);
        BMCatacombHashOut out {};
        out.prefix = 1U;
        store_->computeCatacombHash(uid, out.sha256);
        assignBytes(outData, &out, sizeof(out));
        return 0;
    }
    case kBMCmdGetCatacombState: {
        std::unordered_set<uint32_t> uids;
        for (uint32_t uid : store_->enrolledUserIDs())
            uids.insert(uid);
        for (uint32_t uid : dirtyCatacombUIDs_) {
            if (uid != BM_CATACOMB_MASTER_UID)
                uids.insert(uid);
        }

        BMCatacombStateEntry master {};
        master.userID = BM_CATACOMB_MASTER_UID;
        master.state = BM_CATACOMB_STATE_PRESENT |
                       BM_CATACOMB_STATE_LOADED |
                       (dirtyCatacombUIDs_.count(BM_CATACOMB_MASTER_UID) ? BM_CATACOMB_STATE_DIRTY : 0U);
        appendBytes(outData, &master, sizeof(master));

        for (uint32_t uid : uids) {
            BMCatacombStateEntry entry {};
            entry.userID = uid;
            if (store_->identityCountForUID(uid) > 0)
                entry.state |= BM_CATACOMB_STATE_PRESENT | BM_CATACOMB_STATE_LOADED;
            if (dirtyCatacombUIDs_.count(uid))
                entry.state |= BM_CATACOMB_STATE_DIRTY;
            if (entry.state != 0)
                appendBytes(outData, &entry, sizeof(entry));
        }

        if (outCap > 0 && outData.size() > outCap)
            outData.resize(outCap & ~static_cast<size_t>(7U));
        return 0;
    }
    case kBMCmdGetCatacombGroupState:
        return 0;
    case kBMCmdPrepareSaveCatacomb: {
        uint32_t blobSize = 16U;
        assignBytes(outData, &blobSize, sizeof(blobSize));
        return 0;
    }
    case kBMCmdCompleteSaveCatacomb: {
        uint32_t uid = readPayloadU32(payload, payloadLen, BM_CATACOMB_MASTER_UID);
        if (uid == BM_CATACOMB_MASTER_UID) {
            assignBytes(outData, store_->deviceUUID(), 16);
        } else {
            uint8_t catUuid[16];
            store_->getCatacombUUID(uid, catUuid);
            assignBytes(outData, catUuid, sizeof(catUuid));
        }
        return 0;
    }
    case kBMCmdConfirmSaveCatacomb: {
        dirtyCatacombUIDs_.erase(readPayloadU32(payload, payloadLen, BM_CATACOMB_MASTER_UID));
        return 0;
    }
    case kBMCmdLoadCatacomb:
        return 0;
    case kBMCmdGetFreeIdentityCount: {
        uint32_t uid = readPayloadU32(payload, payloadLen);
        size_t used = store_->identityCountForUID(uid);
        uint32_t freeCnt = used < kMaxIdentitiesPerUser ? static_cast<uint32_t>(kMaxIdentitiesPerUser - used) : 0;
        assignBytes(outData, &freeCnt, sizeof(freeCnt));
        return 0;
    }
    case kBMCmdGetIdentitiesList: {
        uint32_t uid = readPayloadU32(payload, payloadLen);
        auto ids = store_->identitiesForUID(uid);
        for (NTIDStoredIdentity *rec : ids) {
            BMIdentityEntryV1 entry {};
            entry.userID = uid;
            memcpy(entry.identityUUID, rec->uuid, 16);
            appendBytes(outData, &entry, sizeof(entry));
        }
        return 0;
    }
    case kBMCmdGetSystemProtectedConfig: {
        if (hdr.version >= 2 && outCap >= sizeof(BMSystemProtectedConfigV2)) {
            assignBytes(outData, &sysCfg_, sizeof(BMSystemProtectedConfigV2));
        } else {
            BMSystemProtectedConfigV1 v1 {};
            memcpy(&v1, &sysCfg_, sizeof(v1));
            assignBytes(outData, &v1, sizeof(v1));
        }
        return 0;
    }
    case kBMCmdSetSystemProtectedConfig: {
        if (payloadLen >= sizeof(BMSystemProtectedConfigV1)) {
            BMSystemProtectedConfigV1 v1 {};
            memcpy(&v1, payload, sizeof(v1));
            if (v1.unlockTokenMaxLifetime != 0)
                sysCfg_.unlockTokenMaxLifetime = v1.unlockTokenMaxLifetime;
            if (v1.biometryEnabled >= 0)
                sysCfg_.biometryEnabled = v1.biometryEnabled;
            if (v1.unlockEnabled >= 0)
                sysCfg_.unlockEnabled = v1.unlockEnabled;
            if (v1.identificationEnabled >= 0)
                sysCfg_.identificationEnabled = v1.identificationEnabled;
            if (v1.loginEnabled >= 0)
                sysCfg_.loginEnabled = v1.loginEnabled;
            if (hdr.version >= 2 && payloadLen >= sizeof(BMSystemProtectedConfigV2)) {
                BMSystemProtectedConfigV2 v2 {};
                memcpy(&v2, payload, sizeof(v2));
                if (v2.bioMatchLifespan >= 0)
                    sysCfg_.bioMatchLifespan = v2.bioMatchLifespan;
                if (v2.passcodeInputLifespan >= 0)
                    sysCfg_.passcodeInputLifespan = v2.passcodeInputLifespan;
            }
            store_->setSystemConfig(sysCfg_);
        }
        return 0;
    }
    case kBMCmdRemoveUserData: {
        if (payloadLen >= sizeof(uint32_t)) {
            uint32_t uid = 0;
            memcpy(&uid, payload, sizeof(uid));
            auto removed = store_->removeUser(uid);
            if (sensor_) {
                for (const NTIDRemovedIdentity &item : removed)
                    sensor_->onIdentityRemoved(uid, item.uuid, item.templateBlob);
            }
            dirtyCatacombUIDs_.insert(uid);
            dirtyCatacombUIDs_.insert(BM_CATACOMB_MASTER_UID);
        }
        return 0;
    }
    case kBMCmdIsXARTAvailable: {
        uint8_t avail = 0;
        assignBytes(outData, &avail, sizeof(avail));
        return 0;
    }
    case kBMCmdGetBioDeviceList: {
        BMBioDeviceRecord rec {};
        rec.type = 1U;
        memcpy(rec.deviceUUID, store_->deviceUUID(), 16);
        memcpy(rec.groupUUID, store_->groupUUID(), 16);
        rec.flags = 6U;
        assignBytes(outData, &rec, sizeof(rec));
        return 0;
    }
    case kBMCmdCheckSensorReadiness: {
        uint8_t ready = (sensor_ && sensor_->isOpen()) ? 1 : 0;
        assignBytes(outData, &ready, sizeof(ready));
        return 0;
    }
    case kBMCmdGetAccessoryInfo: {
        BMAccessoryInfoOut info {};
        size_t sz = outCap >= sizeof(info) ? sizeof(info) : outCap;
        assignBytes(outData, &info, sz);
        return 0;
    }
    default:
        return 0;
    }
}

void NTIDBridgeResponder::sendServiceStatus(
    uint32_t status, uint32_t version, uint64_t ordinal, const void *payload, size_t payloadLen) {
    if (clientFd_ < 0)
        return;

    uint64_t ts = nextMonotonicTimestamp();
    BMServiceStatusEnvelope env {};
    env.messageID = 0;
    env.status = status;
    env.version = version;
    env.timestamp = ts;
    env.ordinal = ordinal;
    env.dataSize = payload ? payloadLen : 0;

    std::vector<uint8_t> wire;
    wire.reserve(sizeof(env) + env.dataSize);
    appendBytes(wire, &env, sizeof(env));
    if (payload && payloadLen > 0)
        appendBytes(wire, payload, payloadLen);

    CFRef<CFArrayRef> methodMsg = cfArray({
        cfInt64(kBMMethodServiceStatus).get(),
        cfInt64(BM_STATUS_ENVELOPE_OUTER).get(),
        cfData(wire).get(),
        cfInt64(static_cast<int64_t>(ts)).get(),
        cfInt64(0).get(),
    });
    CFRef<CFArrayRef> envelope = cfArray({
        cfInt32(1).get(),
        kCFBooleanFalse,
        cfString(BM_BRIDGE_NO_REPLY_UUID).get(),
        methodMsg.get(),
    });
    sendPlistMessage(envelope.get());
}

void NTIDBridgeResponder::sendStatusOrdinal(uint64_t ordinal) {
    BMStatusMessageV1 msg {};
    sendServiceStatus(BM_STATUS_MESSAGE, 1U, ordinal, &msg, sizeof(msg));
}

void NTIDBridgeResponder::sendFingerEvent(bool fingerOn) {
    sendStatusOrdinal(fingerOn ? BM_ORDINAL_FINGER_ON : BM_ORDINAL_FINGER_OFF);
}

void NTIDBridgeResponder::completeMatchForUID(uint32_t uid, const uint8_t identityUUID[16]) {
    uint8_t catUuid[16];
    uint8_t dbHash[32];
    store_->getCatacombUUID(uid, catUuid);
    store_->computeCatacombHash(uid, dbHash);

    // Grant ACM credential in kernel before sending match result to biometrickitd.
    const bool forUnlock = (activeMatchFlags_ & BM_MATCH_INIT_FLAG_UNLOCK) != 0U;
    bool credAdded = false;
    bool keybagUnlocked = !forUnlock;
    IOReturn grantRet = kIOReturnNotOpen;
    if (activeAcmLen_ > 0 && kernelClient_ && kernelClient_->isOpen()) {
        NativeTouchIDMatchGrantIn grant {};
        NativeTouchIDMatchGrantOut grantOut {};
        grant.acmContextLength = activeAcmLen_;
        grant.matchFlags = 5U;
        grant.uid = uid;
        grant.requestFlags = forUnlock ? kNTIDGrantFlagUnlock : 0U;
        memcpy(grant.acmContext, activeAcmContext_, activeAcmLen_);
        memcpy(grant.identityUUID, identityUUID, 16);
        memcpy(grant.catacombUUID, catUuid, 16);
        memcpy(grant.dbHash, dbHash, 32);
        grantRet = kernelClient_->grantMatchCredential(grant, grantOut);
        if (grantRet == kIOReturnSuccess) {
            credAdded = (grantOut.resultFlags & kNTIDGrantResultCredAdded) != 0U;
            if (forUnlock)
                keybagUnlocked = (grantOut.resultFlags & kNTIDGrantResultKeybagUnlocked) != 0U;
        }
    }

    BMMatchResultV1 res {};
    res.userID = uid;
    memcpy(res.identityUUID, identityUUID, 16);
    res.flags = (keybagUnlocked ? BM_MATCH_FLAG_UNLOCKED : 0U) | (credAdded ? BM_MATCH_FLAG_CREDENTIAL_ADDED : 0U);

    sendServiceStatus(BM_STATUS_MATCH_RESULT, 1U, 0, &res, sizeof(res));
    sendStatusOrdinal(BM_ORDINAL_MATCH_DONE);

    uint64_t completedOpId = activeOpId_;
    consecutiveNoMatch_ = 0;
    resetActiveOp();
    if (sensor_)
        sensor_->cancelOperation(completedOpId);

    logInfo("match accepted uid=%u uuid=%s credAdded=%d keybagUnlocked=%d acmRet=0x%x",
            uid,
            NTIDTemplateStore::uuidToString(identityUUID).c_str(),
            credAdded ? 1 : 0,
            keybagUnlocked ? 1 : 0,
            grantRet);
}

void NTIDBridgeResponder::emitNoMatch() {
    static constexpr uint32_t kMaxFailedUnlockAttempts = 5U;
    if ((activeMatchFlags_ & BM_MATCH_INIT_FLAG_UNLOCK) != 0U) {
        consecutiveNoMatch_++;
        if (consecutiveNoMatch_ >= kMaxFailedUnlockAttempts) {
            consecutiveNoMatch_ = 0;
            if (kernelClient_ && kernelClient_->isOpen())
                (void)kernelClient_->clearKeybagCache();
            logInfo("biometric unlock lockout triggered, cleared cached keybag token");
        }
    }
    BMMatchResultV1 res {};
    res.userID = 0xFFFFFFFFU;
    res.flags = 0;
    sendServiceStatus(BM_STATUS_MATCH_RESULT, 1U, 0, &res, sizeof(res));
}

void NTIDBridgeResponder::onQueueSensorFingerDown() {
    if (stopped_ || clientFd_ < 0)
        return;
    sendFingerEvent(true);
}

void NTIDBridgeResponder::handleSensorFingerDown() {
    dispatch_async(queue_, ^{
        onQueueSensorFingerDown();
    });
}

void NTIDBridgeResponder::onQueueSensorFingerUp() {
    if (stopped_ || clientFd_ < 0)
        return;
    sendFingerEvent(false);
}

void NTIDBridgeResponder::handleSensorFingerUp() {
    dispatch_async(queue_, ^{
        onQueueSensorFingerUp();
    });
}

void NTIDBridgeResponder::onQueueSensorCaptureFeedback(NTIDCaptureFeedback feedback, uint64_t opId) {
    if (stopped_ || clientFd_ < 0 || activeOp_ == ActiveBioOp::None || opId != activeOpId_)
        return;
    if (activeOp_ != ActiveBioOp::Enroll && activeOp_ != ActiveBioOp::Match)
        return;
    uint64_t ordinal = feedbackToBMOrdinal(feedback);
    sendStatusOrdinal(ordinal);
    logInfo("capture feedback op=%llu feedback=%u ord=0x%llx",
            static_cast<unsigned long long>(opId),
            static_cast<unsigned>(feedback),
            static_cast<unsigned long long>(ordinal));
}

void NTIDBridgeResponder::handleSensorCaptureFeedback(NTIDCaptureFeedback feedback, uint64_t opId) {
    dispatch_async(queue_, ^{
        onQueueSensorCaptureFeedback(feedback, opId);
    });
}

void NTIDBridgeResponder::onQueueSensorEnrollProgress(uint32_t completed, uint32_t target, uint64_t opId) {
    if (stopped_ || clientFd_ < 0 || activeOp_ != ActiveBioOp::Enroll || opId != activeOpId_)
        return;
    if (target == 0)
        target = 12U;
    uint32_t progressSteps =
        completed >= target ? BM_ENROLL_PROGRESS_MAX : (completed * BM_ENROLL_PROGRESS_MAX) / target;
    uint32_t pct = completed >= target ? 100U : (completed * 100U) / target;

    BMEnrollProgressV1 prog {};
    sendServiceStatus(BM_STATUS_MESSAGE, 1U, BM_ORDINAL_ENROLL_PROGRESS_BASE + progressSteps, &prog, sizeof(prog));
    logInfo("enroll progress op=%llu uid=%u %u/%u (%u%% ord=%u)",
            static_cast<unsigned long long>(opId),
            activeEnrollUID_,
            completed,
            target,
            pct,
            BM_ORDINAL_ENROLL_PROGRESS_BASE + progressSteps);
}

void NTIDBridgeResponder::handleSensorEnrollProgress(uint32_t completed, uint32_t target, uint64_t opId) {
    dispatch_async(queue_, ^{
        onQueueSensorEnrollProgress(completed, target, opId);
    });
}

void NTIDBridgeResponder::onQueueSensorEnrollCompleted(const std::vector<uint8_t> &templateBlob, uint64_t opId) {
    if (stopped_ || clientFd_ < 0 || activeOp_ != ActiveBioOp::Enroll || opId != activeOpId_)
        return;

    const bool atLimit = store_->identityCountForUID(activeEnrollUID_) >= kMaxIdentitiesPerUser;
    if (atLimit || !store_->addIdentity(activeEnrollUID_, activeEnrollUUID_, templateBlob)) {
        logError(atLimit ? "max identities reached for uid=%u" : "failed to persist enrolled template for uid=%u",
                 activeEnrollUID_);
        uint32_t uid = activeEnrollUID_;
        uint8_t uuidCopy[16];
        memcpy(uuidCopy, activeEnrollUUID_, sizeof(uuidCopy));
        resetActiveOp();
        if (sensor_) {
            sensor_->onIdentityRemoved(uid, uuidCopy, templateBlob);
            sensor_->cancelOperation(opId);
        }
        sendStatusOrdinal(BM_ORDINAL_ENROLL_CANCELLED);
        return;
    }

    dirtyCatacombUIDs_.insert(activeEnrollUID_);
    dirtyCatacombUIDs_.insert(BM_CATACOMB_MASTER_UID);

    BMEnrollResultV1 res {};
    res.userID = activeEnrollUID_;
    memcpy(res.identityUUID, activeEnrollUUID_, 16);
    sendServiceStatus(BM_STATUS_ENROLL_RESULT, 1U, 0, &res, sizeof(res));
    uint32_t enrolledUID = activeEnrollUID_;
    std::string enrolledUUIDStr = NTIDTemplateStore::uuidToString(activeEnrollUUID_);
    resetActiveOp();
    if (sensor_)
        sensor_->cancelOperation(opId);
    logInfo("enrolled op=%llu uid=%u uuid=%s blob=%zuB",
            static_cast<unsigned long long>(opId),
            enrolledUID,
            enrolledUUIDStr.c_str(),
            templateBlob.size());
}

void NTIDBridgeResponder::handleSensorEnrollCompleted(std::vector<uint8_t> templateBlob, uint64_t opId) {
    auto sharedBlob = std::make_shared<std::vector<uint8_t>>(std::move(templateBlob));
    dispatch_async(queue_, ^{
        onQueueSensorEnrollCompleted(*sharedBlob, opId);
    });
}

void NTIDBridgeResponder::onQueueSensorEnrollFailed(const std::string &reason, uint64_t opId) {
    if (stopped_ || clientFd_ < 0 || activeOp_ != ActiveBioOp::Enroll || opId != activeOpId_)
        return;
    logError("enroll failed op=%llu uid=%u: %s",
             static_cast<unsigned long long>(opId),
             activeEnrollUID_,
             reason.empty() ? "unknown" : reason.c_str());
    resetActiveOp();
    if (sensor_)
        sensor_->cancelOperation(opId);
    sendStatusOrdinal(BM_ORDINAL_ENROLL_CANCELLED);
}

void NTIDBridgeResponder::handleSensorEnrollFailed(std::string reason, uint64_t opId) {
    auto sharedReason = std::make_shared<std::string>(std::move(reason));
    dispatch_async(queue_, ^{
        onQueueSensorEnrollFailed(*sharedReason, opId);
    });
}

void NTIDBridgeResponder::onQueueSensorMatch(uint32_t uid,
                                             const uint8_t uuid[16],
                                             const std::vector<uint8_t> &updatedBlob,
                                             uint64_t opId) {
    if (stopped_ || clientFd_ < 0 || activeOp_ != ActiveBioOp::Match || opId != activeOpId_)
        return;
    if (!store_->findIdentity(uid, uuid)) {
        emitNoMatch();
        return;
    }

    if ((activeMatchFlags_ & BM_MATCH_INIT_FLAG_EXTEND_ENROLL) != 0U) {
        if (uid != activeExtendEnrollUID_ || memcmp(uuid, activeExtendEnrollUUID_, 16) != 0) {
            emitNoMatch();
            return;
        }
        if (!updatedBlob.empty() && store_->updateIdentityBlob(uid, uuid, updatedBlob)) {
            dirtyCatacombUIDs_.insert(uid);
            dirtyCatacombUIDs_.insert(BM_CATACOMB_MASTER_UID);
        }
        BMMatchResultV1 res {};
        res.userID = uid;
        memcpy(res.identityUUID, uuid, 16);
        res.flags = 0;
        // Keep extend-enroll match open until BiometricKitUI cancels it.
        sendServiceStatus(BM_STATUS_MATCH_RESULT, 1U, 0, &res, sizeof(res));
        return;
    }

    if (activeMatchUID_ != 0xFFFFFFFFU && uid != activeMatchUID_) {
        emitNoMatch();
        return;
    }
    if (!updatedBlob.empty())
        (void)store_->updateIdentityBlob(uid, uuid, updatedBlob);
    completeMatchForUID(uid, uuid);
}

void NTIDBridgeResponder::handleSensorMatch(uint32_t uid,
                                            const uint8_t uuid[16],
                                            std::vector<uint8_t> updatedBlob,
                                            uint64_t opId) {
    if (!uuid)
        return;
    std::array<uint8_t, 16> uuidCopy {};
    memcpy(uuidCopy.data(), uuid, 16);
    auto sharedBlob = std::make_shared<std::vector<uint8_t>>(std::move(updatedBlob));
    dispatch_async(queue_, ^{
        onQueueSensorMatch(uid, uuidCopy.data(), *sharedBlob, opId);
    });
}

void NTIDBridgeResponder::onQueueSensorNoMatch(uint64_t opId) {
    if (stopped_ || clientFd_ < 0 || activeOp_ != ActiveBioOp::Match || opId != activeOpId_)
        return;
    emitNoMatch();
}

void NTIDBridgeResponder::handleSensorNoMatch(uint64_t opId) {
    dispatch_async(queue_, ^{
        onQueueSensorNoMatch(opId);
    });
}

void NTIDBridgeResponder::onQueueSensorStaleIdentity(uint32_t uid, const uint8_t uuid[16]) {
    if (stopped_ || !store_ || !uuid)
        return;
    if (store_->removeIdentity(uid, uuid, nullptr)) {
        logInfo("pruned stale identity uid=%u uuid=%s (missing from sensor on-chip DB)",
                uid, NTIDTemplateStore::uuidToString(uuid).c_str());
        if (clientFd_ >= 0)
            sendServiceStatus(BM_STATUS_REINIT_SENSOR, 1U, 0, nullptr, 0);
    }
}

void NTIDBridgeResponder::handleSensorStaleIdentity(uint32_t uid, const uint8_t uuid[16]) {
    if (!uuid)
        return;
    std::array<uint8_t, 16> uuidCopy {};
    memcpy(uuidCopy.data(), uuid, 16);
    dispatch_async(queue_, ^{
        onQueueSensorStaleIdentity(uid, uuidCopy.data());
    });
}

std::string NTIDBridgeResponder::handleControlCommand(const std::string &cmdLine) {
    std::vector<std::string> tokens;
    size_t i = 0;
    while (i < cmdLine.size()) {
        while (i < cmdLine.size() && isspace(static_cast<unsigned char>(cmdLine[i])))
            i++;
        if (i >= cmdLine.size())
            break;
        size_t start = i;
        while (i < cmdLine.size() && !isspace(static_cast<unsigned char>(cmdLine[i])))
            i++;
        tokens.emplace_back(cmdLine.substr(start, i - start));
    }

    const std::string cmd = tokens.empty() ? "status" : tokens[0];
    const std::string arg = tokens.size() > 1 ? tokens[1] : "";

    if (cmd == "status") {
        NativeTouchIDStatusOut kst {};
        IOReturn kr = kernelClient_ ? kernelClient_->getStatus(kst) : kIOReturnNotOpen;
        const char *opName = (activeOp_ == ActiveBioOp::Enroll)           ? "enroll"
                             : (activeOp_ == ActiveBioOp::Match)          ? "match"
                             : (activeOp_ == ActiveBioOp::PresenceDetect) ? "presence"
                                                                          : "idle";
        std::string sensorStatus = sensor_ ? sensor_->statusSummary() : "none";
        char buf[384];
        snprintf(buf,
                 sizeof(buf),
                 "connected=%d op=%s sensor=%s kext_ret=0x%x flags=0x%x grants=%u last_err=0x%x if=%s\n",
                 clientFd_ >= 0 ? 1 : 0,
                 opName,
                 sensorStatus.c_str(),
                 kr,
                 kst.flags,
                 kst.matchGrantCount,
                 kst.lastAcmError,
                 kst.bridgeInterface);
        return buf;
    }
    if (cmd == "sensors")
        return NTIDSensorRegistry::shared().formatSensorList();
    if (cmd == "list")
        return store_->formatIdentityList();
    if (cmd == "clear") {
        store_->clearAll();
        if (sensor_)
            sensor_->onAllIdentitiesCleared();
        sendServiceStatus(BM_STATUS_REINIT_SENSOR, 1U, 0, nullptr, 0);
        return "ok: cleared all stored identities and templates\n";
    }

    if (sensor_) {
        std::string reply;
        if (sensor_->handleControlCommand(cmd, arg, reply))
            return reply;
    }

    return "commands: status | sensors | list | clear (plus driver commands)\n";
}
