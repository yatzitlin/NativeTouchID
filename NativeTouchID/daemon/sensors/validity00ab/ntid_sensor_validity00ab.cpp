//
// ntid_sensor_validity00ab.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_sensor_validity00ab.hpp"

#include <chrono>
#include <fstream>
#include <set>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "validity00ab_tables.hpp"

namespace {

static constexpr const char *kDefaultConfigPath = "/var/db/NativeTouchID/validity00ab.conf";
static constexpr const char *kDefaultCalibPath = "/var/db/NativeTouchID/validity00ab_calib.bin";
static constexpr char kTemplateMagic[8] = {'N', 'T', 'I', 'D', 'V', '0', 'A', 'B'};

std::string trimWhitespace(const std::string &s) {
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n'))
        start++;
    size_t end = s.size();
    while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n'))
        end--;
    std::string out = s.substr(start, end - start);
    if (out.size() >= 2 && ((out.front() == '"' && out.back() == '"') || (out.front() == '\'' && out.back() == '\'')))
        out = out.substr(1, out.size() - 2);
    return out;
}

inline uint16_t readLE16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t readLE32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

inline void appendLE16(std::vector<uint8_t> &v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFFU));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFU));
}

inline void appendLE32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFFU));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFU));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFFU));
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFFU));
}

bool findMatchingUSBDevice(uint16_t &vidOut, uint16_t &pidOut, NTIDUSBDeviceInfo *infoOut = nullptr) {
    const NTIDUSBMatchID candidates[] = {
        {validity00ab::kVendorIDValidity, validity00ab::kProductID00AB},
        {validity00ab::kVendorIDSynaptics, validity00ab::kProductID00B7},
    };
    for (const auto &cand : candidates) {
        auto devs = NTIDUSBDevice::enumerateDevices(cand.vendorID, cand.productID);
        if (!devs.empty()) {
            vidOut = cand.vendorID;
            pidOut = cand.productID;
            if (infoOut)
                *infoOut = devs.front();
            return true;
        }
    }
    return false;
}

} // namespace

NTIDValidity00abSensor::~NTIDValidity00abSensor() { close(); }

const NTIDSensorDescriptor &NTIDValidity00abSensor::staticDescriptor() {
    static const NTIDSensorDescriptor kDesc = {
        "validity00ab",
        "Synaptics/Validity VFS7552 (138a:00ab / 06cb:00b7)",
        "Synaptics / Validity",
        {{validity00ab::kVendorIDValidity, validity00ab::kProductID00AB},
         {validity00ab::kVendorIDSynaptics, validity00ab::kProductID00B7}},
        kNTIDSensorCapMatchOnChip | kNTIDSensorCapEncryptedTransport,
        8U,
        {}
    };
    return kDesc;
}

void NTIDValidity00abSensor::log(const std::string &msg) const {
    if (callbacks_.onLog)
        callbacks_.onLog(msg);
}

bool NTIDValidity00abSensor::probe(std::string *detailOut) const {
    uint16_t vid = 0, pid = 0;
    NTIDUSBDeviceInfo info {};
    if (!findMatchingUSBDevice(vid, pid, &info))
        return false;
    if (detailOut) {
        char buf[160];
        snprintf(buf, sizeof(buf), "USB %04x:%04x @ 0x%08x%s%s",
                 vid, pid, info.locationID,
                 info.productName.empty() ? "" : " ",
                 info.productName.c_str());
        *detailOut = buf;
    }
    return true;
}

bool NTIDValidity00abSensor::probeHardwareSummary(std::string &summaryOut, std::string *errorOut) const {
    std::string detail;
    if (!probe(&detail)) {
        if (errorOut)
            *errorOut = "Synaptics/Validity 138a:00ab / 06cb:00b7 USB sensor not detected";
        return false;
    }

    NTIDSensorInitOptions emptyOpts {};
    std::string prod, ser, cfgPath;
    bool hasDmi = loadDmiConfig(emptyOpts, prod, ser, cfgPath);

    summaryOut = detail;
    if (hasDmi) {
        summaryOut += " [DMI config OK: product='" + prod + "']";
    } else {
        summaryOut += " [DMI config missing: create " + cfgPath + " with hw_product & hw_serial]";
    }
    return true;
}

bool NTIDValidity00abSensor::loadDmiConfig(const NTIDSensorInitOptions &options,
                                           std::string &productOut,
                                           std::string &serialOut,
                                           std::string &configPathOut) {
    configPathOut = options.driverOption("config_path");
    if (configPathOut.empty())
        configPathOut = kDefaultConfigPath;

    productOut = options.driverOption("hw_product");
    serialOut = options.driverOption("hw_serial");

    if (productOut.empty() || serialOut.empty()) {
        std::ifstream f(configPathOut);
        if (f.is_open()) {
            std::string line;
            while (std::getline(f, line)) {
                size_t hashPos = line.find('#');
                if (hashPos != std::string::npos)
                    line = line.substr(0, hashPos);
                size_t eqPos = line.find('=');
                if (eqPos == std::string::npos)
                    continue;
                std::string key = trimWhitespace(line.substr(0, eqPos));
                std::string val = trimWhitespace(line.substr(eqPos + 1));
                if (key == "hw_product" && productOut.empty())
                    productOut = val;
                else if (key == "hw_serial" && serialOut.empty())
                    serialOut = val;
            }
        }
    }

    return !productOut.empty() && !serialOut.empty();
}

std::vector<uint8_t> NTIDValidity00abSensor::encodeTemplateBlob(const TemplateMeta &meta) {
    std::vector<uint8_t> blob;
    blob.reserve(24);
    blob.insert(blob.end(), kTemplateMagic, kTemplateMagic + 8);
    appendLE16(blob, meta.userDbId);
    appendLE16(blob, meta.fingerDbId);
    appendLE16(blob, meta.subtype);
    appendLE16(blob, 0);
    appendLE32(blob, meta.uid);
    appendLE32(blob, 0);
    return blob;
}

bool NTIDValidity00abSensor::decodeTemplateBlob(const std::vector<uint8_t> &blob, TemplateMeta &metaOut) {
    if (blob.size() < 20 || memcmp(blob.data(), kTemplateMagic, 8) != 0)
        return false;
    metaOut.userDbId = readLE16(blob.data() + 8);
    metaOut.fingerDbId = readLE16(blob.data() + 10);
    metaOut.subtype = readLE16(blob.data() + 12);
    metaOut.uid = readLE32(blob.data() + 16);
    return true;
}

bool NTIDValidity00abSensor::openHardwareSession(std::string *errorOut) {
    std::lock_guard<std::mutex> lock(hwMutex_);
    tls_.reset();
    usb_.close();

    uint16_t vid = initOptions_.matchedVendorID;
    uint16_t pid = initOptions_.matchedProductID;
    if (vid == 0 || pid == 0) {
        if (!findMatchingUSBDevice(vid, pid)) {
            if (errorOut)
                *errorOut = "Validity 138a:00ab / 06cb:00b7 USB device not found";
            return false;
        }
    }
    activeVendorID_ = vid;
    activeProductID_ = pid;

    // Reset device first to recover from any wedged state after reboot/sleep (0xd51 quirk).
    if (!usb_.openWithEndpoints(vid,
                                pid,
                                validity00ab::kInterfaceNumber,
                                validity00ab::kEpBulkOut,
                                validity00ab::kEpBulkIn,
                                validity00ab::kEpBulkInCalib,
                                validity00ab::kEpInterruptIn,
                                true,
                                errorOut)) {
        return false;
    }

    proto_ = std::make_unique<validity00ab::ValidityProto>(
        usb_, tls_, cancelRequested_, [this](const std::string &m) { log(m); });

    if (!proto_->sendInit(errorOut)) {
        usb_.close();
        proto_.reset();
        return false;
    }

    std::vector<uint8_t> tlsFlash;
    if (!proto_->readTlsFlash(tlsFlash, errorOut)) {
        usb_.close();
        proto_.reset();
        return false;
    }

    tls_.setHwKey(hwProduct_, hwSerial_);
    if (!tls_.parseTlsFlash(tlsFlash, errorOut)) {
        usb_.close();
        proto_.reset();
        return false;
    }

    if (!tls_.open(usb_, errorOut)) {
        usb_.close();
        proto_.reset();
        return false;
    }

    if (!proto_->openSensor(calibFilePath_, errorOut)) {
        (void)proto_->reboot(nullptr);
        usb_.close();
        proto_.reset();
        return false;
    }

    const auto &di = proto_->deviceInfo();
    const auto &ri = proto_->romInfo();
    char serBuf[48];
    snprintf(serBuf, sizeof(serBuf), "VAL%04X%08X", di.realType, ri.build);
    serialStr_ = serBuf;

    char sumBuf[256];
    snprintf(sumBuf, sizeof(sumBuf),
             "%s (real=0x%04x profile=0x%04x ROM %u.%u build %u) TLS+MoC ready",
             di.name.c_str(), di.realType, di.type, ri.major, ri.minor, ri.build);
    statusSummary_ = sumBuf;
    log("validity00ab: " + statusSummary_);
    return true;
}

void NTIDValidity00abSensor::closeHardwareSession(bool sendReboot) {
    std::lock_guard<std::mutex> lock(hwMutex_);
    if (proto_ && usb_.isOpen() && sendReboot) {
        (void)proto_->reboot(nullptr);
    }
    proto_.reset();
    tls_.reset();
    usb_.close();
}

bool NTIDValidity00abSensor::open(const NTIDSensorInitOptions &options,
                                  const NTIDSensorCallbacks &callbacks,
                                  std::string *errorOut) {
    close();

    initOptions_ = options;
    callbacks_ = callbacks;

    std::string configPath;
    if (!loadDmiConfig(options, hwProduct_, hwSerial_, configPath)) {
        if (errorOut) {
            *errorOut = "Missing real host DMI product/serial for Validity TLS key derivation. "
                        "Create " + configPath + " containing:\n"
                        "  hw_product=<Windows SystemProductName>\n"
                        "  hw_serial=<Windows SystemSerialNumber>\n"
                        "or pass --opt hw_product=... --opt hw_serial=...";
        }
        return false;
    }

    calibFilePath_ = options.driverOption("calib_path");
    if (calibFilePath_.empty())
        calibFilePath_ = kDefaultCalibPath;

    cancelRequested_.store(false);
    if (!openHardwareSession(errorOut))
        return false;

    stopWorker_.store(false);
    sleeping_.store(false);
    opened_.store(true);
    workerThread_ = std::thread(&NTIDValidity00abSensor::workerMain, this);
    return true;
}

void NTIDValidity00abSensor::close() {
    if (workerThread_.joinable()) {
        {
            std::lock_guard<std::mutex> lk(opMutex_);
            stopWorker_.store(true);
            cancelRequested_.store(true);
            opMode_ = OpMode::Idle;
            activeOpId_ = 0;
        }
        opCv_.notify_all();
        workerThread_.join();
    }
    closeHardwareSession(true);
    opened_.store(false);
}

bool NTIDValidity00abSensor::isOpen() const { return opened_.load(); }

std::string NTIDValidity00abSensor::serialNumber() const {
    return serialStr_.empty() ? std::string("VAL00AB0000000000001") : serialStr_;
}

std::string NTIDValidity00abSensor::statusSummary() const { return statusSummary_; }

bool NTIDValidity00abSensor::startEnroll(uint64_t opId,
                                         uint32_t uid,
                                         const uint8_t identityUUID[16],
                                         std::string *errorOut) {
    (void)identityUUID;
    if (!opened_.load()) {
        if (errorOut)
            *errorOut = "Sensor is not open";
        return false;
    }
    {
        std::lock_guard<std::mutex> lk(opMutex_);
        cancelRequested_.store(true);
        opMode_ = OpMode::Enroll;
        activeOpId_ = opId;
        enrollUid_ = uid;
    }
    opCv_.notify_all();
    return true;
}

bool NTIDValidity00abSensor::continueEnroll(uint64_t opId, std::string *errorOut) {
    (void)opId;
    if (!opened_.load()) {
        if (errorOut)
            *errorOut = "Sensor is not open";
        return false;
    }
    // Validity enrollment stays continuously armed across touches until completion or cancel.
    return true;
}

bool NTIDValidity00abSensor::startMatch(uint64_t opId,
                                        const std::vector<NTIDIdentityBlob> &gallery,
                                        bool extendEnroll,
                                        bool allowAdaptiveUpdate,
                                        std::string *errorOut) {
    (void)allowAdaptiveUpdate;
    if (!opened_.load()) {
        if (errorOut)
            *errorOut = "Sensor is not open";
        return false;
    }
    {
        std::lock_guard<std::mutex> lk(opMutex_);
        cancelRequested_.store(true);
        opMode_ = OpMode::Match;
        activeOpId_ = opId;
        matchGallery_ = gallery;
        matchExtendEnroll_ = extendEnroll;
    }
    opCv_.notify_all();
    return true;
}

bool NTIDValidity00abSensor::startPresenceDetect(uint64_t opId, std::string *errorOut) {
    if (!opened_.load()) {
        if (errorOut)
            *errorOut = "Sensor is not open";
        return false;
    }
    {
        std::lock_guard<std::mutex> lk(opMutex_);
        cancelRequested_.store(true);
        opMode_ = OpMode::PresenceDetect;
        activeOpId_ = opId;
    }
    opCv_.notify_all();
    return true;
}

void NTIDValidity00abSensor::cancelOperation(uint64_t opId) {
    std::lock_guard<std::mutex> lk(opMutex_);
    if (opId == 0 || activeOpId_ == opId) {
        cancelRequested_.store(true);
        opMode_ = OpMode::Idle;
        activeOpId_ = 0;
        opCv_.notify_all();
    }
}

void NTIDValidity00abSensor::onIdentityRemoved(uint32_t uid,
                                               const uint8_t uuid[16],
                                               const std::vector<uint8_t> &templateBlob) {
    (void)uid;
    (void)uuid;
    TemplateMeta meta {};
    if (!decodeTemplateBlob(templateBlob, meta) || meta.fingerDbId == 0)
        return;

    cancelOperation(0);
    std::lock_guard<std::mutex> lock(hwMutex_);
    if (!proto_ || !usb_.isOpen())
        return;
    std::string err;
    if (proto_->delRecord(meta.fingerDbId, &err))
        log("validity00ab: deleted on-chip finger record " + std::to_string(meta.fingerDbId));
    else
        log("validity00ab: failed to delete on-chip finger record " + std::to_string(meta.fingerDbId) + ": " + err);
}

void NTIDValidity00abSensor::onAllIdentitiesCleared() {
    cancelOperation(0);
    std::lock_guard<std::mutex> lock(hwMutex_);
    if (!proto_ || !usb_.isOpen())
        return;

    validity00ab::UserStorage stg;
    bool found = false;
    if (!proto_->getUserStorage("StgWindsor", stg, found, nullptr) || !found)
        return;

    // Delete ONLY records belonging to NativeTouchID macOS SIDs so Windows Hello templates stay intact.
    for (uint16_t userDbId : stg.userDbids) {
        validity00ab::UserRecord usr;
        if (!proto_->getUser(userDbId, usr, nullptr))
            continue;
        if (!validity00ab::ValidityProto::isMacOsIdentityBytes(usr.identityBytes))
            continue;
        for (const auto &f : usr.fingers) {
            (void)proto_->delRecord(f.dbid, nullptr);
        }
        log("validity00ab: cleared " + std::to_string(usr.fingers.size()) +
            " macOS finger record(s) for on-chip user " + std::to_string(userDbId));
    }
}

void NTIDValidity00abSensor::prepareForSleep() {
    log("validity00ab: preparing for sleep");
    sleeping_.store(true);
    cancelOperation(0);
    closeHardwareSession(true);
}

void NTIDValidity00abSensor::handleWake() {
    if (!sleeping_.exchange(false))
        return;
    log("validity00ab: waking sensor after sleep");
    // Give macOS USB stack a brief moment to re-enumerate the internal USB port.
    usleep(500000U);
    std::string err;
    if (!openHardwareSession(&err))
        log("validity00ab: wake re-init failed: " + err);
}

void NTIDValidity00abSensor::workerMain() {
    while (!stopWorker_.load()) {
        OpMode mode = OpMode::Idle;
        uint64_t opId = 0;
        uint32_t enrollUid = 0;
        std::vector<NTIDIdentityBlob> gallery;
        bool extendEnroll = false;

        {
            std::unique_lock<std::mutex> lk(opMutex_);
            opCv_.wait(lk, [this]() { return stopWorker_.load() || opMode_ != OpMode::Idle; });
            if (stopWorker_.load())
                break;
            mode = opMode_;
            opId = activeOpId_;
            enrollUid = enrollUid_;
            gallery = matchGallery_;
            extendEnroll = matchExtendEnroll_;
            cancelRequested_.store(false);
        }

        if (sleeping_.load()) {
            usleep(100000U);
            continue;
        }

        if (mode == OpMode::Enroll)
            runEnrollLoop(opId, enrollUid);
        else if (mode == OpMode::Match)
            runMatchLoop(opId, gallery, extendEnroll);
        else if (mode == OpMode::PresenceDetect)
            runPresenceLoop(opId);
    }
}

void NTIDValidity00abSensor::runEnrollLoop(uint64_t opId, uint32_t uid) {
    std::lock_guard<std::mutex> hwLock(hwMutex_);
    if (!proto_ || !usb_.isOpen()) {
        if (callbacks_.onEnrollFailed)
            callbacks_.onEnrollFailed(opId, "Validity sensor is not open");
        std::lock_guard<std::mutex> lk(opMutex_);
        if (activeOpId_ == opId)
            opMode_ = OpMode::Idle;
        return;
    }

    // Choose an unused Validity finger subtype (0xF5..0xFE) for this macOS UID.
    const std::vector<uint8_t> macId = validity00ab::ValidityProto::makeMacOsIdentityBytes(uid);
    uint16_t subtype = 0xF5U;
    {
        validity00ab::UserRecord existing;
        bool found = false;
        if (proto_->lookupUser(macId, existing, found, nullptr) && found) {
            std::set<uint16_t> used;
            for (const auto &f : existing.fingers)
                used.insert(f.subtype);
            for (uint16_t cand = 0xF5U; cand <= 0xFEU; cand++) {
                if (used.find(cand) == used.end()) {
                    subtype = cand;
                    break;
                }
            }
        }
    }

    std::string err;
    if (!proto_->createEnrollment(&err)) {
        if (callbacks_.onEnrollFailed)
            callbacks_.onEnrollFailed(opId, "createEnrollment failed: " + err);
        std::lock_guard<std::mutex> lk(opMutex_);
        if (activeOpId_ == opId)
            opMode_ = OpMode::Idle;
        return;
    }

    uint32_t enrollKey = 0;
    uint32_t completedSamples = 0;
    const uint32_t targetSamples = staticDescriptor().enrollSamples;
    std::vector<uint8_t> templateData;
    std::vector<uint8_t> finalTid;
    bool completed = false;

    while (!cancelRequested_.load() && !stopWorker_.load()) {
        (void)proto_->glowStartScan(nullptr);

        auto cap = proto_->capture(validity00ab::CaptureMode::Enroll, [this]() {
            if (callbacks_.onFingerDown)
                callbacks_.onFingerDown();
        });

        if (cap.cancelled) {
            (void)proto_->glowEndScan(nullptr);
            (void)proto_->enrollmentUpdateEnd(nullptr);
            break;
        }
        if (cap.noFinger) {
            (void)proto_->glowEndScan(nullptr);
            continue;
        }
        if (!cap.ok) {
            (void)proto_->glowEndScan(nullptr);
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            if (callbacks_.onCaptureFeedback)
                callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::PoorQuality);
            (void)proto_->enrollmentUpdateEnd(nullptr);
            usleep(150000U);
            continue;
        }

        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();

        std::string stepErr;
        if (!proto_->enrollmentUpdateStart(enrollKey, &stepErr)) {
            (void)proto_->glowEndScan(nullptr);
            (void)proto_->enrollmentUpdateEnd(nullptr);
            log("validity00ab: enrollmentUpdateStart failed: " + stepErr);
            if (callbacks_.onCaptureFeedback)
                callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::PoorQuality);
            usleep(150000U);
            continue;
        }

        auto step = proto_->appendNewImage(templateData);
        (void)proto_->enrollmentUpdateEnd(nullptr);

        if (step.cancelled) {
            (void)proto_->glowEndScan(nullptr);
            break;
        }
        if (!step.ok) {
            (void)proto_->glowEndScan(nullptr);
            log("validity00ab: appendNewImage failed: " + step.error);
            if (callbacks_.onCaptureFeedback)
                callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::PoorQuality);
            usleep(150000U);
            continue;
        }

        if (!step.templateData.empty())
            templateData = std::move(step.templateData);

        completedSamples++;
        uint32_t reportedTotal = std::max(targetSamples, completedSamples + (step.completed ? 0U : 1U));
        if (callbacks_.onEnrollProgress)
            callbacks_.onEnrollProgress(opId, completedSamples, reportedTotal);

        if (step.completed) {
            finalTid = std::move(step.tid);
            completed = true;
            break;
        }
    }

    if (completed) {
        (void)proto_->enrollmentUpdateEnd(nullptr); // required twice by Validity firmware
        uint16_t userDbId = 0, fingerDbId = 0;
        if (proto_->commitEnrolledFinger(macId, subtype, templateData, finalTid, userDbId, fingerDbId, &err)) {
            TemplateMeta meta {};
            meta.userDbId = userDbId;
            meta.fingerDbId = fingerDbId;
            meta.subtype = subtype;
            meta.uid = uid;
            std::vector<uint8_t> blob = encodeTemplateBlob(meta);
            log("validity00ab: enrolled on-chip finger (user=" + std::to_string(userDbId) +
                ", finger=" + std::to_string(fingerDbId) + ", subtype=0x" +
                std::to_string(subtype) + ")");
            if (callbacks_.onEnrollCompleted)
                callbacks_.onEnrollCompleted(opId, blob);
        } else {
            if (callbacks_.onEnrollFailed)
                callbacks_.onEnrollFailed(opId, "commitEnrolledFinger failed: " + err);
        }
    }

    std::lock_guard<std::mutex> lk(opMutex_);
    if (activeOpId_ == opId)
        opMode_ = OpMode::Idle;
}

void NTIDValidity00abSensor::runMatchLoop(uint64_t opId,
                                          const std::vector<NTIDIdentityBlob> &gallery,
                                          bool extendEnroll) {
    std::lock_guard<std::mutex> hwLock(hwMutex_);
    if (!proto_ || !usb_.isOpen()) {
        std::lock_guard<std::mutex> lk(opMutex_);
        if (activeOpId_ == opId)
            opMode_ = OpMode::Idle;
        return;
    }

    while (!cancelRequested_.load() && !stopWorker_.load()) {
        (void)proto_->glowStartScan(nullptr);

        auto cap = proto_->capture(validity00ab::CaptureMode::Identify, [this]() {
            if (callbacks_.onFingerDown)
                callbacks_.onFingerDown();
        });

        if (cap.cancelled) {
            (void)proto_->glowEndScan(nullptr);
            break;
        }
        if (cap.noFinger) {
            (void)proto_->glowEndScan(nullptr);
            continue;
        }
        if (!cap.ok) {
            (void)proto_->glowEndScan(nullptr);
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            if (callbacks_.onCaptureFeedback)
                callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::PoorQuality);
            usleep(150000U);
            continue;
        }

        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();

        auto m = proto_->matchFinger();
        (void)proto_->glowEndScan(nullptr);

        if (m.cancelled)
            break;

        if (m.matched) {
            const NTIDIdentityBlob *matchedEntry = nullptr;
            for (const auto &entry : gallery) {
                TemplateMeta meta {};
                if (decodeTemplateBlob(entry.data, meta) &&
                    meta.userDbId == m.userId && meta.subtype == m.subtype) {
                    matchedEntry = &entry;
                    break;
                }
            }

            if (matchedEntry) {
                if (callbacks_.onMatchResult)
                    callbacks_.onMatchResult(opId, matchedEntry->uid, matchedEntry->uuid, nullptr);
                if (!extendEnroll) {
                    std::lock_guard<std::mutex> lk(opMutex_);
                    if (activeOpId_ == opId)
                        opMode_ = OpMode::Idle;
                    break;
                }
                usleep(300000U);
                continue;
            }
            // Matched a non-macOS (e.g. Windows Hello) template — report no-match to macOS.
            if (callbacks_.onNoMatch)
                callbacks_.onNoMatch(opId);
            usleep(250000U);
            continue;
        }

        if (m.noMatch) {
            if (callbacks_.onNoMatch)
                callbacks_.onNoMatch(opId);
            usleep(250000U);
            continue;
        }

        log("validity00ab: match error: " + m.error);
        usleep(250000U);
    }
}

void NTIDValidity00abSensor::runPresenceLoop(uint64_t opId) {
    (void)opId;
    std::lock_guard<std::mutex> hwLock(hwMutex_);
    if (!proto_ || !usb_.isOpen())
        return;

    while (!cancelRequested_.load() && !stopWorker_.load()) {
        (void)proto_->glowStartScan(nullptr);
        auto cap = proto_->capture(validity00ab::CaptureMode::Identify, [this]() {
            if (callbacks_.onFingerDown)
                callbacks_.onFingerDown();
        });
        (void)proto_->glowEndScan(nullptr);

        if (cap.cancelled)
            break;
        if (cap.noFinger)
            continue;
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
        usleep(200000U);
    }
}
