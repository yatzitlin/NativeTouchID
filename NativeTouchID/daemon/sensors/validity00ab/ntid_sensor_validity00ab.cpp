//
// ntid_sensor_validity00ab.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_sensor_validity00ab.hpp"

#include <chrono>
#include <cstdlib>
#include <fstream>
#include <set>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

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

bool openValidityUsbWithRetry(NTIDUSBDevice &usb,
                              uint16_t &vidOut,
                              uint16_t &pidOut,
                              int maxAttempts,
                              useconds_t delayUs,
                              std::string *errorOut) {
    std::string lastErr;
    for (int attempt = 0; attempt < maxAttempts; attempt++) {
        uint16_t vid = 0, pid = 0;
        if (findMatchingUSBDevice(vid, pid)) {
            if (usb.openWithEndpoints(vid,
                                      pid,
                                      validity00ab::kInterfaceNumber,
                                      validity00ab::kEpBulkOut,
                                      validity00ab::kEpBulkIn,
                                      validity00ab::kEpBulkInCalib,
                                      validity00ab::kEpInterruptIn,
                                      true,
                                      &lastErr)) {
                vidOut = vid;
                pidOut = pid;
                return true;
            }
        } else {
            lastErr = "Validity 138a:00ab / 06cb:00b7 USB device not found";
        }
        if (attempt + 1 < maxAttempts)
            usleep(delayUs);
    }
    if (errorOut)
        *errorOut = lastErr;
    return false;
}

std::string formatFlashInfo(const validity00ab::FlashInfo &info) {
    char hdr[192];
    snprintf(hdr, sizeof(hdr),
             "flash_ic=%s size=%u sector_size=0x%x erase_cmd=0x%02x jedec=0x%04x:0x%04x partitions=%zu\n",
             info.icName.c_str(), info.size, info.sectorSize, info.sectorEraseCmd,
             info.jid0, info.jid1, info.partitions.size());
    std::string out = hdr;
    for (const auto &p : info.partitions) {
        char buf[128];
        snprintf(buf, sizeof(buf), "  part=%u type=%u access=%u offset=0x%08x size=0x%08x\n",
                 p.id, p.type, p.accessLvl, p.offset, p.size);
        out += buf;
    }
    return out;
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
                                           std::string &configPathOut,
                                           bool *allowWinHelloMatchOut,
                                           bool *autoPruneStaleDbOut) {
    configPathOut = options.driverOption("config_path");
    if (configPathOut.empty())
        configPathOut = kDefaultConfigPath;

    productOut = options.driverOption("hw_product");
    serialOut = options.driverOption("hw_serial");
    std::string allowWinOpt = options.driverOption("allow_windows_hello_match");
    std::string autoPruneOpt = options.driverOption("auto_prune_stale_db");

    if (productOut.empty() || serialOut.empty() ||
        (allowWinHelloMatchOut && allowWinOpt.empty()) ||
        (autoPruneStaleDbOut && autoPruneOpt.empty())) {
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
                else if (key == "allow_windows_hello_match" && allowWinOpt.empty())
                    allowWinOpt = val;
                else if (key == "auto_prune_stale_db" && autoPruneOpt.empty())
                    autoPruneOpt = val;
            }
        }
    }

    if (allowWinHelloMatchOut) {
        if (allowWinOpt == "1" || allowWinOpt == "true" || allowWinOpt == "yes" || allowWinOpt == "on")
            *allowWinHelloMatchOut = true;
        else
            *allowWinHelloMatchOut = false;
    }

    if (autoPruneStaleDbOut) {
        if (autoPruneOpt == "0" || autoPruneOpt == "false" || autoPruneOpt == "no" || autoPruneOpt == "off")
            *autoPruneStaleDbOut = false;
        else
            *autoPruneStaleDbOut = true;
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
    return openHardwareSessionLocked(errorOut);
}

bool NTIDValidity00abSensor::ensureHardwareSessionLocked(int maxAttempts, uint32_t delayUs, std::string *errorOut) {
    if (proto_ && usb_.isOpen())
        return true;
    std::string lastErr;
    for (int attempt = 0; attempt < maxAttempts && !stopWorker_.load(); attempt++) {
        if (openHardwareSessionLocked(&lastErr))
            return true;
        if (attempt + 1 < maxAttempts && !stopWorker_.load())
            usleep(delayUs);
    }
    if (errorOut)
        *errorOut = lastErr;
    return false;
}

bool NTIDValidity00abSensor::openHardwareSessionLocked(std::string *errorOut) {
    tls_.reset();
    usb_.close();
    gallerySyncValid_ = false;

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
    // If sendInit hits a wedged bulk pipe (0xe0004051 timeout / 0xe000404f stall — e.g. after
    // an aborted sleep where USB power was never cut), force a real USBDeviceReEnumerate once.
    struct ClearSelfReEnumGuard {
        std::atomic<bool> &flag;
        ~ClearSelfReEnumGuard() { flag.store(false); }
    } reEnumGuard {selfReEnumerating_};

    for (int usbPass = 0; usbPass < 2; ++usbPass) {
        std::string openErr;
        if (!usb_.openWithEndpoints(vid,
                                    pid,
                                    validity00ab::kInterfaceNumber,
                                    validity00ab::kEpBulkOut,
                                    validity00ab::kEpBulkIn,
                                    validity00ab::kEpBulkInCalib,
                                    validity00ab::kEpInterruptIn,
                                    true,
                                    &openErr)) {
            if (errorOut)
                *errorOut = openErr;
            return false;
        }

        proto_ = std::make_unique<validity00ab::ValidityProto>(
            usb_, tls_, cancelRequested_, [this](const std::string &m) { log(m); });

        std::string initErr;
        if (proto_->sendInit(&initErr))
            break;

        const bool isWedgedPipe = (initErr.find("0xe0004051") != std::string::npos ||
                                   initErr.find("0xe000404f") != std::string::npos);
        if (usbPass == 0 && isWedgedPipe) {
            log("validity00ab: USB bulk pipe wedged (" + initErr + "), forcing USBDeviceReEnumerate");
            selfReEnumerating_.store(true);
            (void)usb_.reEnumerateDevice(nullptr);
            usb_.close();
            proto_.reset();
            usleep(800000U);
            continue;
        }

        if (errorOut)
            *errorOut = initErr;
        usb_.close();
        proto_.reset();
        return false;
    }

    const bool usedCachedFlash = !cachedTlsFlash_.empty();
    if (!usedCachedFlash) {
        if (!proto_->readTlsFlash(cachedTlsFlash_, errorOut)) {
            cachedTlsFlash_.clear();
            usb_.close();
            proto_.reset();
            return false;
        }
    }

    tls_.setHwKey(hwProduct_, hwSerial_);
    if (!tls_.parseTlsFlash(cachedTlsFlash_, errorOut)) {
        cachedTlsFlash_.clear();
        usb_.close();
        proto_.reset();
        return false;
    }

    if (!tls_.open(usb_, errorOut)) {
        if (usedCachedFlash)
            cachedTlsFlash_.clear();
        usb_.close();
        proto_.reset();
        return false;
    }

    const bool skipCleanSlate = cleanSlateVerified_;
    const bool skipEnsureStorage = (storageDbId_ != 0);
    if (!proto_->openSensor(calibFilePath_, errorOut, skipCleanSlate, skipEnsureStorage)) {
        cleanSlateVerified_ = false;
        (void)proto_->reboot(nullptr);
        usb_.close();
        proto_.reset();
        return false;
    }
    cleanSlateVerified_ = true;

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
    gallerySyncValid_ = false;
}

bool NTIDValidity00abSensor::waitInterruptibleMs(uint32_t ms) {
    std::unique_lock<std::mutex> lk(opMutex_);
    return !opCv_.wait_for(lk, std::chrono::milliseconds(ms), [this]() {
        return cancelRequested_.load() || stopWorker_.load() || sleeping_.load();
    });
}

bool NTIDValidity00abSensor::open(const NTIDSensorInitOptions &options,
                                  const NTIDSensorCallbacks &callbacks,
                                  std::string *errorOut) {
    close();

    initOptions_ = options;
    callbacks_ = callbacks;

    std::string configPath;
    allowWindowsHelloMatch_ = false;
    autoPruneStaleDb_ = true;
    gallerySyncValid_ = false;
    cleanSlateVerified_ = false;
    lastSyncedGallerySize_ = 0;
    cachedTlsFlash_.clear();
    staleDbCount_.store(0);
    if (!loadDmiConfig(options, hwProduct_, hwSerial_, configPath, &allowWindowsHelloMatch_, &autoPruneStaleDb_)) {
        if (errorOut) {
            *errorOut = "Missing real host DMI product/serial for Validity TLS key derivation. "
                        "Create " + configPath + " containing:\n"
                        "  hw_product=<Windows SystemProductName>\n"
                        "  hw_serial=<Windows SystemSerialNumber>\n"
                        "or pass --opt hw_product=... --opt hw_serial=...";
        }
        return false;
    }

    struct stat st {};
    if (stat(configPath.c_str(), &st) == 0) {
        if (st.st_uid != 0 || (st.st_mode & 0077) != 0) {
            log("validity00ab: WARNING " + configPath +
                " has loose permissions/ownership (recommend: sudo chown root:wheel " + configPath +
                " && sudo chmod 600 " + configPath + ")");
        }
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
    {
        std::lock_guard<std::mutex> lock(hwMutex_);
        cachedTlsFlash_.clear();
        cleanSlateVerified_ = false;
        lastSyncedGallerySize_ = 0;
    }
    opened_.store(false);
}

bool NTIDValidity00abSensor::isOpen() const { return opened_.load(); }

std::string NTIDValidity00abSensor::serialNumber() const {
    return serialStr_.empty() ? std::string("VAL00AB0000000000001") : serialStr_;
}

std::string NTIDValidity00abSensor::statusSummary() const {
    const uint32_t stale = staleDbCount_.load();
    if (stale == 0)
        return statusSummary_;
    return statusSummary_ + " [STALE_DB: " + std::to_string(stale) +
           " missing on chip; re-enroll or run 'sudo ntidctl clear']";
}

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
    gallerySyncValid_ = false;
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
    gallerySyncValid_ = false;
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
    if (selfReEnumerating_.load()) {
        log("validity00ab: ignoring detach/sleep callback during self USB re-enumeration");
        return;
    }
    log("validity00ab: preparing for sleep");
    // Preserve active opMode_/activeOpId_ so an already-armed lock-screen match
    // resumes automatically once handleWake() re-opens the USB + TLS session.
    {
        std::lock_guard<std::mutex> lk(opMutex_);
        sleeping_.store(true);
        cancelRequested_.store(true);
    }
    usb_.abortTransfers();
    opCv_.notify_all();
    closeHardwareSession(true);
}

void NTIDValidity00abSensor::handleWake() {
    {
        std::lock_guard<std::mutex> lock(hwMutex_);
        if (!sleeping_.load() && proto_ && usb_.isOpen()) {
            opCv_.notify_all();
            return;
        }
    }

    log("validity00ab: waking sensor after sleep");
    sleeping_.store(true);
    // Brief initial settle, then progressive backoff while waiting for internal USB re-enumeration.
    usleep(50000U);
    static constexpr uint32_t kWakeRetryDelaysUs[] = {
        50000U, 100000U, 100000U, 150000U, 150000U, 200000U, 200000U,
        250000U, 250000U, 300000U, 300000U, 300000U, 300000U, 300000U
    };
    constexpr int kMaxWakeAttempts = static_cast<int>(sizeof(kWakeRetryDelaysUs) / sizeof(kWakeRetryDelaysUs[0]));
    std::string err;
    bool ok = false;
    for (int attempt = 0; attempt < kMaxWakeAttempts && !stopWorker_.load(); attempt++) {
        if (openHardwareSession(&err)) {
            ok = true;
            break;
        }
        if (attempt + 1 < kMaxWakeAttempts && !stopWorker_.load())
            usleep(kWakeRetryDelaysUs[attempt]);
    }
    if (!ok)
        log("validity00ab: wake re-init failed after retries: " + err);

    {
        std::lock_guard<std::mutex> lk(opMutex_);
        sleeping_.store(false);
        if (opMode_ != OpMode::Idle)
            cancelRequested_.store(false);
    }
    opCv_.notify_all();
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
            opCv_.wait(lk, [this]() {
                return stopWorker_.load() || (!sleeping_.load() && opMode_ != OpMode::Idle);
            });
            if (stopWorker_.load())
                break;
            mode = opMode_;
            opId = activeOpId_;
            enrollUid = enrollUid_;
            gallery = matchGallery_;
            extendEnroll = matchExtendEnroll_;
            cancelRequested_.store(false);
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
    std::string initErr;
    if (!ensureHardwareSessionLocked(3, 300000U, &initErr)) {
        if (callbacks_.onEnrollFailed)
            callbacks_.onEnrollFailed(opId, initErr.empty() ? "Validity sensor is not open" : initErr);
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

    int consecutiveScanErrors = 0;
    while (!cancelRequested_.load() && !stopWorker_.load()) {
        (void)proto_->glowStartScan(nullptr);

        bool fingerDownSent = false;
        auto cap = proto_->capture(validity00ab::CaptureMode::Enroll, [this, &fingerDownSent]() {
            fingerDownSent = true;
            if (callbacks_.onFingerDown)
                callbacks_.onFingerDown();
        });

        if (cap.cancelled) {
            (void)proto_->glowEndScan(nullptr);
            (void)proto_->enrollmentUpdateEnd(nullptr);
            break;
        }
        if (cap.noFinger) {
            consecutiveScanErrors = 0;
            (void)proto_->glowEndScan(nullptr);
            continue;
        }
        if (!cap.ok) {
            (void)proto_->glowEndScan(nullptr);
            if (cap.scanError != 0) {
                consecutiveScanErrors++;
                if (consecutiveScanErrors <= 3 || (consecutiveScanErrors % 10) == 0) {
                    log("validity00ab: enroll capture scan error (#" + std::to_string(consecutiveScanErrors) +
                        "): " + cap.error);
                }
                if (fingerDownSent) {
                    if (callbacks_.onFingerUp)
                        callbacks_.onFingerUp();
                    if (consecutiveScanErrors == 1 && callbacks_.onCaptureFeedback)
                        callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::PoorQuality);
                }
                uint32_t backoffMs = (consecutiveScanErrors == 1) ? 200U :
                                     (consecutiveScanErrors == 2) ? 500U : 1000U;
                if (!waitInterruptibleMs(backoffMs))
                    break;
                continue;
            }
            consecutiveScanErrors = 0;
            if (fingerDownSent && callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            if (!waitInterruptibleMs(150U))
                break;
            continue;
        }

        consecutiveScanErrors = 0;
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();

        std::string stepErr;
        if (!proto_->enrollmentUpdateStart(enrollKey, &stepErr)) {
            (void)proto_->glowEndScan(nullptr);
            (void)proto_->enrollmentUpdateEnd(nullptr);
            log("validity00ab: enrollmentUpdateStart failed: " + stepErr);
            if (callbacks_.onCaptureFeedback)
                callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::PoorQuality);
            if (!waitInterruptibleMs(150U))
                break;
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
            if (!waitInterruptibleMs(150U))
                break;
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
            gallerySyncValid_ = false;
            TemplateMeta meta {};
            meta.userDbId = userDbId;
            meta.fingerDbId = fingerDbId;
            meta.subtype = subtype;
            meta.uid = uid;
            std::vector<uint8_t> blob = encodeTemplateBlob(meta);
            char enrollMsg[128];
            snprintf(enrollMsg, sizeof(enrollMsg),
                     "validity00ab: enrolled on-chip finger (user=%u, finger=%u, subtype=0x%02x)",
                     userDbId, fingerDbId, subtype);
            log(enrollMsg);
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

bool NTIDValidity00abSensor::collectLiveSlotsStrictLocked(
    uint16_t &storageDbIdOut,
    std::set<std::pair<uint16_t, uint16_t>> &liveSlotsOut,
    bool &storageMissingOut) {
    storageDbIdOut = 0;
    liveSlotsOut.clear();
    storageMissingOut = false;

    if (!proto_ || !usb_.isOpen())
        return false;

    validity00ab::UserStorage stg;
    bool found = false;
    if (!proto_->getUserStorage("StgWindsor", stg, found, nullptr))
        return false; // I/O or TLS error — abort strictly

    if (!found) {
        storageMissingOut = true;
        return true;
    }

    storageDbIdOut = stg.dbid;
    for (uint16_t userDbId : stg.userDbids) {
        validity00ab::UserRecord usr;
        if (!proto_->getUser(userDbId, usr, nullptr))
            return false; // Partial read — abort strictly so we never prune on transient error
        for (const auto &f : usr.fingers)
            liveSlotsOut.insert({userDbId, f.subtype});
    }
    return true;
}

void NTIDValidity00abSensor::checkGallerySyncLocked(std::vector<NTIDIdentityBlob> &gallery) {
    if (gallery.empty() || !proto_ || !usb_.isOpen()) {
        staleDbCount_.store(0);
        return;
    }

    uint16_t stgId1 = 0;
    std::set<std::pair<uint16_t, uint16_t>> liveSlots1;
    bool missingStg1 = false;
    if (!collectLiveSlotsStrictLocked(stgId1, liveSlots1, missingStg1))
        return;

    storageDbId_ = missingStg1 ? 0U : stgId1;

    std::vector<size_t> missingIdx1;
    for (size_t i = 0; i < gallery.size(); ++i) {
        TemplateMeta meta {};
        if (!decodeTemplateBlob(gallery[i].data, meta))
            continue;
        if (missingStg1 || liveSlots1.find({meta.userDbId, meta.subtype}) == liveSlots1.end())
            missingIdx1.push_back(i);
    }

    if (missingIdx1.empty()) {
        staleDbCount_.store(0);
        gallerySyncValid_ = true;
        lastSyncedGallerySize_ = gallery.size();
        return;
    }

    // Strict 2-pass confirmation before pruning any stale identity.
    if (autoPruneStaleDb_ && callbacks_.onStaleIdentity) {
        if (!waitInterruptibleMs(150U))
            return;
        uint16_t stgId2 = 0;
        std::set<std::pair<uint16_t, uint16_t>> liveSlots2;
        bool missingStg2 = false;
        if (collectLiveSlotsStrictLocked(stgId2, liveSlots2, missingStg2)) {
            storageDbId_ = missingStg2 ? 0U : stgId2;
            std::set<size_t> confirmedStale;
            for (size_t idx : missingIdx1) {
                TemplateMeta meta {};
                if (!decodeTemplateBlob(gallery[idx].data, meta))
                    continue;
                if (missingStg2 || liveSlots2.find({meta.userDbId, meta.subtype}) == liveSlots2.end())
                    confirmedStale.insert(idx);
            }

            if (!confirmedStale.empty()) {
                std::vector<NTIDIdentityBlob> remaining;
                remaining.reserve(gallery.size() - confirmedStale.size());
                for (size_t i = 0; i < gallery.size(); ++i) {
                    if (confirmedStale.count(i) > 0) {
                        callbacks_.onStaleIdentity(gallery[i].uid, gallery[i].uuid);
                    } else {
                        remaining.push_back(gallery[i]);
                    }
                }
                log("validity00ab: auto-pruned " + std::to_string(confirmedStale.size()) +
                    " stale macOS finger(s) confirmed missing from on-chip DB across 2 strict passes");
                gallery = std::move(remaining);
                staleDbCount_.store(0);
                gallerySyncValid_ = true;
                lastSyncedGallerySize_ = gallery.size();
                return;
            }
        }
    }

    staleDbCount_.store(static_cast<uint32_t>(missingIdx1.size()));
    log("validity00ab: WARNING " + std::to_string(missingIdx1.size()) + " of " +
        std::to_string(gallery.size()) +
        " macOS enrolled finger(s) missing from on-chip DB (chip DB may have been reset from Windows); "
        "re-enroll in System Settings or run 'sudo ntidctl clear'");
}

void NTIDValidity00abSensor::runMatchLoop(uint64_t opId,
                                          const std::vector<NTIDIdentityBlob> &gallery,
                                          bool extendEnroll) {
    std::lock_guard<std::mutex> hwLock(hwMutex_);
    std::string initErr;
    if (!ensureHardwareSessionLocked(5, 300000U, &initErr)) {
        log("validity00ab: match lazy re-init failed: " + initErr);
        std::lock_guard<std::mutex> lk(opMutex_);
        if (!sleeping_.load() && activeOpId_ == opId)
            opMode_ = OpMode::Idle;
        return;
    }

    std::vector<NTIDIdentityBlob> activeGallery = gallery;
    if (!gallerySyncValid_ || storageDbId_ == 0 || activeGallery.size() != lastSyncedGallerySize_) {
        checkGallerySyncLocked(activeGallery);
    }
    if (activeGallery.empty()) {
        std::lock_guard<std::mutex> lk(opMutex_);
        if (activeOpId_ == opId)
            opMode_ = OpMode::Idle;
        return;
    }

    // Collect distinct on-chip macOS userDbIds so 0x5E matching stays strictly scoped to macOS users
    // even on multi-account macOS systems (Windows Hello users are never matched unless explicitly enabled).
    bool singleMacUid = !activeGallery.empty();
    const uint32_t galleryUid = activeGallery.front().uid;
    std::vector<uint16_t> scopedUserIds;
    bool allHaveChipUser = true;
    for (size_t i = 0; i < activeGallery.size(); i++) {
        if (activeGallery[i].uid != galleryUid)
            singleMacUid = false;
        TemplateMeta meta {};
        if (!decodeTemplateBlob(activeGallery[i].data, meta) || meta.userDbId == 0) {
            allHaveChipUser = false;
        } else {
            bool seen = false;
            for (uint16_t u : scopedUserIds) {
                if (u == meta.userDbId) {
                    seen = true;
                    break;
                }
            }
            if (!seen)
                scopedUserIds.push_back(meta.userDbId);
        }
    }

    const uint16_t matchStorageId = storageDbId_;
    const bool useScopedUsers = (!allowWindowsHelloMatch_ && allHaveChipUser &&
                                 matchStorageId != 0 && !scopedUserIds.empty());
    if (useScopedUsers) {
        std::string uidsStr;
        for (size_t i = 0; i < scopedUserIds.size(); ++i) {
            if (i > 0)
                uidsStr += ",";
            uidsStr += std::to_string(scopedUserIds[i]);
        }
        log("validity00ab: scoped on-chip match active (storage=" + std::to_string(matchStorageId) +
            " user=" + uidsStr + ")");
    }

    int consecutiveErrors = 0;
    int consecutiveScanErrors = 0;
    while (!cancelRequested_.load() && !stopWorker_.load()) {
        (void)proto_->glowStartScan(nullptr);

        bool fingerDownSent = false;
        auto cap = proto_->capture(validity00ab::CaptureMode::Identify, [this, &fingerDownSent]() {
            fingerDownSent = true;
            if (callbacks_.onFingerDown)
                callbacks_.onFingerDown();
        });

        if (cap.cancelled) {
            (void)proto_->glowEndScan(nullptr);
            break;
        }
        if (cap.noFinger) {
            consecutiveErrors = 0;
            consecutiveScanErrors = 0;
            (void)proto_->glowEndScan(nullptr);
            continue;
        }
        if (!cap.ok) {
            (void)proto_->glowEndScan(nullptr);
            if (sleeping_.load() || cancelRequested_.load() || stopWorker_.load())
                break;
            if (cap.scanError != 0) {
                consecutiveScanErrors++;
                if (consecutiveScanErrors <= 3 || (consecutiveScanErrors % 10) == 0) {
                    log("validity00ab: capture scan error (#" + std::to_string(consecutiveScanErrors) +
                        "): " + cap.error);
                }
                // Only emit FingerUp/PoorQuality if FingerDown was actually sent (0x02) and only
                // on the first error; ghost 0x03 events with non-zero scanError on 0xd51/0x0070
                // must stay silent so they cannot spam BiometricKit or wake the display.
                if (fingerDownSent) {
                    if (callbacks_.onFingerUp)
                        callbacks_.onFingerUp();
                    if (consecutiveScanErrors == 1 && callbacks_.onCaptureFeedback)
                        callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::PoorQuality);
                }
                uint32_t backoffMs = (consecutiveScanErrors == 1) ? 200U :
                                     (consecutiveScanErrors == 2) ? 500U : 1000U;
                if (!waitInterruptibleMs(backoffMs))
                    break;
                continue;
            }
            consecutiveScanErrors = 0;
            log("validity00ab: capture I/O error: " + cap.error);
            if (fingerDownSent && callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            consecutiveErrors++;
            if (consecutiveErrors >= 2) {
                std::string reopenErr;
                log("validity00ab: consecutive capture I/O errors (" + std::to_string(consecutiveErrors) +
                    "), re-opening hardware session");
                if (openHardwareSessionLocked(&reopenErr)) {
                    consecutiveErrors = 0;
                } else {
                    log("validity00ab: self-heal reopen failed: " + reopenErr);
                    if (consecutiveErrors >= 4)
                        break;
                }
            }
            if (!waitInterruptibleMs(150U))
                break;
            continue;
        }

        consecutiveScanErrors = 0;
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();

        validity00ab::MatchResult m {};
        if (useScopedUsers) {
            for (uint16_t targetUserDbId : scopedUserIds) {
                m = proto_->matchFinger(matchStorageId, targetUserDbId);
                if (m.matched || m.cancelled || (!m.noMatch && !m.error.empty()))
                    break;
            }
        } else {
            m = proto_->matchFinger(matchStorageId, 0U);
        }
        (void)proto_->glowEndScan(nullptr);

        if (m.cancelled)
            break;

        if (m.matched) {
            consecutiveErrors = 0;
            const NTIDIdentityBlob *matchedEntry = nullptr;
            for (const auto &entry : activeGallery) {
                TemplateMeta meta {};
                if (decodeTemplateBlob(entry.data, meta) &&
                    meta.userDbId == m.userId && meta.subtype == m.subtype) {
                    matchedEntry = &entry;
                    break;
                }
            }

            if (matchedEntry) {
                char msg[128];
                snprintf(msg, sizeof(msg),
                         "validity00ab: matched macOS on-chip user=%u subtype=0x%02x (uid=%u)",
                         m.userId, m.subtype, matchedEntry->uid);
                log(msg);
            } else {
                // On dual-boot Windows Hello + macOS systems, enrolling the same finger in both OSes
                // causes the on-chip 0x5E matcher to often hit the earlier Windows Hello slot first.
                // Inspect the matched user record: keep strict isolation against other macOS UIDs,
                // while allowing a verified Windows Hello on-chip match on single-UID macOS galleries
                // unless allow_windows_hello_match=0 is set in validity00ab.conf.
                validity00ab::UserRecord chipUser;
                bool gotUser = proto_->getUser(static_cast<uint16_t>(m.userId), chipUser, nullptr);
                bool isOtherMacUser = gotUser && validity00ab::ValidityProto::isMacOsIdentityBytes(chipUser.identityBytes);
                if (!isOtherMacUser && allowWindowsHelloMatch_ && singleMacUid && !activeGallery.empty()) {
                    matchedEntry = &activeGallery.front();
                    char msg[160];
                    snprintf(msg, sizeof(msg),
                             "validity00ab: matched Windows Hello on-chip user=%u subtype=0x%02x -> mapped to macOS uid=%u",
                             m.userId, m.subtype, matchedEntry->uid);
                    log(msg);
                } else {
                    char msg[160];
                    snprintf(msg, sizeof(msg),
                             "validity00ab: rejected on-chip match user=%u subtype=0x%02x (otherMac=%d allowWin=%d singleUid=%d)",
                             m.userId, m.subtype, isOtherMacUser ? 1 : 0, allowWindowsHelloMatch_ ? 1 : 0,
                             singleMacUid ? 1 : 0);
                    log(msg);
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
                if (!waitInterruptibleMs(300U))
                    break;
                continue;
            }

            if (callbacks_.onNoMatch)
                callbacks_.onNoMatch(opId);
            if (!waitInterruptibleMs(250U))
                break;
            continue;
        }

        if (m.noMatch) {
            consecutiveErrors = 0;
            log("validity00ab: match returned no-match");
            if (callbacks_.onNoMatch)
                callbacks_.onNoMatch(opId);
            if (!waitInterruptibleMs(250U))
                break;
            continue;
        }

        log("validity00ab: match error: " + m.error);
        consecutiveErrors++;
        if (consecutiveErrors >= 2) {
            std::string reopenErr;
            log("validity00ab: consecutive match/TLS errors (" + std::to_string(consecutiveErrors) +
                "), re-opening hardware session");
            if (openHardwareSessionLocked(&reopenErr)) {
                consecutiveErrors = 0;
            } else {
                log("validity00ab: self-heal reopen failed: " + reopenErr);
                if (consecutiveErrors >= 4)
                    break;
            }
        }
        if (!waitInterruptibleMs(250U))
            break;
    }
}

void NTIDValidity00abSensor::runPresenceLoop(uint64_t opId) {
    (void)opId;
    std::lock_guard<std::mutex> hwLock(hwMutex_);
    if (!ensureHardwareSessionLocked(3, 300000U, nullptr))
        return;

    while (!cancelRequested_.load() && !stopWorker_.load()) {
        (void)proto_->glowStartScan(nullptr);
        bool fingerDownSent = false;
        auto cap = proto_->capture(validity00ab::CaptureMode::Identify, [this, &fingerDownSent]() {
            fingerDownSent = true;
            if (callbacks_.onFingerDown)
                callbacks_.onFingerDown();
        });
        (void)proto_->glowEndScan(nullptr);

        if (cap.cancelled)
            break;
        if (cap.noFinger)
            continue;
        if (!cap.ok) {
            if (fingerDownSent && callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            if (!waitInterruptibleMs(cap.scanError != 0 ? 500U : 200U))
                break;
            continue;
        }
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
        if (!waitInterruptibleMs(200U))
            break;
    }
}

bool NTIDValidity00abSensor::handleControlCommand(const std::string &cmd,
                                                  const std::string &arg,
                                                  std::string &replyOut) {
    if (cmd == "db-info") {
        cancelOperation(0);
        std::lock_guard<std::mutex> hwLock(hwMutex_);
        if (!proto_ || !usb_.isOpen()) {
            replyOut = "error: validity00ab sensor is not open\n";
            return true;
        }

        std::string err;
        validity00ab::DbInfo info {};
        if (!proto_->getDbInfo(info, &err)) {
            replyOut = "error: getDbInfo failed: " + err + "\n";
            return true;
        }

        char hdr[256];
        snprintf(hdr, sizeof(hdr),
                 "chip_db total=%u used=%u free=%u records=%u allow_windows_hello_match=%d auto_prune_stale_db=%d stale_db=%u\n",
                 info.total, info.used, info.free, info.records,
                 allowWindowsHelloMatch_ ? 1 : 0, autoPruneStaleDb_ ? 1 : 0, staleDbCount_.load());
        replyOut = hdr;

        validity00ab::UserStorage stg;
        bool found = false;
        if (!proto_->getUserStorage("StgWindsor", stg, found, &err)) {
            replyOut += "error: getUserStorage failed: " + err + "\n";
            return true;
        }
        if (!found) {
            replyOut += "storage StgWindsor: not found (on-chip DB empty or reset)\n";
            return true;
        }

        char stgBuf[128];
        snprintf(stgBuf, sizeof(stgBuf), "storage StgWindsor dbid=%u users=%zu\n",
                 stg.dbid, stg.userDbids.size());
        replyOut += stgBuf;

        for (uint16_t userDbId : stg.userDbids) {
            validity00ab::UserRecord usr;
            if (!proto_->getUser(userDbId, usr, nullptr)) {
                replyOut += "  user=" + std::to_string(userDbId) + " (failed to read)\n";
                continue;
            }
            const bool isMac = validity00ab::ValidityProto::isMacOsIdentityBytes(usr.identityBytes);
            char uBuf[128];
            snprintf(uBuf, sizeof(uBuf), "  user=%u owner=%s fingers=%zu\n",
                     usr.dbid, isMac ? "macOS" : "Windows/Other", usr.fingers.size());
            replyOut += uBuf;
            for (const auto &f : usr.fingers) {
                char fBuf[128];
                snprintf(fBuf, sizeof(fBuf), "    finger=%u subtype=0x%02x size=%u\n",
                         f.dbid, f.subtype, f.valueSize);
                replyOut += fBuf;
            }
        }
        return true;
    }

    if (cmd == "db-del") {
        if (arg.empty()) {
            replyOut = "usage: ntidctl db-del <record_dbid>  (run 'ntidctl db-info' first)\n";
            return true;
        }
        char *endp = nullptr;
        unsigned long val = strtoul(arg.c_str(), &endp, 10);
        if (!endp || *endp != '\0' || val < 2 || val > 0xFFFFUL) {
            replyOut = "error: invalid record dbid '" + arg + "'\n";
            return true;
        }
        const uint16_t dbid = static_cast<uint16_t>(val);
        cancelOperation(0);
        std::lock_guard<std::mutex> hwLock(hwMutex_);
        if (!proto_ || !usb_.isOpen()) {
            replyOut = "error: validity00ab sensor is not open\n";
            return true;
        }
        std::string err;
        if (!proto_->delRecord(dbid, &err)) {
            replyOut = "error: delRecord(" + std::to_string(dbid) + ") failed: " + err + "\n";
            return true;
        }
        gallerySyncValid_ = false;
        log("validity00ab: manually deleted on-chip record " + std::to_string(dbid));
        replyOut = "ok: deleted on-chip record " + std::to_string(dbid) + "\n";
        return true;
    }

    if (cmd == "db-reset") {
        if (arg != "--confirm") {
            replyOut = "WARNING: db-reset deletes ALL fingerprints in StgWindsor (including Windows Hello) "
                       "while keeping TLS pairing intact.\n"
                       "Run 'sudo ntidctl db-reset --confirm' to proceed.\n";
            return true;
        }
        cancelOperation(0);
        std::lock_guard<std::mutex> hwLock(hwMutex_);
        if (!proto_ || !usb_.isOpen()) {
            replyOut = "error: validity00ab sensor is not open\n";
            return true;
        }
        std::string err;
        validity00ab::UserStorage stg;
        bool found = false;
        if (!proto_->getUserStorage("StgWindsor", stg, found, &err)) {
            replyOut = "error: getUserStorage failed: " + err + "\n";
            return true;
        }
        if (!found) {
            replyOut = "ok: StgWindsor already empty (nothing to delete)\n";
            return true;
        }
        uint32_t deletedFingers = 0;
        uint32_t deletedUsers = 0;
        for (uint16_t userDbId : stg.userDbids) {
            validity00ab::UserRecord usr;
            if (proto_->getUser(userDbId, usr, nullptr)) {
                for (const auto &f : usr.fingers) {
                    if (proto_->delRecord(f.dbid, nullptr))
                        deletedFingers++;
                }
            }
            if (proto_->delRecord(userDbId, nullptr))
                deletedUsers++;
        }
        gallerySyncValid_ = false;
        staleDbCount_.store(0);
        log("validity00ab: db-reset removed " + std::to_string(deletedUsers) + " user(s) and " +
            std::to_string(deletedFingers) + " finger(s) from StgWindsor (TLS pairing preserved)");
        replyOut = "ok: deleted " + std::to_string(deletedUsers) + " user(s) and " +
                   std::to_string(deletedFingers) + " finger(s) from StgWindsor (TLS pairing preserved); "
                   "run 'sudo ntidctl clear' to clear macOS store if needed\n";
        return true;
    }

    if (cmd == "flash-info") {
        cancelOperation(0);
        std::lock_guard<std::mutex> hwLock(hwMutex_);
        if (!proto_ || !usb_.isOpen()) {
            replyOut = "error: validity00ab sensor is not open\n";
            return true;
        }
        std::string err;
        validity00ab::FlashInfo info {};
        if (!proto_->getFlashInfo(info, &err)) {
            replyOut = "error: getFlashInfo failed: " + err + "\n";
            return true;
        }
        replyOut = formatFlashInfo(info);
        return true;
    }

    if (cmd == "factory-reset") {
        if (arg != "--confirm") {
            replyOut = "WARNING: factory-reset WIPES SPI flash, TLS pairing, and ALL fingerprints "
                       "(including Windows Hello).\n"
                       "Do NOT run this on a working dual-boot machine unless you intend to re-pair.\n"
                       "Run 'sudo ntidctl factory-reset --confirm' to proceed.\n";
            return true;
        }
        cancelOperation(0);
        std::lock_guard<std::mutex> hwLock(hwMutex_);
        if (!proto_ || !usb_.isOpen()) {
            replyOut = "error: validity00ab sensor is not open\n";
            return true;
        }
        std::string err;
        if (!proto_->factoryReset(&err)) {
            replyOut = "error: factoryReset failed: " + err + "\n";
            return true;
        }
        usb_.close();
        proto_.reset();
        tls_.reset();
        cachedTlsFlash_.clear();
        cleanSlateVerified_ = false;
        gallerySyncValid_ = false;
        staleDbCount_.store(0);
        replyOut = "ok: sensor factory-reset complete and rebooted into blank state. "
                   "Run 'sudo /usr/local/libexec/ntidd --sensor validity00ab --tool factory-pair confirm' "
                   "(or pair in Windows Hello) to re-pair.\n";
        return true;
    }

    if (cmd == "factory-pair") {
        if (arg != "--confirm") {
            replyOut = "WARNING: factory-pair WIPES SPI flash, replaces TLS pairing keys, and deletes "
                       "ALL fingerprints (including Windows Hello).\n"
                       "Do NOT run this on a working dual-boot machine (use 'db-reset --confirm' instead "
                       "to keep Windows Hello pairing).\n"
                       "Run 'sudo ntidctl factory-pair --confirm' to proceed.\n";
            return true;
        }
        if (hwProduct_.empty() || hwSerial_.empty()) {
            replyOut = "error: hw_product / hw_serial missing in " + std::string(kDefaultConfigPath) + "\n";
            return true;
        }
        cancelOperation(0);
        {
            std::lock_guard<std::mutex> hwLock(hwMutex_);
            if (!proto_ || !usb_.isOpen()) {
                replyOut = "error: validity00ab sensor is not open\n";
                return true;
            }
            std::string err;
            validity00ab::FlashInfo info {};
            if (!proto_->getFlashInfo(info, &err)) {
                replyOut = "error: getFlashInfo failed: " + err + "\n";
                return true;
            }
            if (!info.partitions.empty()) {
                log("validity00ab: factory-pair resetting existing flash partitions");
                if (!proto_->factoryReset(&err)) {
                    replyOut = "error: factoryReset failed: " + err + "\n";
                    return true;
                }
                usb_.close();
                proto_.reset();
                tls_.reset();
                cachedTlsFlash_.clear();
                cleanSlateVerified_ = false;
                gallerySyncValid_ = false;
                usleep(1500000U);
                uint16_t vid = 0, pid = 0;
                if (!openValidityUsbWithRetry(usb_, vid, pid, 16, 500000U, &err)) {
                    replyOut = "error: sensor did not re-enumerate after factory-reset: " + err + "\n";
                    return true;
                }
                proto_ = std::make_unique<validity00ab::ValidityProto>(
                    usb_, tls_, cancelRequested_, [this](const std::string &m) { log(m); });
            }

            tls_.reset();
            tls_.setHwKey(hwProduct_, hwSerial_);
            if (!proto_->initFlashAndPair(&err)) {
                replyOut = "error: initFlashAndPair failed: " + err + "\n";
                return true;
            }

            usb_.close();
            proto_.reset();
            tls_.reset();
            cachedTlsFlash_.clear();
            cleanSlateVerified_ = false;
            gallerySyncValid_ = false;
            staleDbCount_.store(0);
            if (!calibFilePath_.empty())
                (void)unlink(calibFilePath_.c_str());
        }

        usleep(1500000U);
        std::string reopenErr;
        bool reopened = false;
        for (int attempt = 0; attempt < 6; attempt++) {
            if (openHardwareSession(&reopenErr)) {
                reopened = true;
                break;
            }
            usleep(500000U);
        }
        if (reopened) {
            replyOut = "ok: sensor factory-paired with product='" + hwProduct_ +
                       "' and reconnected cleanly; run 'sudo ntidctl clear' to clear old macOS identities\n";
        } else {
            replyOut = "ok: sensor factory-paired with product='" + hwProduct_ +
                       "' (rebooted; reopen failed: " + reopenErr + " — restart ntidd)\n";
        }
        return true;
    }

    return false;
}

bool NTIDValidity00abSensor::runStandaloneTool(const std::string &tool,
                                               const std::string &arg,
                                               std::string &outputOut,
                                               std::string *errorOut) const {
    if (tool == "flash-info") {
        NTIDUSBDevice usb;
        uint16_t vid = 0, pid = 0;
        if (!openValidityUsbWithRetry(usb, vid, pid, 3, 300000U, errorOut))
            return false;
        validity00ab::ValidityTls tls;
        std::atomic<bool> cancelFlag {false};
        validity00ab::ValidityProto proto(usb, tls, cancelFlag);
        validity00ab::FlashInfo info {};
        bool ok = proto.getFlashInfo(info, errorOut);
        usb.close();
        if (!ok)
            return false;
        outputOut = formatFlashInfo(info);
        return true;
    }

    if (tool == "factory-reset") {
        if (arg != "confirm" && arg != "--confirm") {
            outputOut = "WARNING: factory-reset WIPES SPI flash, TLS pairing, and ALL fingerprints "
                        "(including Windows Hello).\n"
                        "Stop ntidd first, then run:\n"
                        "  sudo /usr/local/libexec/ntidd --sensor validity00ab --tool factory-reset confirm\n";
            return true;
        }
        NTIDUSBDevice usb;
        uint16_t vid = 0, pid = 0;
        if (!openValidityUsbWithRetry(usb, vid, pid, 3, 300000U, errorOut))
            return false;
        validity00ab::ValidityTls tls;
        std::atomic<bool> cancelFlag {false};
        validity00ab::ValidityProto proto(usb, tls, cancelFlag, [](const std::string &m) {
            fprintf(stderr, "%s\n", m.c_str());
        });
        bool ok = proto.factoryReset(errorOut);
        usb.close();
        if (!ok)
            return false;
        outputOut = "ok: sensor factory-reset complete and rebooted into blank state.\n";
        return true;
    }

    if (tool == "factory-pair") {
        if (arg != "confirm" && arg != "--confirm") {
            outputOut = "WARNING: factory-pair WIPES SPI flash, replaces TLS pairing keys, and deletes "
                        "ALL fingerprints (including Windows Hello).\n"
                        "Use this ONLY on macOS-only machines or blank/unpaired sensors.\n"
                        "Stop ntidd first, then run:\n"
                        "  sudo /usr/local/libexec/ntidd --sensor validity00ab --tool factory-pair confirm\n";
            return true;
        }

        NTIDSensorInitOptions emptyOpts {};
        std::string prod, ser, cfgPath;
        if (!loadDmiConfig(emptyOpts, prod, ser, cfgPath)) {
            if (errorOut) {
                *errorOut = "Missing hw_product / hw_serial in " + cfgPath +
                            " (create it before running factory-pair)";
            }
            return false;
        }

        NTIDUSBDevice usb;
        uint16_t vid = 0, pid = 0;
        if (!openValidityUsbWithRetry(usb, vid, pid, 5, 400000U, errorOut))
            return false;

        validity00ab::ValidityTls tls;
        std::atomic<bool> cancelFlag {false};
        auto logStderr = [](const std::string &m) { fprintf(stderr, "%s\n", m.c_str()); };
        validity00ab::ValidityProto proto(usb, tls, cancelFlag, logStderr);

        validity00ab::FlashInfo info {};
        if (!proto.getFlashInfo(info, errorOut)) {
            usb.close();
            return false;
        }

        if (!info.partitions.empty()) {
            fprintf(stderr, "validity00ab: sensor has %zu existing partition(s); performing factory-reset first\n",
                    info.partitions.size());
            if (!proto.factoryReset(errorOut)) {
                usb.close();
                return false;
            }
            usb.close();
            usleep(1500000U);
            if (!openValidityUsbWithRetry(usb, vid, pid, 16, 500000U, errorOut))
                return false;
        }

        tls.reset();
        tls.setHwKey(prod, ser);
        validity00ab::ValidityProto pairProto(usb, tls, cancelFlag, logStderr);
        if (!pairProto.initFlashAndPair(errorOut)) {
            usb.close();
            return false;
        }
        usb.close();
        (void)unlink(kDefaultCalibPath);

        outputOut = "ok: sensor factory-paired cleanly with product='" + prod + "' (from " + cfgPath +
                    ").\nThe sensor has rebooted; start ntidd and enroll fingerprints in macOS System Settings.\n";
        return true;
    }

    return INTIDSensorDriver::runStandaloneTool(tool, arg, outputOut, errorOut);
}
