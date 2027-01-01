//
// validity00ab_proto.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "validity00ab_proto.hpp"

#include <CommonCrypto/CommonDigest.h>
#include <algorithm>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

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

struct Chunk {
    uint16_t type {0};
    std::vector<uint8_t> payload;
};

std::vector<Chunk> splitChunks(const uint8_t *data, size_t len) {
    std::vector<Chunk> out;
    size_t pos = 0;
    while (pos + 4 <= len) {
        uint16_t typ = readLE16(data + pos);
        uint16_t sz = readLE16(data + pos + 2);
        pos += 4;
        if (pos + sz > len)
            break;
        Chunk c;
        c.type = typ;
        c.payload.assign(data + pos, data + pos + sz);
        out.push_back(std::move(c));
        pos += sz;
    }
    return out;
}

std::vector<uint8_t> mergeChunks(const std::vector<Chunk> &chunks) {
    std::vector<uint8_t> out;
    for (const auto &c : chunks) {
        appendLE16(out, c.type);
        appendLE16(out, static_cast<uint16_t>(c.payload.size()));
        out.insert(out.end(), c.payload.begin(), c.payload.end());
    }
    return out;
}

struct DecodedInsn {
    int opcode {-1};
    size_t size {0};
    uint32_t op0 {0};
    uint32_t op1 {0};
    uint32_t op2 {0};
};

DecodedInsn decodeInsn(const uint8_t *b, size_t avail) {
    DecodedInsn d {};
    if (avail == 0)
        return d;
    uint8_t b0 = b[0];
    if (b0 <= 4) {
        d.opcode = b0;
        d.size = 1;
    } else if (b0 == 5 || b0 == 6) {
        d.opcode = b0;
        d.size = 2;
        if (avail >= 2)
            d.op0 = b[1];
    } else if (b0 == 7) {
        d.opcode = 7;
        d.size = 2;
        if (avail >= 2)
            d.op0 = (b[1] == 0) ? 0x100U : b[1];
    } else if ((b0 & 0xFEU) == 0x08U) {
        d.opcode = 8;
        d.size = 2;
        if (avail >= 2)
            d.op0 = (static_cast<uint32_t>(b0 & 1U) << 8) | b[1];
    } else if ((b0 & 0xFEU) == 0x0AU) {
        d.opcode = 9;
        d.size = 2;
        if (avail >= 2)
            d.op0 = (static_cast<uint32_t>(b0 & 1U) << 8) | b[1];
    } else if ((b0 & 0xFCU) == 0x0CU) {
        d.opcode = 10;
        d.size = 1;
        d.op0 = b0 & 3U;
    } else if ((b0 & 0xF8U) == 0x10U) {
        d.opcode = 11;
        d.size = 3;
        if (avail >= 3) {
            d.op0 = b0 & 7U;
            d.op1 = static_cast<uint32_t>(b[1]) << 2;
            d.op2 = (b[2] == 0) ? 0x100U : b[2];
        }
    } else if ((b0 & 0xE0U) == 0x20U) {
        d.opcode = 12;
        d.size = 1;
        d.op0 = b0 & 0x1FU;
    } else if ((b0 & 0xC0U) == 0x40U) {
        d.opcode = 13;
        d.size = 3;
        if (avail >= 3) {
            d.op0 = static_cast<uint32_t>(b0 & 0x3FU) * 4U + 0x80002000U;
            d.op1 = static_cast<uint32_t>(b[1]) | (static_cast<uint32_t>(b[2]) << 8);
        }
    } else if ((b0 & 0xC0U) == 0x80U) {
        d.opcode = 14;
        d.size = 1;
        d.op0 = (b0 & 0x38U) >> 3;
        d.op1 = b0 & 7U;
    } else if ((b0 & 0xC0U) == 0xC0U) {
        d.opcode = 15;
        d.size = 2;
        d.op0 = (b0 & 0x38U) >> 3;
        d.op1 = b0 & 7U;
        if (avail >= 2)
            d.op2 = (b[1] == 0) ? 0x100U : b[1];
    }
    return d;
}

bool findNthInsn(const std::vector<uint8_t> &ts, int opcode, int n, size_t &pcOut) {
    size_t pc = 0;
    while (pc < ts.size()) {
        DecodedInsn d = decodeInsn(ts.data() + pc, ts.size() - pc);
        if (d.size == 0 || pc + d.size > ts.size())
            return false;
        if (d.opcode == opcode) {
            n--;
            if (n == 0) {
                pcOut = pc;
                return true;
            }
        }
        pc += d.size;
    }
    return false;
}

bool findNthRegWrite(const std::vector<uint8_t> &ts, uint32_t regAddr, int n, size_t &pcOut) {
    size_t pc = 0;
    while (pc < ts.size()) {
        DecodedInsn d = decodeInsn(ts.data() + pc, ts.size() - pc);
        if (d.size == 0 || pc + d.size > ts.size())
            return false;
        if (d.opcode == 13 && d.op0 == regAddr) {
            n--;
            if (n == 0) {
                pcOut = pc;
                return true;
            }
        }
        pc += d.size;
    }
    return false;
}

std::vector<uint8_t> patchTimeslotTable(std::vector<uint8_t> b, bool incAddr, uint32_t mult) {
    size_t i = 0;
    while (i + 3 < b.size()) {
        if ((b[i] & 0xF8U) == 0x10U) {
            if (b[i + 2] > 1) {
                b[i + 2] = static_cast<uint8_t>(b[i + 2] * mult);
                if (incAddr)
                    b[i + 1] = static_cast<uint8_t>(b[i + 1] + 1);
            }
            i += 3;
            continue;
        }
        if (b[i] == 0) {
            i += 1;
            continue;
        }
        if (b[i] == 7) {
            i += 2;
            continue;
        }
        break;
    }
    return b;
}

std::vector<uint8_t> patchTimeslotAgain(std::vector<uint8_t> b, uint8_t keyFactoryVal) {
    size_t pc = 0;
    bool hasCall = false;
    size_t callDest = 0;
    while (pc < b.size()) {
        DecodedInsn d = decodeInsn(b.data() + pc, b.size() - pc);
        if (d.size == 0 || pc + d.size > b.size())
            break;
        if (d.opcode == 1 || d.opcode == 2 || d.opcode == 4)
            break;
        if (d.opcode == 11) {
            hasCall = true;
            callDest = d.op1;
        }
        pc += d.size;
    }
    if (!hasCall || callDest >= b.size())
        return b;

    pc = callDest;
    bool hasReg = false;
    size_t regPc = 0;
    while (pc < b.size()) {
        DecodedInsn d = decodeInsn(b.data() + pc, b.size() - pc);
        if (d.size == 0 || pc + d.size > b.size())
            break;
        if (d.opcode == 1 || d.opcode == 2 || d.opcode == 4)
            break;
        if (d.opcode == 13 && d.op0 == 0x8000203CU) {
            hasReg = true;
            regPc = pc;
        }
        pc += d.size;
    }
    if (hasReg && regPc + 1 < b.size())
        b[regPc + 1] = keyFactoryVal;
    return b;
}

void bitpack(const std::vector<uint8_t> &in, uint8_t &bitsOut, uint8_t &minOut, std::vector<uint8_t> &packedOut) {
    if (in.empty()) {
        bitsOut = 1;
        minOut = 0;
        packedOut.clear();
        return;
    }
    uint8_t mn = *std::min_element(in.begin(), in.end());
    uint8_t mx = *std::max_element(in.begin(), in.end());
    uint32_t span = static_cast<uint32_t>(mx - mn);
    uint8_t u = 0;
    while (span > 0) {
        span >>= 1;
        u++;
    }
    if (u == 0)
        u = 1;

    const size_t totalBits = static_cast<size_t>(u) * in.size();
    packedOut.assign((totalBits + 7) / 8, 0);
    for (size_t i = 0; i < in.size(); i++) {
        uint8_t delta = static_cast<uint8_t>(in[i] - mn);
        size_t bitBase = i * u;
        for (uint8_t k = 0; k < u; k++) {
            if ((delta >> k) & 1U) {
                size_t bp = bitBase + k;
                packedOut[bp / 8] |= static_cast<uint8_t>(1U << (bp % 8));
            }
        }
    }
    bitsOut = u;
    minOut = mn;
}

inline uint8_t clipSigned(int x) {
    if (x < -128)
        x = -128;
    if (x > 127)
        x = 127;
    return static_cast<uint8_t>(x & 0xFF);
}

inline uint8_t scaleCalibByte(uint8_t x) {
    int v = static_cast<int>(x) - 0x80;
    // Matches Python int(v * 10 / 0x22) (truncates toward zero).
    int scaled = (v * 10) / 0x22;
    return clipSigned(scaled);
}

inline uint8_t addSignedBytes(uint8_t l, uint8_t r) {
    int a = static_cast<int8_t>(l);
    int b = static_cast<int8_t>(r);
    return clipSigned(a + b);
}

// NativeTouchID macOS SID constants (S-1-5-21-1314146372-1953460579-1751737421-<uid>)
static constexpr uint32_t kMacSidAuth1 = 0x4E544944U; // "NTID"
static constexpr uint32_t kMacSidAuth2 = 0x746F7563U; // "touc"
static constexpr uint32_t kMacSidAuth3 = 0x68696431U; // "hid1"

} // namespace

ValidityProto::ValidityProto(NTIDUSBDevice &usb, ValidityTls &tls, std::atomic<bool> &cancelFlag, LogFn logFn)
    : usb_(usb), tls_(tls), cancelFlag_(cancelFlag), logFn_(std::move(logFn)) {}

void ValidityProto::log(const std::string &msg) const {
    if (logFn_)
        logFn_(msg);
}

bool ValidityProto::checkStatus(const std::vector<uint8_t> &rsp, const char *ctx, std::string *errorOut) const {
    if (rsp.size() < 2) {
        if (errorOut)
            *errorOut = std::string(ctx) + ": short response";
        return false;
    }
    uint16_t st = readLE16(rsp.data());
    if (st != 0) {
        if (errorOut) {
            char buf[128];
            snprintf(buf, sizeof(buf), "%s failed with sensor status 0x%04x", ctx, st);
            *errorOut = buf;
        }
        return false;
    }
    return true;
}

bool ValidityProto::waitInterrupt(std::vector<uint8_t> &pktOut,
                                  uint32_t maxWaitMs,
                                  bool &cancelledOut,
                                  std::string *errorOut) {
    cancelledOut = false;
    uint32_t elapsed = 0;
    constexpr uint32_t kPollSliceMs = 100;
    uint8_t buf[64] {};

    while (true) {
        if (cancelFlag_.load()) {
            cancelledOut = true;
            return false;
        }

        size_t got = 0;
        bool timedOut = false;
        std::string err;
        if (usb_.interruptRead(buf, sizeof(buf), got, kPollSliceMs, &timedOut, &err)) {
            if (got > 0) {
                pktOut.assign(buf, buf + got);
                return true;
            }
        } else if (!timedOut) {
            if (errorOut)
                *errorOut = "interruptRead failed: " + err;
            return false;
        }

        if (maxWaitMs > 0) {
            elapsed += kPollSliceMs;
            if (elapsed >= maxWaitMs) {
                if (errorOut)
                    *errorOut = "Timed out waiting for sensor interrupt";
                return false;
            }
        }
    }
}

bool ValidityProto::sendInit(std::string *errorOut) {
    std::vector<uint8_t> rsp;
    const uint8_t cmd01[1] = {0x01};
    if (!tls_.cmd(usb_, cmd01, 1, rsp, 5000, errorOut) || !checkStatus(rsp, "cmd 0x01", errorOut))
        return false;

    const uint8_t cmd19[1] = {0x19};
    if (!tls_.cmd(usb_, cmd19, 1, rsp, 5000, errorOut) || !checkStatus(rsp, "cmd 0x19", errorOut))
        return false;

    const uint8_t cmd43[2] = {0x43, 0x02};
    if (!tls_.cmd(usb_, cmd43, 2, rsp, 5000, errorOut))
        return false;
    bool cleanSlate = (rsp.size() < 2 || readLE16(rsp.data()) != 0);

    if (cleanSlate) {
        log("validity00ab: fwext partition missing (clean slate), sending clean-slate init blob");
        if (!tls_.cmd(usb_, kInitHardcodedCleanSlate, sizeof(kInitHardcodedCleanSlate), rsp, 5000, errorOut) ||
            !checkStatus(rsp, "init_hardcoded_clean_slate", errorOut)) {
            return false;
        }
    } else {
        if (!tls_.cmd(usb_, kInitHardcoded, sizeof(kInitHardcoded), rsp, 5000, errorOut) ||
            !checkStatus(rsp, "init_hardcoded", errorOut)) {
            return false;
        }
    }
    return true;
}

bool ValidityProto::readTlsFlash(std::vector<uint8_t> &flashOut, std::string *errorOut) {
    return readFlash(1, 0, 0x1000, flashOut, errorOut);
}

bool ValidityProto::getRomInfo(RomInfo &out, std::string *errorOut) {
    const uint8_t c[1] = {0x01};
    std::vector<uint8_t> rsp;
    if (!tls_.cmd(usb_, c, 1, rsp, 5000, errorOut) || !checkStatus(rsp, "RomInfo", errorOut))
        return false;
    if (rsp.size() < 2 + 0x10) {
        if (errorOut)
            *errorOut = "RomInfo response too short";
        return false;
    }
    const uint8_t *p = rsp.data() + 2;
    out.timestamp = readLE32(p + 0);
    out.build = readLE32(p + 4);
    out.major = p[8];
    out.minor = p[9];
    out.product = p[11];
    out.u1 = p[15];
    return true;
}

bool ValidityProto::identifySensor(DeviceInfo &out, std::string *errorOut) {
    const uint8_t c[1] = {0x75};
    std::vector<uint8_t> rsp;
    if (!tls_.cmd(usb_, c, 1, rsp, 5000, errorOut) || !checkStatus(rsp, "identifySensor", errorOut))
        return false;
    if (rsp.size() < 10) {
        if (errorOut)
            *errorOut = "identifySensor response too short";
        return false;
    }
    uint32_t zeroes = readLE32(rsp.data() + 2);
    uint16_t minor = readLE16(rsp.data() + 6);
    uint16_t major = readLE16(rsp.data() + 8);
    if (zeroes != 0) {
        if (errorOut)
            *errorOut = "Unexpected non-zero header in cmd 0x75 response";
        return false;
    }

    uint16_t type = minor & 0xFFFFU;
    uint8_t ver = static_cast<uint8_t>(major >> 8);
    uint16_t majMasked = major & 0x01FFU;

    out.major = majMasked;
    out.type = type;
    out.realType = type;
    out.version = ver;
    out.name = "Unknown Validity Sensor";

    for (const auto &entry : kDevInfoTable) {
        if (entry.major == majMasked && entry.type == type && (ver & entry.versionMask) == entry.version) {
            out.name = entry.name;
            break;
        }
    }
    char idBuf[160];
    snprintf(idBuf, sizeof(idBuf), "validity00ab: sensor major=0x%04x type=0x%04x ver=0x%02x (%s)",
             out.major, out.type, out.version, out.name.c_str());
    log(idBuf);
    return true;
}

bool ValidityProto::getFactoryBits(uint16_t tag, std::vector<uint8_t> &subtag3Out, std::string *errorOut) {
    std::vector<uint8_t> cmd;
    cmd.push_back(0x6F);
    appendLE16(cmd, tag);
    appendLE16(cmd, 0);
    appendLE32(cmd, 0);

    std::vector<uint8_t> rsp;
    if (!tls_.cmd(usb_, cmd, rsp, 5000, errorOut) || !checkStatus(rsp, "getFactoryBits", errorOut))
        return false;
    if (rsp.size() < 10) {
        if (errorOut)
            *errorOut = "getFactoryBits response too short";
        return false;
    }

    uint32_t entries = readLE32(rsp.data() + 6);
    size_t pos = 10;
    bool found3 = false;
    for (uint32_t i = 0; i < entries; i++) {
        if (pos + 12 > rsp.size())
            break;
        uint16_t len = readLE16(rsp.data() + pos + 4);
        uint16_t subtag = readLE16(rsp.data() + pos + 8);
        pos += 12;
        if (pos + len > rsp.size()) {
            if (errorOut)
                *errorOut = "Truncated factory bits entry";
            return false;
        }
        if (subtag == 3 && len > 4) {
            subtag3Out.assign(rsp.data() + pos + 4, rsp.data() + pos + len);
            found3 = true;
        }
        pos += len;
    }
    if (!found3) {
        if (errorOut)
            *errorOut = "Factory calibration subtag 3 not found";
        return false;
    }
    return true;
}

bool ValidityProto::writeEnable(std::string *errorOut) {
    std::vector<uint8_t> rsp;
    return tls_.cmd(usb_, kDbWriteEnable, sizeof(kDbWriteEnable), rsp, 5000, errorOut) &&
           checkStatus(rsp, "writeEnable", errorOut);
}

bool ValidityProto::callCleanups(std::string *errorOut) {
    const uint8_t c[1] = {0x1A};
    std::vector<uint8_t> rsp;
    if (!tls_.cmd(usb_, c, 1, rsp, 5000, errorOut))
        return false;
    if (rsp.size() >= 2 && readLE16(rsp.data()) == 0x0491U)
        return true; // Nothing to commit
    return checkStatus(rsp, "callCleanups", errorOut);
}

bool ValidityProto::readFlash(
    uint8_t partition, uint32_t addr, uint32_t size, std::vector<uint8_t> &out, std::string *errorOut) {
    std::vector<uint8_t> cmd;
    cmd.push_back(0x40);
    cmd.push_back(partition);
    cmd.push_back(1);
    appendLE16(cmd, 0);
    appendLE32(cmd, addr);
    appendLE32(cmd, size);

    std::vector<uint8_t> rsp;
    if (!tls_.cmd(usb_, cmd, rsp, 5000, errorOut) || !checkStatus(rsp, "readFlash", errorOut))
        return false;
    if (rsp.size() < 8) {
        if (errorOut)
            *errorOut = "readFlash response too short";
        return false;
    }
    uint32_t sz = readLE32(rsp.data() + 2);
    if (8 + sz > rsp.size()) {
        if (errorOut)
            *errorOut = "readFlash truncated payload";
        return false;
    }
    out.assign(rsp.data() + 8, rsp.data() + 8 + sz);
    return true;
}

bool ValidityProto::readFlashAll(
    uint8_t partition, uint32_t addr, uint32_t size, std::vector<uint8_t> &out, std::string *errorOut) {
    out.clear();
    out.reserve(size);
    uint32_t offset = addr;
    uint32_t remain = size;
    while (remain > 0) {
        uint32_t chunk = std::min<uint32_t>(remain, 0x1000U);
        std::vector<uint8_t> part;
        if (!readFlash(partition, offset, chunk, part, errorOut))
            return false;
        if (part.empty())
            break;
        out.insert(out.end(), part.begin(), part.end());
        offset += static_cast<uint32_t>(part.size());
        remain = (part.size() >= remain) ? 0 : (remain - static_cast<uint32_t>(part.size()));
    }
    return true;
}

bool ValidityProto::eraseFlash(uint8_t partition, std::string *errorOut) {
    if (!writeEnable(errorOut))
        return false;
    const uint8_t cmd[2] = {0x3F, partition};
    std::vector<uint8_t> rsp;
    bool ok = tls_.cmd(usb_, cmd, 2, rsp, 10000, errorOut) && checkStatus(rsp, "eraseFlash", errorOut);
    std::string cleanupErr;
    (void)callCleanups(&cleanupErr);
    return ok;
}

bool ValidityProto::writeFlashAll(
    uint8_t partition, uint32_t addr, const std::vector<uint8_t> &data, std::string *errorOut) {
    size_t pos = 0;
    while (pos < data.size()) {
        size_t chunk = std::min<size_t>(data.size() - pos, 0x1000U);
        if (!writeEnable(errorOut))
            return false;
        std::vector<uint8_t> cmd;
        cmd.reserve(13 + chunk);
        cmd.push_back(0x41);
        cmd.push_back(partition);
        cmd.push_back(1);
        appendLE16(cmd, 0);
        appendLE32(cmd, addr + static_cast<uint32_t>(pos));
        appendLE32(cmd, static_cast<uint32_t>(chunk));
        cmd.insert(cmd.end(), data.begin() + static_cast<ptrdiff_t>(pos),
                   data.begin() + static_cast<ptrdiff_t>(pos + chunk));

        std::vector<uint8_t> rsp;
        bool ok = tls_.cmd(usb_, cmd, rsp, 10000, errorOut) && checkStatus(rsp, "writeFlash", errorOut);
        std::string cleanupErr;
        (void)callCleanups(&cleanupErr);
        if (!ok)
            return false;
        pos += chunk;
    }
    return true;
}

bool ValidityProto::readCalibEndpoint(std::vector<uint8_t> &rawOut, std::string *errorOut) {
    rawOut.resize(1024 * 1024);
    size_t got = 0;
    bool timedOut = false;
    if (!usb_.bulkReadAlt(rawOut.data(), rawOut.size(), got, 5000, &timedOut, errorOut)) {
        if (timedOut && errorOut && errorOut->empty())
            *errorOut = "Calibration endpoint 0x82 read timed out";
        return false;
    }
    rawOut.resize(got);
    return true;
}

std::vector<uint8_t> ValidityProto::averageCalibFrames(const std::vector<uint8_t> &raw) const {
    const size_t frameSize = static_cast<size_t>(linesPerFrame_) * bytesPerLine_;
    const size_t interleave = linesPerFrame_ / kLinesPerCalibData0199; // 2
    size_t baseAddr = (kCalibrationFrames0199 > 1) ? frameSize : 0;

    if (baseAddr + frameSize > raw.size())
        return {};

    std::vector<uint8_t> out;
    out.reserve(kLinesPerCalibData0199 * bytesPerLine_);
    const size_t groupBytes = interleave * bytesPerLine_;
    for (size_t g = 0; g + groupBytes <= frameSize; g += groupBytes) {
        for (size_t col = 0; col < bytesPerLine_; col++) {
            uint32_t sum = 0;
            for (size_t r = 0; r < interleave; r++)
                sum += raw[baseAddr + g + r * bytesPerLine_ + col];
            out.push_back(static_cast<uint8_t>(sum / interleave));
        }
    }
    return out;
}

void ValidityProto::processCalibrationResults(const std::vector<uint8_t> &cooked) {
    if (cooked.empty())
        return;

    std::vector<uint8_t> scaled(cooked.size());
    for (size_t rowOff = 0; rowOff + bytesPerLine_ <= cooked.size(); rowOff += bytesPerLine_) {
        for (size_t i = 0; i < 8; i++)
            scaled[rowOff + i] = cooked[rowOff + i];
        for (size_t i = 8; i < bytesPerLine_; i++)
            scaled[rowOff + i] = scaleCalibByte(cooked[rowOff + i]);
    }

    if (calibData_.size() == scaled.size()) {
        for (size_t rowOff = 0; rowOff + bytesPerLine_ <= scaled.size(); rowOff += bytesPerLine_) {
            for (size_t i = 8; i < bytesPerLine_; i++)
                calibData_[rowOff + i] = addSignedBytes(calibData_[rowOff + i], scaled[rowOff + i]);
        }
    } else {
        calibData_ = std::move(scaled);
    }
}

std::vector<uint8_t> ValidityProto::getKeyLine() const {
    if (calibData_.size() >= kLinesPerCalibData0199 * bytesPerLine_) {
        const size_t bpl = calibData_.size() / kLinesPerCalibData0199;
        const size_t off = 8 + bpl * kKeyCalibrationLine0199;
        if (off + kLineWidth0199 <= calibData_.size()) {
            std::vector<uint8_t> kl(calibData_.begin() + static_cast<ptrdiff_t>(off),
                                    calibData_.begin() + static_cast<ptrdiff_t>(off + kLineWidth0199));
            for (uint8_t &v : kl) {
                if (v == 5)
                    v = 4;
            }
            return kl;
        }
    }
    return std::vector<uint8_t>(kLineWidth0199, 0);
}

std::vector<uint8_t> ValidityProto::buildCmd02(CaptureMode mode) const {
    std::vector<Chunk> chunks = splitChunks(kCaptureProg0199, sizeof(kCaptureProg0199));
    std::vector<uint8_t> tst;

    for (auto &c : chunks) {
        if (c.type == 0x34U) {
            tst = patchTimeslotTable(c.payload, true, kRepeatMultiplier0199);
            if (mode != CaptureMode::Calibrate && factoryCalibValues_.size() > kKeyCalibrationLine0199)
                tst = patchTimeslotAgain(tst, factoryCalibValues_[kKeyCalibrationLine0199]);

            std::vector<uint8_t> keyLine = getKeyLine();
            std::vector<uint8_t> merged = keyLine;
            if (tst.size() > kLineWidth0199)
                merged.insert(merged.end(), tst.begin() + kLineWidth0199, tst.end());
            c.payload = std::move(merged);
        }
    }

    // Reply Configuration (0x17)
    chunks.push_back({0x17U, {}});

    if (mode == CaptureMode::Identify) {
        chunks.push_back({0x4EU, std::vector<uint8_t>(kIdentifyChunk4e, kIdentifyChunk4e + sizeof(kIdentifyChunk4e))});
        chunks.push_back({0x2EU, std::vector<uint8_t>(kIdentifyChunk2e, kIdentifyChunk2e + sizeof(kIdentifyChunk2e))});
    } else if (mode == CaptureMode::Enroll) {
        chunks.push_back({0x26U, std::vector<uint8_t>(kEnrollChunk26, kEnrollChunk26 + sizeof(kEnrollChunk26))});
        chunks.push_back({0x2EU, std::vector<uint8_t>(kEnrollChunk2e, kEnrollChunk2e + sizeof(kEnrollChunk2e))});
    }

    // Interleave (0x44)
    std::vector<uint8_t> interleave;
    appendLE32(interleave, 1);
    chunks.push_back({0x44U, std::move(interleave)});

    struct LineUpdateItem {
        uint32_t mask {0};
        uint32_t flags {0};
        uint8_t v0 {0};
        uint8_t v1 {0};
        uint16_t v2 {0};
        std::vector<uint8_t> data;
    };

    std::vector<LineUpdateItem> lines;
    uint32_t cnt = 2;

    // Line 0: 2nd Enable Rx (opcode 6) -> calibration_blob
    {
        LineUpdateItem item;
        item.mask = 0xFFU;
        size_t pc = 0;
        (void)findNthInsn(tst, 6, 2, pc);
        item.flags = static_cast<uint32_t>(pc + 1) | (cnt << 20) | 0x07000000U;
        item.data.assign(kCalibrationBlob0199, kCalibrationBlob0199 + sizeof(kCalibrationBlob0199));
        item.v0 = 0x0FU;
        lines.push_back(std::move(item));
        cnt++;
    }

    // Line 1: 1st Write Register to 0x8000203C -> bitpacked factory calibration values
    {
        LineUpdateItem item;
        item.mask = 0xFFU;
        size_t pc = 0;
        (void)findNthRegWrite(tst, 0x8000203CU, 1, pc);
        item.flags = static_cast<uint32_t>(pc + 1) | (cnt << 20) | 0x07000000U;
        uint8_t u = 0, m = 0;
        bitpack(factoryCalibValues_, u, m, item.data);
        item.v0 = static_cast<uint8_t>((u - 1) | 8);
        item.v1 = m;
        lines.push_back(std::move(item));
        cnt++;
    }

    // Per-column calibration lines if calibrated
    if (!calibData_.empty()) {
        const size_t bpl = calibData_.size() / kLinesPerCalibData0199;
        for (uint32_t col = 0; col < 112; col += 4) {
            LineUpdateItem item;
            item.mask = 0xFFFFFFFFU;
            item.flags = col | (0x85U << 24);
            item.data.reserve(112 * 4);
            for (uint32_t row = 0; row < 112; row++) {
                size_t p = 8 + row * bpl + col;
                if (p + 4 <= calibData_.size())
                    item.data.insert(item.data.end(),
                                     calibData_.begin() + static_cast<ptrdiff_t>(p),
                                     calibData_.begin() + static_cast<ptrdiff_t>(p + 4));
            }
            lines.push_back(std::move(item));
        }
    }

    for (auto &l : lines) {
        size_t rem = l.data.size() % 4;
        if (rem != 0)
            l.data.resize(l.data.size() + (4 - rem), 0);
    }

    // 0x30: Line Update
    std::vector<uint8_t> lineUpdate;
    appendLE32(lineUpdate, static_cast<uint32_t>(lines.size()));
    for (const auto &l : lines) {
        appendLE32(lineUpdate, l.mask);
        appendLE32(lineUpdate, l.flags);
    }
    for (const auto &l : lines) {
        if (((l.flags & 0x00F00000U) >> 20) <= 1U)
            lineUpdate.insert(lineUpdate.end(), l.data.begin(), l.data.end());
    }
    chunks.push_back({0x30U, std::move(lineUpdate)});

    // 0x43: Line Update Transform
    std::vector<uint8_t> updateTransform;
    for (const auto &l : lines) {
        if (((l.flags & 0x00F00000U) >> 20) > 1U) {
            updateTransform.push_back(l.v0);
            updateTransform.push_back(l.v1);
            appendLE16(updateTransform, l.v2);
            updateTransform.insert(updateTransform.end(), l.data.begin(), l.data.end());
        }
    }
    chunks.push_back({0x43U, std::move(updateTransform)});

    uint16_t reqLines = (mode == CaptureMode::Calibrate)
                            ? static_cast<uint16_t>(kCalibrationFrames0199 * linesPerFrame_ + 1)
                            : 0U;

    std::vector<uint8_t> cmd;
    cmd.push_back(0x02);
    appendLE16(cmd, bytesPerLine_);
    appendLE16(cmd, reqLines);
    std::vector<uint8_t> merged = mergeChunks(chunks);
    cmd.insert(cmd.end(), merged.begin(), merged.end());
    return cmd;
}

bool ValidityProto::checkCleanSlate(std::string *errorOut) {
    std::vector<uint8_t> start;
    if (!readFlash(6, 0, 0x44, start, errorOut) || start.size() < 0x44)
        return false;
    uint16_t magic = readLE16(start.data());
    uint16_t len = readLE16(start.data() + 2);
    if (magic != 0x5002U)
        return false;
    for (size_t i = 0x24; i < 0x44; i++) {
        if (start[i] != 0)
            return false;
    }
    std::vector<uint8_t> img;
    if (!readFlashAll(6, 0x44, len, img, errorOut) || img.size() != len)
        return false;
    uint8_t hash[32] {};
    CC_SHA256(img.data(), static_cast<CC_LONG>(img.size()), hash);
    return memcmp(hash, start.data() + 4, 32) == 0;
}

bool ValidityProto::persistCleanSlate(const std::vector<uint8_t> &cleanSlate, std::string *errorOut) {
    std::vector<uint8_t> start;
    if (!readFlash(6, 0, 0x44, start, errorOut))
        return false;
    bool allFF = (start.size() == 0x44);
    for (uint8_t b : start) {
        if (b != 0xFFU) {
            allFF = false;
            break;
        }
    }
    if (!allFF) {
        if (cleanSlate.size() >= 0x44 && start.size() == 0x44 &&
            memcmp(cleanSlate.data(), start.data(), 0x44) == 0) {
            return true;
        }
        if (!eraseFlash(6, errorOut))
            return false;
    }
    return writeFlashAll(6, 0, cleanSlate, errorOut);
}

bool ValidityProto::calibrate(const std::string &calibFilePath, bool skipCleanSlateVerify, std::string *errorOut) {
    if (!calibFilePath.empty()) {
        int fd = ::open(calibFilePath.c_str(), O_RDONLY);
        if (fd >= 0) {
            struct stat st {};
            if (fstat(fd, &st) == 0 && st.st_size > 0 && st.st_size < 1024 * 1024) {
                calibData_.resize(static_cast<size_t>(st.st_size));
                ssize_t n = ::read(fd, calibData_.data(), calibData_.size());
                if (n != static_cast<ssize_t>(calibData_.size()))
                    calibData_.clear();
            }
            ::close(fd);
        }
    }

    if (!calibData_.empty()) {
        if (skipCleanSlateVerify) {
            log("validity00ab: loaded cached calibration data (" + std::to_string(calibData_.size()) +
                " bytes, clean-slate verified)");
            return true;
        }
        std::string ignoreErr;
        if (checkCleanSlate(&ignoreErr)) {
            log("validity00ab: loaded cached calibration data (" + std::to_string(calibData_.size()) + " bytes)");
            return true;
        }
        log("validity00ab: on-chip clean-slate calibration missing or mismatched; recalibrating");
    } else {
        log("validity00ab: running initial sensor calibration (3 iterations)");
    }

    calibData_.clear();
    for (uint32_t i = 0; i < kCalibrationIterations0199; i++) {
        std::vector<uint8_t> rsp;
        std::vector<uint8_t> cmd02 = buildCmd02(CaptureMode::Calibrate);
        if (!tls_.cmd(usb_, cmd02, rsp, 5000, errorOut) || !checkStatus(rsp, "calibrate cmd02", errorOut))
            return false;
        std::vector<uint8_t> raw;
        if (!readCalibEndpoint(raw, errorOut))
            return false;
        processCalibrationResults(averageCalibFrames(raw));
    }

    // Capture blank clean-slate frame
    std::vector<uint8_t> rsp;
    std::vector<uint8_t> cmd02 = buildCmd02(CaptureMode::Calibrate);
    if (!tls_.cmd(usb_, cmd02, rsp, 5000, errorOut) || !checkStatus(rsp, "clean-slate cmd02", errorOut))
        return false;
    std::vector<uint8_t> raw;
    if (!readCalibEndpoint(raw, errorOut))
        return false;
    std::vector<uint8_t> avg = averageCalibFrames(raw);

    std::vector<uint8_t> inner;
    appendLE16(inner, static_cast<uint16_t>(avg.size()));
    inner.insert(inner.end(), avg.begin(), avg.end());
    appendLE16(inner, 0);

    uint8_t hash[32] {};
    CC_SHA256(inner.data(), static_cast<CC_LONG>(inner.size()), hash);

    std::vector<uint8_t> cleanSlate;
    appendLE16(cleanSlate, 0x5002U);
    appendLE16(cleanSlate, static_cast<uint16_t>(inner.size()));
    cleanSlate.insert(cleanSlate.end(), hash, hash + 32);
    cleanSlate.insert(cleanSlate.end(), 32, 0x00);
    cleanSlate.insert(cleanSlate.end(), inner.begin(), inner.end());

    if (!persistCleanSlate(cleanSlate, errorOut))
        return false;

    if (!calibFilePath.empty() && !calibData_.empty()) {
        std::string tmpPath = calibFilePath + ".tmp";
        int fd = ::open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) {
            ssize_t w = ::write(fd, calibData_.data(), calibData_.size());
            (void)fsync(fd);
            ::close(fd);
            if (w == static_cast<ssize_t>(calibData_.size()))
                (void)rename(tmpPath.c_str(), calibFilePath.c_str());
            else
                (void)unlink(tmpPath.c_str());
        }
    }

    log("validity00ab: calibration complete (" + std::to_string(calibData_.size()) + " bytes)");
    return true;
}

bool ValidityProto::openSensor(const std::string &calibFilePath,
                               std::string *errorOut,
                               bool skipCleanSlateVerify,
                               bool skipEnsureStorage) {
    cachedCmd02Identify_.clear();
    cachedCmd02Enroll_.clear();

    if (!identifySensor(devInfo_, errorOut))
        return false;

    // Alias 0xd51 / 0x969 / 0x0070 (HP EliteBook 840 G5 0xd51 variant) to 0x199 profile
    // (preserving realType for capture/match quirks).
    if (devInfo_.type == 0x0D51U || devInfo_.type == 0x0969U || devInfo_.type == 0x0070U) {
        devInfo_.type = 0x0199U;
    } else if (devInfo_.type == 0x0199U &&
               (devInfo_.name.find("FM-3439") != std::string::npos ||
                devInfo_.name.find("FM- 154") != std::string::npos)) {
        devInfo_.realType = 0x0969U;
    }

    if (devInfo_.type != 0x0199U) {
        char buf[128];
        snprintf(buf, sizeof(buf), "Unsupported Validity sensor type 0x%04x (%s)",
                 devInfo_.type, devInfo_.name.c_str());
        if (errorOut)
            *errorOut = buf;
        return false;
    }

    if (!getRomInfo(romInfo_, errorOut))
        return false;

    // Extract lines_2d from 0x2f chunk in kCaptureProg0199
    uint32_t lines2d = 112;
    for (const auto &c : splitChunks(kCaptureProg0199, sizeof(kCaptureProg0199))) {
        if (c.type == 0x2FU && c.payload.size() >= 4) {
            lines2d = readLE32(c.payload.data());
            break;
        }
    }
    linesPerFrame_ = lines2d * kRepeatMultiplier0199;
    bytesPerLine_ = kBytesPerLine0199;

    if (!getFactoryBits(0x0E00U, factoryCalibValues_, errorOut))
        return false;

    if (!calibrate(calibFilePath, skipCleanSlateVerify, errorOut))
        return false;

    cachedCmd02Identify_ = buildCmd02(CaptureMode::Identify);
    cachedCmd02Enroll_ = buildCmd02(CaptureMode::Enroll);

    if (!skipEnsureStorage) {
        uint16_t stgId = 0;
        if (!ensureUserStorage(stgId, errorOut))
            return false;
    }

    return true;
}

bool ValidityProto::reboot(std::string *errorOut) {
    const uint8_t c[3] = {0x05, 0x02, 0x00};
    std::vector<uint8_t> rsp;
    if (!tls_.cmd(usb_, c, 3, rsp, 2000, errorOut))
        return false;
    return checkStatus(rsp, "reboot", errorOut);
}

bool ValidityProto::getFlashInfo(FlashInfo &out, std::string *errorOut) {
    out = FlashInfo {};
    const uint8_t cmd = 0x3EU;
    std::vector<uint8_t> rsp;
    if (!tls_.cmd(usb_, &cmd, 1, rsp, 5000, errorOut) || !checkStatus(rsp, "getFlashInfo", errorOut))
        return false;
    if (rsp.size() < 2U + 14U) {
        if (errorOut)
            *errorOut = "getFlashInfo response too short";
        return false;
    }

    const uint8_t *hdr = rsp.data() + 2;
    out.jid0 = readLE16(hdr + 0);
    out.jid1 = readLE16(hdr + 2);
    out.blocks = readLE16(hdr + 4);
    out.blockSize = readLE16(hdr + 8);
    const uint16_t pcnt = readLE16(hdr + 12);
    const uint32_t totalSize = static_cast<uint32_t>(out.blocks) * static_cast<uint32_t>(out.blockSize);

    const FlashIcEntry *matchedIc = nullptr;
    for (const auto &ic : kFlashIcTable) {
        if (ic.jid0 == out.jid0 && ic.jid1 == out.jid1 && ic.size == totalSize) {
            matchedIc = &ic;
            break;
        }
    }
    if (!matchedIc) {
        if (errorOut) {
            char buf[160];
            snprintf(buf, sizeof(buf), "Unknown SPI flash IC (JEDEC=0x%04x:0x%04x, size=%ux%u)",
                     out.jid0, out.jid1, out.blocks, out.blockSize);
            *errorOut = buf;
        }
        return false;
    }

    out.icName = matchedIc->name;
    out.size = matchedIc->size;
    out.sectorSize = matchedIc->sectorSize;
    out.sectorEraseCmd = matchedIc->sectorEraseCmd;

    const size_t partStart = 2U + 14U;
    if (partStart + static_cast<size_t>(pcnt) * 12U > rsp.size()) {
        if (errorOut)
            *errorOut = "getFlashInfo partition table truncated";
        return false;
    }
    for (uint16_t i = 0; i < pcnt; i++) {
        const uint8_t *p = rsp.data() + partStart + static_cast<size_t>(i) * 12U;
        FlashPartitionInfo pi {};
        pi.id = p[0];
        pi.type = p[1];
        pi.accessLvl = readLE16(p + 2);
        pi.offset = readLE32(p + 4);
        pi.size = readLE32(p + 8);
        out.partitions.push_back(pi);
    }
    return true;
}

bool ValidityProto::factoryReset(std::string *errorOut) {
    tls_.reset();
    std::vector<uint8_t> rsp;

    log("validity00ab: factoryReset step 1/3 sending reset_blob");
    if (!tls_.rawCmd(usb_, kResetBlob, sizeof(kResetBlob), rsp, 15000, errorOut) ||
        !checkStatus(rsp, "factoryReset reset_blob", errorOut)) {
        return false;
    }

    log("validity00ab: factoryReset step 2/3 wiping flash partition table (cmd 0x10)");
    uint8_t cmd10[1 + 0x61] {};
    cmd10[0] = 0x10U;
    if (!tls_.rawCmd(usb_, cmd10, sizeof(cmd10), rsp, 15000, errorOut) ||
        !checkStatus(rsp, "factoryReset cmd 0x10", errorOut)) {
        return false;
    }

    log("validity00ab: factoryReset step 3/3 rebooting sensor");
    (void)reboot(nullptr);
    return true;
}

bool ValidityProto::initFlashAndPair(std::string *errorOut) {
    tls_.reset();

    FlashInfo info {};
    if (!getFlashInfo(info, errorOut))
        return false;

    if (!info.partitions.empty()) {
        if (errorOut) {
            *errorOut = "Sensor flash already has " + std::to_string(info.partitions.size()) +
                        " partition(s); run factory-reset first";
        }
        return false;
    }

    log("validity00ab: initFlashAndPair detected blank flash IC " + info.icName +
        " (" + std::to_string(info.size) + " bytes)");

    std::vector<uint8_t> rsp;
    if (!tls_.rawCmd(usb_, kResetBlob, sizeof(kResetBlob), rsp, 15000, errorOut) ||
        !checkStatus(rsp, "initFlash reset_blob", errorOut)) {
        return false;
    }

    uint8_t xBE[32] {}, yBE[32] {}, dBE[32] {};
    struct ScopedZero {
        uint8_t *ptr;
        size_t len;
        ~ScopedZero() {
            volatile uint8_t *p = ptr;
            for (size_t i = 0; i < len; ++i)
                p[i] = 0;
        }
    } dScrub {dBE, sizeof(dBE)};
    if (!tls_.generateClientKeypair(xBE, yBE, dBE, errorOut))
        return false;

    auto appendTlv = [](std::vector<uint8_t> &dst, uint16_t id, const uint8_t *buf, size_t len) {
        appendLE16(dst, id);
        appendLE16(dst, static_cast<uint16_t>(len));
        dst.insert(dst.end(), buf, buf + len);
    };

    // TLV 0: flash parameters (<LLxxBx, 12 bytes)
    std::vector<uint8_t> flashParams;
    flashParams.reserve(12);
    appendLE32(flashParams, info.size);
    appendLE32(flashParams, info.sectorSize);
    flashParams.push_back(0x00U);
    flashParams.push_back(0x00U);
    flashParams.push_back(info.sectorEraseCmd);
    flashParams.push_back(0x00U);

    // TLV 1: 5 serialized PartitionInfo structs (48 bytes each) + 256-byte partition_signature
    std::vector<uint8_t> partBuf;
    partBuf.reserve(5U * 48U + sizeof(kPartitionSignature));
    for (const auto &p : kDefaultFlashLayout) {
        std::vector<uint8_t> hdr;
        hdr.reserve(12);
        hdr.push_back(p.id);
        hdr.push_back(p.type);
        appendLE16(hdr, p.accessLvl);
        appendLE32(hdr, p.offset);
        appendLE32(hdr, p.size);

        uint8_t digest[32] {};
        CC_SHA256(hdr.data(), static_cast<CC_LONG>(hdr.size()), digest);

        partBuf.insert(partBuf.end(), hdr.begin(), hdr.end());
        partBuf.insert(partBuf.end(), 4U, 0x00U);
        partBuf.insert(partBuf.end(), digest, digest + 32);
    }
    partBuf.insert(partBuf.end(), kPartitionSignature, kPartitionSignature + sizeof(kPartitionSignature));

    // TLV 5: HS-signed client certificate (444 bytes)
    std::vector<uint8_t> hsCert;
    if (!tls_.buildHsSignedCert(xBE, yBE, hsCert, errorOut))
        return false;

    std::vector<uint8_t> cmd4f;
    cmd4f.reserve(16 + flashParams.size() + partBuf.size() + hsCert.size() + sizeof(kCrtHardcoded));
    cmd4f.push_back(0x4FU);
    cmd4f.push_back(0x00U);
    cmd4f.push_back(0x00U);
    cmd4f.push_back(0x00U);
    cmd4f.push_back(0x00U);
    appendTlv(cmd4f, 0U, flashParams.data(), flashParams.size());
    appendTlv(cmd4f, 1U, partBuf.data(), partBuf.size());
    appendTlv(cmd4f, 5U, hsCert.data(), hsCert.size());
    appendTlv(cmd4f, 3U, kCrtHardcoded, sizeof(kCrtHardcoded));

    log("validity00ab: initFlashAndPair partitioning flash & requesting signed TLS cert (cmd 0x4F)");
    if (!tls_.rawCmd(usb_, cmd4f.data(), cmd4f.size(), rsp, 15000, errorOut) ||
        !checkStatus(rsp, "initFlash cmd 0x4F", errorOut)) {
        return false;
    }
    if (rsp.size() < 6U) {
        if (errorOut)
            *errorOut = "initFlash cmd 0x4F response too short";
        return false;
    }
    const uint32_t crtLen = readLE32(rsp.data() + 2);
    if (crtLen == 0 || 6U + crtLen > rsp.size()) {
        if (errorOut)
            *errorOut = "initFlash cmd 0x4F returned invalid TLS certificate length";
        return false;
    }
    tls_.setClientCert(rsp.data() + 6, crtLen);

    if (!getRomInfo(romInfo_, errorOut))
        return false;

    log("validity00ab: initFlashAndPair requesting sensor ECDH keypair (cmd 0x50)");
    const uint8_t cmd50 = 0x50U;
    bool ok50 = tls_.rawCmd(usb_, &cmd50, 1, rsp, 15000, errorOut) &&
                checkStatus(rsp, "initFlash cmd 0x50", errorOut);
    (void)callCleanups(nullptr);
    if (!ok50)
        return false;

    if (rsp.size() < 6U + 400U) {
        if (errorOut)
            *errorOut = "initFlash cmd 0x50 response too short";
        return false;
    }
    const uint32_t bodyLen = readLE32(rsp.data() + 2);
    if (rsp.size() - 2U != bodyLen || bodyLen < 4U + 400U) {
        if (errorOut)
            *errorOut = "initFlash cmd 0x50 length mismatch";
        return false;
    }
    const size_t zeroEnd = rsp.size() - 400U;
    for (size_t i = 6U; i < zeroEnd; i++) {
        if (rsp[i] != 0x00U) {
            if (errorOut)
                *errorOut = "initFlash cmd 0x50 unexpected non-zero padding before ECDH blob";
            return false;
        }
    }
    std::vector<uint8_t> ecdhBlob(rsp.data() + zeroEnd, rsp.data() + rsp.size());
    if (!tls_.loadEcdhBlob(ecdhBlob, errorOut))
        return false;

    std::vector<uint8_t> privBlob;
    if (!tls_.encryptClientPrivateKey(xBE, yBE, dBE, privBlob, errorOut))
        return false;
    if (!tls_.loadPrivBlob(privBlob, errorOut))
        return false;

    log("validity00ab: initFlashAndPair opening newly paired TLS session");
    if (!tls_.open(usb_, errorOut))
        return false;

    log("validity00ab: initFlashAndPair erasing partitions 1, 2, 5, 6, 4");
    const uint8_t eraseOrder[5] = {1U, 2U, 5U, 6U, 4U};
    for (uint8_t partId : eraseOrder) {
        if (!eraseFlash(partId, errorOut))
            return false;
    }

    std::vector<uint8_t> tlsFlash;
    if (!tls_.makeTlsFlash(tlsFlash, errorOut))
        return false;

    log("validity00ab: initFlashAndPair writing TLS credentials to partition 1");
    if (!writeFlashAll(1U, 0U, tlsFlash, errorOut))
        return false;

    log("validity00ab: initFlashAndPair complete; rebooting sensor");
    (void)reboot(nullptr);
    return true;
}

bool ValidityProto::glowStartScan(std::string *errorOut) {
    std::vector<uint8_t> rsp;
    return tls_.cmd(usb_, kGlowStartScan, sizeof(kGlowStartScan), rsp, 3000, errorOut) &&
           checkStatus(rsp, "glowStartScan", errorOut);
}

bool ValidityProto::glowEndScan(std::string *errorOut) {
    std::vector<uint8_t> rsp;
    return tls_.cmd(usb_, kGlowEndScan, sizeof(kGlowEndScan), rsp, 3000, errorOut) &&
           checkStatus(rsp, "glowEndScan", errorOut);
}

CaptureResult ValidityProto::capture(CaptureMode mode, FingerEventFn onFingerDown) {
    CaptureResult res {};
    auto stopCapture = [&]() {
        const uint8_t cmd04[1] = {0x04};
        std::vector<uint8_t> ignore;
        (void)tls_.cmd(usb_, cmd04, 1, ignore, 2000, nullptr);
    };

    std::vector<uint8_t> fallbackCmd02;
    const std::vector<uint8_t> *cmd02Ptr = nullptr;
    if (mode == CaptureMode::Identify && !cachedCmd02Identify_.empty()) {
        cmd02Ptr = &cachedCmd02Identify_;
    } else if (mode == CaptureMode::Enroll && !cachedCmd02Enroll_.empty()) {
        cmd02Ptr = &cachedCmd02Enroll_;
    } else {
        fallbackCmd02 = buildCmd02(mode);
        cmd02Ptr = &fallbackCmd02;
    }
    std::vector<uint8_t> rsp;
    if (!tls_.cmd(usb_, *cmd02Ptr, rsp, 5000, &res.error) || !checkStatus(rsp, "capture cmd02", &res.error)) {
        stopCapture();
        return res;
    }

    // 1. Wait for start ack (b[0] == 0)
    std::vector<uint8_t> pkt;
    if (!waitInterrupt(pkt, 5000, res.cancelled, &res.error)) {
        stopCapture();
        return res;
    }
    if (pkt.empty() || pkt[0] != 0x00U) {
        res.error = "Unexpected start interrupt packet";
        stopCapture();
        return res;
    }

    // 2. Wait for finger detected (b[0] == 2) or direct capture event (b[0] == 3 on 0xd51/0x969)
    std::vector<uint8_t> savedPkt;
    bool fingerDownFired = false;
    while (true) {
        if (!waitInterrupt(pkt, 0, res.cancelled, &res.error)) {
            stopCapture();
            return res;
        }
        if (pkt.empty())
            continue;
        if (pkt[0] == 0x02U) {
            if (onFingerDown) {
                onFingerDown();
                fingerDownFired = true;
            }
            break;
        }
        if (pkt[0] == 0x03U && (devInfo_.realType == 0x0D51U || devInfo_.realType == 0x0969U || devInfo_.realType == 0x0070U)) {
            // Defer onFingerDown until getPrgStatus2 confirms scanError == 0:
            // 0xd51/0x0070 sensors can emit ghost 0x03 interrupts with non-zero scanError
            // on baseline drift / ambient noise; firing FingerDown eagerly wakes the display.
            savedPkt = pkt;
            break;
        }
    }

    // 3. Wait for capture complete (b[0] == 3 && (b[2] & 4))
    while (true) {
        if (!savedPkt.empty()) {
            pkt = std::move(savedPkt);
            savedPkt.clear();
        } else {
            if (!waitInterrupt(pkt, 10000, res.cancelled, &res.error)) {
                stopCapture();
                return res;
            }
        }
        if (pkt.size() < 3 || pkt[0] != 0x03U) {
            res.error = "Unexpected interrupt during capture completion";
            stopCapture();
            return res;
        }
        if ((pkt[2] & 0x04U) != 0)
            break;
    }

    // 4. Read capture status (cmd 51 00 20 00 00)
    const uint8_t prg2[5] = {0x51, 0x00, 0x20, 0x00, 0x00};
    std::vector<uint8_t> stRsp;
    if (!tls_.cmd(usb_, prg2, sizeof(prg2), stRsp, 5000, &res.error)) {
        stopCapture();
        return res;
    }

    if (stRsp.size() >= 2 && readLE16(stRsp.data()) == 0x0007U) {
        res.noFinger = true;
        stopCapture();
        return res;
    }

    if (!checkStatus(stRsp, "getPrgStatus2", &res.error)) {
        stopCapture();
        return res;
    }

    if (stRsp.size() < 2 + 4 + 12) {
        res.error = "Truncated getPrgStatus2 payload";
        stopCapture();
        return res;
    }

    uint32_t payloadLen = readLE32(stRsp.data() + 2);
    if (6 + payloadLen != stRsp.size() || payloadLen < 12) {
        res.error = "getPrgStatus2 length mismatch";
        stopCapture();
        return res;
    }

    const uint8_t *p = stRsp.data() + 6;
    res.x = readLE16(p + 0);
    res.y = readLE16(p + 2);
    res.w1 = readLE16(p + 4);
    res.w2 = readLE16(p + 6);
    res.scanError = readLE32(p + 8);
    stopCapture();

    if (res.scanError != 0) {
        char buf[64];
        snprintf(buf, sizeof(buf), "Sensor scan quality error 0x%04x", res.scanError);
        res.error = buf;
        return res;
    }

    if (!fingerDownFired && onFingerDown)
        onFingerDown();

    res.ok = true;
    return res;
}

MatchResult ValidityProto::matchFinger(uint16_t storageDbId,
                                       uint16_t userDbId,
                                       uint8_t subtypeFilter) {
    MatchResult res {};
    uint32_t matchHandle = 0;
    auto cleanup = [&]() {
        const uint8_t cmd62[5] = {
            0x62,
            static_cast<uint8_t>(matchHandle & 0xFFU),
            static_cast<uint8_t>((matchHandle >> 8) & 0xFFU),
            static_cast<uint8_t>((matchHandle >> 16) & 0xFFU),
            static_cast<uint8_t>((matchHandle >> 24) & 0xFFU)
        };
        std::vector<uint8_t> ignore;
        (void)tls_.cmd(usb_, cmd62, sizeof(cmd62), ignore, 2000, nullptr);
    };

    // CmdMatch5E wire layout (13 bytes, LE):
    //   [0]=0x5E, [1]=mode(0x02), [2]=subtype(0xFF=any),
    //   [3..4]=storageDbId (0=any), [5..6]=userDbId (0=any),
    //   [7..8]=flags(0x0001), [9..12]=payloadLen(0).
    const uint8_t cmd5e[13] = {
        0x5E,
        0x02,
        subtypeFilter,
        static_cast<uint8_t>(storageDbId & 0xFFU),
        static_cast<uint8_t>((storageDbId >> 8) & 0xFFU),
        static_cast<uint8_t>(userDbId & 0xFFU),
        static_cast<uint8_t>((userDbId >> 8) & 0xFFU),
        0x01, 0x00,
        0x00, 0x00, 0x00, 0x00
    };
    std::vector<uint8_t> rsp;
    if (!tls_.cmd(usb_, cmd5e, sizeof(cmd5e), rsp, 5000, &res.error) ||
        !checkStatus(rsp, "matchFinger", &res.error)) {
        cleanup();
        return res;
    }
    if (rsp.size() >= 6) {
        matchHandle = readLE32(rsp.data() + 2);
    }

    std::vector<uint8_t> pkt;
    if (!waitInterrupt(pkt, 10000, res.cancelled, &res.error)) {
        cleanup();
        return res;
    }

    // Known clean no-match packets on 0xd51 / 0x969.
    // Per Windows driver vfmAuth.c, error 0x0431 (mapped to 0xCA) closes the match session on-chip,
    // so cmd 0x62 cleanup is skipped for kNoMatch3 to save a TLS round-trip.
    static const uint8_t kNoMatch1[5] = {0x04, 0x00, 0x01, 0x00, 0xDB};
    static const uint8_t kNoMatch2[5] = {0x05, 0x00, 0x01, 0x00, 0xDB};
    static const uint8_t kNoMatch3[5] = {0x05, 0x00, 0x31, 0x04, 0xDB};
    if (pkt.size() == 5 && memcmp(pkt.data(), kNoMatch3, 5) == 0) {
        res.noMatch = true;
        return res;
    }
    if (pkt.size() == 5 &&
        (memcmp(pkt.data(), kNoMatch1, 5) == 0 ||
         memcmp(pkt.data(), kNoMatch2, 5) == 0)) {
        res.noMatch = true;
        cleanup();
        return res;
    }

    if (pkt.empty() || pkt[0] != 0x03U) {
        res.noMatch = true;
        cleanup();
        return res;
    }

    const uint8_t cmd60[5] = {
        0x60,
        static_cast<uint8_t>(matchHandle & 0xFFU),
        static_cast<uint8_t>((matchHandle >> 8) & 0xFFU),
        static_cast<uint8_t>((matchHandle >> 16) & 0xFFU),
        static_cast<uint8_t>((matchHandle >> 24) & 0xFFU)
    };
    std::vector<uint8_t> mrsp;
    if (!tls_.cmd(usb_, cmd60, sizeof(cmd60), mrsp, 5000, &res.error) ||
        !checkStatus(mrsp, "matchResult", &res.error)) {
        cleanup();
        return res;
    }

    if (mrsp.size() < 4) {
        res.error = "Short match result response";
        cleanup();
        return res;
    }

    uint16_t dictLen = readLE16(mrsp.data() + 2);
    if (4 + dictLen > mrsp.size()) {
        res.error = "Match result dictionary length mismatch";
        cleanup();
        return res;
    }

    bool gotUser = false, gotSubtype = false;
    size_t pos = 4;
    const size_t end = 4 + dictLen;
    while (pos + 4 <= end) {
        uint16_t t = readLE16(mrsp.data() + pos);
        uint16_t l = readLE16(mrsp.data() + pos + 2);
        pos += 4;
        if (pos + l > end)
            break;
        if (t == 1 && l >= 4) {
            res.userId = readLE32(mrsp.data() + pos);
            gotUser = true;
        } else if (t == 3 && l >= 2) {
            res.subtype = readLE16(mrsp.data() + pos);
            gotSubtype = true;
        } else if (t == 4) {
            res.hash.assign(mrsp.data() + pos, mrsp.data() + pos + l);
        }
        pos += l;
    }

    cleanup();
    if (!gotUser || !gotSubtype) {
        res.noMatch = true;
        return res;
    }
    res.matched = true;
    return res;
}

bool ValidityProto::createEnrollment(std::string *errorOut) {
    const uint8_t cmd[5] = {0x69, 0x01, 0x00, 0x00, 0x00};
    std::vector<uint8_t> rsp;
    return tls_.cmd(usb_, cmd, sizeof(cmd), rsp, 5000, errorOut) &&
           checkStatus(rsp, "createEnrollment", errorOut);
}

bool ValidityProto::enrollmentUpdateStart(uint32_t &keyInOut, std::string *errorOut) {
    std::vector<uint8_t> cmd;
    cmd.push_back(0x68);
    appendLE32(cmd, keyInOut);
    appendLE32(cmd, 0);

    std::vector<uint8_t> rsp;
    if (!tls_.cmd(usb_, cmd, rsp, 5000, errorOut) || !checkStatus(rsp, "enrollmentUpdateStart", errorOut))
        return false;
    if (rsp.size() < 6) {
        if (errorOut)
            *errorOut = "enrollmentUpdateStart response too short";
        return false;
    }
    keyInOut = readLE32(rsp.data() + 2);

    std::vector<uint8_t> pkt;
    bool cancelled = false;
    return waitInterrupt(pkt, 10000, cancelled, errorOut) && !cancelled;
}

bool ValidityProto::enrollmentUpdateEnd(std::string *errorOut) {
    const uint8_t cmd[5] = {0x69, 0x00, 0x00, 0x00, 0x00};
    std::vector<uint8_t> rsp;
    return tls_.cmd(usb_, cmd, sizeof(cmd), rsp, 5000, errorOut) &&
           checkStatus(rsp, "enrollmentUpdateEnd", errorOut);
}

EnrollStepResult ValidityProto::appendNewImage(const std::vector<uint8_t> &prevTemplate) {
    EnrollStepResult res {};
    auto runUpdate = [&](std::vector<uint8_t> &outBody) -> bool {
        if (!writeEnable(&res.error))
            return false;
        std::vector<uint8_t> cmd;
        cmd.reserve(1 + prevTemplate.size());
        cmd.push_back(0x6B);
        cmd.insert(cmd.end(), prevTemplate.begin(), prevTemplate.end());
        std::vector<uint8_t> rsp;
        bool ok = tls_.cmd(usb_, cmd, rsp, 10000, &res.error) && checkStatus(rsp, "enrollmentUpdate", &res.error);
        std::string ignore;
        (void)callCleanups(&ignore);
        if (!ok)
            return false;
        outBody.assign(rsp.begin() + 2, rsp.end());
        return true;
    };

    std::vector<uint8_t> firstBody;
    if (!runUpdate(firstBody))
        return res;

    std::vector<uint8_t> pkt;
    if (!waitInterrupt(pkt, 10000, res.cancelled, &res.error))
        return res;

    std::vector<uint8_t> body;
    if (!runUpdate(body))
        return res;

    if (body.size() < 2) {
        res.error = "enrollmentUpdate response too short";
        return res;
    }
    uint16_t payloadLen = readLE16(body.data());
    if (2 + payloadLen != body.size()) {
        res.error = "enrollmentUpdate payload length mismatch";
        return res;
    }

    constexpr size_t kMagicLen = 0x38;
    size_t pos = 2;
    while (pos + 4 <= body.size()) {
        uint16_t tag = readLE16(body.data() + pos);
        uint16_t l = readLE16(body.data() + pos + 2);
        if (pos + kMagicLen + l > body.size())
            break;
        if (tag == 0) {
            res.templateData.assign(body.data() + pos, body.data() + pos + kMagicLen + l);
        } else if (tag == 1) {
            res.header.assign(body.data() + pos + kMagicLen, body.data() + pos + kMagicLen + l);
        } else if (tag == 3) {
            res.tid.assign(body.data() + pos + kMagicLen, body.data() + pos + kMagicLen + l);
        }
        pos += kMagicLen + l;
    }

    res.ok = true;
    res.completed = !res.tid.empty();
    return res;
}

std::vector<uint8_t> ValidityProto::makeFingerData(uint16_t subtype,
                                                   const std::vector<uint8_t> &templateData,
                                                   const std::vector<uint8_t> &tid) {
    std::vector<uint8_t> inner;
    appendLE16(inner, 1);
    appendLE16(inner, static_cast<uint16_t>(templateData.size()));
    inner.insert(inner.end(), templateData.begin(), templateData.end());

    appendLE16(inner, 2);
    appendLE16(inner, static_cast<uint16_t>(tid.size()));
    inner.insert(inner.end(), tid.begin(), tid.end());

    std::vector<uint8_t> tinfo;
    appendLE16(tinfo, subtype);
    appendLE16(tinfo, 3);
    appendLE16(tinfo, static_cast<uint16_t>(inner.size()));
    appendLE16(tinfo, 0x20U);
    tinfo.insert(tinfo.end(), inner.begin(), inner.end());
    tinfo.insert(tinfo.end(), 0x20U, 0x00);
    return tinfo;
}

bool ValidityProto::commitEnrolledFinger(const std::vector<uint8_t> &identityBytes,
                                         uint16_t subtype,
                                         const std::vector<uint8_t> &finalTemplate,
                                         const std::vector<uint8_t> &tid,
                                         uint16_t &userDbIdOut,
                                         uint16_t &fingerDbIdOut,
                                         std::string *errorOut) {
    std::vector<uint8_t> tinfo = makeFingerData(subtype, finalTemplate, tid);

    UserRecord existing;
    bool found = false;
    if (!lookupUser(identityBytes, existing, found, errorOut))
        return false;

    uint16_t usrId = 0;
    if (!found) {
        if (!newUser(identityBytes, usrId, errorOut))
            return false;
    } else {
        for (const auto &f : existing.fingers) {
            if (f.subtype == subtype) {
                (void)delRecord(f.dbid, nullptr);
            }
        }
        usrId = existing.dbid;
    }

    uint16_t recId = 0;
    if (!newFinger(usrId, tinfo, recId, errorOut))
        return false;

    std::vector<uint8_t> pkt;
    bool cancelled = false;
    (void)waitInterrupt(pkt, 5000, cancelled, nullptr);
    (void)glowEndScan(nullptr);

    userDbIdOut = usrId;
    fingerDbIdOut = recId;
    return true;
}

bool ValidityProto::getUserStorage(
    const std::string &name, UserStorage &storageOut, bool &foundOut, std::string *errorOut) {
    foundOut = false;
    std::vector<uint8_t> cmd;
    cmd.push_back(0x4B);
    appendLE16(cmd, 0);
    const uint16_t nameLen = name.empty() ? 0U : static_cast<uint16_t>(name.size() + 1);
    appendLE16(cmd, nameLen);
    if (!name.empty()) {
        cmd.insert(cmd.end(), name.begin(), name.end());
        cmd.push_back(0x00);
    }

    std::vector<uint8_t> rsp;
    if (!tls_.cmd(usb_, cmd, rsp, 5000, errorOut))
        return false;
    if (rsp.size() >= 2 && readLE16(rsp.data()) == 0x04B3U)
        return true; // Not found
    if (!checkStatus(rsp, "getUserStorage", errorOut))
        return false;
    if (rsp.size() < 10) {
        if (errorOut)
            *errorOut = "getUserStorage response too short";
        return false;
    }

    storageOut.dbid = readLE16(rsp.data() + 2);
    uint16_t userCnt = readLE16(rsp.data() + 4);
    uint16_t nsz = readLE16(rsp.data() + 6);
    storageOut.userDbids.clear();

    size_t pos = 10;
    for (uint16_t i = 0; i < userCnt && pos + 4 <= rsp.size(); i++) {
        storageOut.userDbids.push_back(readLE16(rsp.data() + pos));
        pos += 4;
    }
    if (pos + nsz <= rsp.size()) {
        storageOut.name.assign(reinterpret_cast<const char *>(rsp.data() + pos), nsz);
        while (!storageOut.name.empty() && storageOut.name.back() == '\0')
            storageOut.name.pop_back();
    }
    foundOut = true;
    return true;
}

bool ValidityProto::ensureUserStorage(uint16_t &storageDbIdOut, std::string *errorOut) {
    UserStorage stg;
    bool found = false;
    if (!getUserStorage("StgWindsor", stg, found, errorOut))
        return false;
    if (found) {
        storageDbIdOut = stg.dbid;
        return true;
    }
    const char kName[] = "StgWindsor";
    std::vector<uint8_t> data(kName, kName + sizeof(kName)); // includes NUL
    return newRecord(1, 4, 3, data, storageDbIdOut, errorOut);
}

bool ValidityProto::getDbInfo(DbInfo &infoOut, std::string *errorOut) {
    const uint8_t c[1] = {0x45};
    std::vector<uint8_t> rsp;
    if (!tls_.cmd(usb_, c, 1, rsp, 5000, errorOut) || !checkStatus(rsp, "dbInfo", errorOut))
        return false;
    if (rsp.size() < 2 + 0x18) {
        if (errorOut)
            *errorOut = "dbInfo response too short";
        return false;
    }
    const uint8_t *p = rsp.data() + 2;
    infoOut.total = readLE32(p + 8);
    infoOut.used = readLE32(p + 12);
    infoOut.free = readLE32(p + 16);
    infoOut.records = readLE16(p + 20);
    uint16_t nroots = readLE16(p + 22);
    infoOut.roots.clear();
    size_t pos = 2 + 0x18;
    for (uint16_t i = 0; i < nroots && pos + 2 <= rsp.size(); i++) {
        infoOut.roots.push_back(readLE16(rsp.data() + pos));
        pos += 2;
    }
    return true;
}

bool ValidityProto::newRecord(uint16_t parent,
                              uint16_t type,
                              uint16_t storage,
                              const std::vector<uint8_t> &data,
                              uint16_t &recIdOut,
                              std::string *errorOut) {
    DbInfo info;
    if (!getDbInfo(info, errorOut))
        return false;
    if (info.free < data.size() + 64) {
        char buf[192];
        snprintf(buf, sizeof(buf),
                 "On-chip database partition full (free=%u bytes, need ~%zu)",
                 info.free, data.size() + 64);
        if (errorOut)
            *errorOut = buf;
        return false;
    }
    if (!writeEnable(errorOut))
        return false;

    std::vector<uint8_t> cmd;
    cmd.reserve(9 + data.size());
    cmd.push_back(0x47);
    appendLE16(cmd, parent);
    appendLE16(cmd, type);
    appendLE16(cmd, storage);
    appendLE16(cmd, static_cast<uint16_t>(data.size()));
    cmd.insert(cmd.end(), data.begin(), data.end());

    std::vector<uint8_t> rsp;
    bool ok = tls_.cmd(usb_, cmd, rsp, 10000, errorOut) && checkStatus(rsp, "newRecord", errorOut);
    std::string ignore;
    (void)callCleanups(&ignore);
    if (!ok)
        return false;
    if (rsp.size() < 4) {
        if (errorOut)
            *errorOut = "newRecord response missing recid";
        return false;
    }
    recIdOut = readLE16(rsp.data() + 2);
    return true;
}

bool ValidityProto::delRecord(uint16_t dbid, std::string *errorOut) {
    if (!writeEnable(errorOut))
        return false;
    std::vector<uint8_t> cmd;
    cmd.push_back(0x48);
    appendLE16(cmd, dbid);

    std::vector<uint8_t> rsp;
    bool ok = tls_.cmd(usb_, cmd, rsp, 10000, errorOut) && checkStatus(rsp, "delRecord", errorOut);
    std::string ignore;
    (void)callCleanups(&ignore);
    return ok;
}

static bool parseUserResponse(const std::vector<uint8_t> &rsp, UserRecord &out, std::string *errorOut) {
    if (rsp.size() < 10) {
        if (errorOut)
            *errorOut = "User response too short";
        return false;
    }
    out.dbid = readLE16(rsp.data() + 2);
    uint16_t fingerCnt = readLE16(rsp.data() + 4);
    uint16_t idSz = readLE16(rsp.data() + 8);
    out.fingers.clear();

    size_t pos = 10;
    for (uint16_t i = 0; i < fingerCnt && pos + 8 <= rsp.size(); i++) {
        FingerRecord f;
        f.dbid = readLE16(rsp.data() + pos);
        f.subtype = readLE16(rsp.data() + pos + 2);
        f.storage = readLE16(rsp.data() + pos + 4);
        f.valueSize = readLE16(rsp.data() + pos + 6);
        out.fingers.push_back(f);
        pos += 8;
    }
    if (pos + idSz <= rsp.size())
        out.identityBytes.assign(rsp.data() + pos, rsp.data() + pos + idSz);
    return true;
}

bool ValidityProto::lookupUser(
    const std::vector<uint8_t> &identityBytes, UserRecord &userOut, bool &foundOut, std::string *errorOut) {
    foundOut = false;
    uint16_t stgId = 0;
    if (!ensureUserStorage(stgId, errorOut))
        return false;

    std::vector<uint8_t> cmd;
    cmd.reserve(7 + identityBytes.size());
    cmd.push_back(0x4A);
    appendLE16(cmd, 0);
    appendLE16(cmd, stgId);
    appendLE16(cmd, static_cast<uint16_t>(identityBytes.size()));
    cmd.insert(cmd.end(), identityBytes.begin(), identityBytes.end());

    std::vector<uint8_t> rsp;
    if (!tls_.cmd(usb_, cmd, rsp, 5000, errorOut))
        return false;
    if (rsp.size() >= 2 && readLE16(rsp.data()) == 0x04B3U)
        return true; // Not found
    if (!checkStatus(rsp, "lookupUser", errorOut))
        return false;
    if (!parseUserResponse(rsp, userOut, errorOut))
        return false;
    foundOut = true;
    return true;
}

bool ValidityProto::getUser(uint16_t userDbId, UserRecord &userOut, std::string *errorOut) {
    std::vector<uint8_t> cmd;
    cmd.push_back(0x4A);
    appendLE16(cmd, userDbId);
    appendLE16(cmd, 0);
    appendLE16(cmd, 0);

    std::vector<uint8_t> rsp;
    if (!tls_.cmd(usb_, cmd, rsp, 5000, errorOut) || !checkStatus(rsp, "getUser", errorOut))
        return false;
    return parseUserResponse(rsp, userOut, errorOut);
}

bool ValidityProto::newUser(const std::vector<uint8_t> &identityBytes, uint16_t &userDbIdOut, std::string *errorOut) {
    uint16_t stgId = 0;
    if (!ensureUserStorage(stgId, errorOut))
        return false;
    return newRecord(stgId, 5, stgId, identityBytes, userDbIdOut, errorOut);
}

bool ValidityProto::newFinger(
    uint16_t userDbId, const std::vector<uint8_t> &fingerData, uint16_t &fingerDbIdOut, std::string *errorOut) {
    uint16_t stgId = 0;
    if (!ensureUserStorage(stgId, errorOut))
        return false;
    return newRecord(userDbId, 0x0BU, stgId, fingerData, fingerDbIdOut, errorOut);
}

std::vector<uint8_t> ValidityProto::makeMacOsIdentityBytes(uint32_t uid) {
    // Windows SID binary layout:
    // rev(1)=1, subAuthCount(1)=5, authority(6 BE)=5, subAuths(5x u32 LE): 21, NTID, touc, hid1, uid
    std::vector<uint8_t> sid;
    sid.push_back(1);
    sid.push_back(5);
    sid.push_back(0);
    sid.push_back(0);
    sid.push_back(0);
    sid.push_back(0);
    sid.push_back(0);
    sid.push_back(5);
    appendLE32(sid, 21U);
    appendLE32(sid, kMacSidAuth1);
    appendLE32(sid, kMacSidAuth2);
    appendLE32(sid, kMacSidAuth3);
    appendLE32(sid, uid);

    std::vector<uint8_t> out;
    appendLE32(out, 3U); // SID identity type
    appendLE32(out, static_cast<uint32_t>(sid.size()));
    out.insert(out.end(), sid.begin(), sid.end());
    if (out.size() < 0x4CU)
        out.resize(0x4CU, 0x00);
    return out;
}

bool ValidityProto::isMacOsIdentityBytes(const std::vector<uint8_t> &identityBytes) {
    if (identityBytes.size() < 36)
        return false;
    if (readLE32(identityBytes.data()) != 3U)
        return false;
    if (readLE32(identityBytes.data() + 4) < 28U)
        return false;
    const uint8_t *sid = identityBytes.data() + 8;
    if (sid[0] != 1 || sid[1] != 5 || sid[7] != 5)
        return false;
    return readLE32(sid + 8) == 21U && readLE32(sid + 12) == kMacSidAuth1 &&
           readLE32(sid + 16) == kMacSidAuth2 && readLE32(sid + 20) == kMacSidAuth3;
}

} // namespace validity00ab
