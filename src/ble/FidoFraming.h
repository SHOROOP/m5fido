#pragma once

#include <cstddef>
#include <cstdint>

#include "../util/Bytes.h"

namespace fido_ble {

// CTAP2-over-BLE transport commands (FIDO BLE spec). Every command byte already
// has its most significant bit set, which is what distinguishes an initiating
// fragment from a continuation fragment on the wire.
constexpr uint8_t CMD_PING = 0x81;
constexpr uint8_t CMD_KEEPALIVE = 0x82;
constexpr uint8_t CMD_MSG = 0x83;
constexpr uint8_t CMD_CANCEL = 0xBE;
constexpr uint8_t CMD_ERROR = 0xBF;

// CTAP2 KEEPALIVE status bytes (spec section 6.2.3).
constexpr uint8_t kKeepaliveProcessing = 0x01;
constexpr uint8_t kKeepaliveUpNeeded = 0x02;
// Matches ctap::Status::KEEPALIVE_CANCEL; sent when a host CANCEL closes a prompt.
constexpr uint8_t kKeepaliveCancel = 0x2D;

// Maximum size of a single control point write (initiating or continuation).
constexpr size_t CONTROL_POINT_LENGTH = 512;

// Largest CTAP2 message this device accepts, in bytes.
constexpr size_t MAX_MESSAGE_SIZE = 4096;

// Reassembles a CTAP2-over-BLE message from an initiating fragment plus zero or
// more continuation fragments.
//
// Initiating fragment layout: byte 0 is `0x80 | cmd`, bytes 1-2 are the total
// payload length big-endian, payload data starts at byte 3. Continuation
// fragment layout: byte 0 is the sequence number (0..0x7f, wrapping), payload
// data starts at byte 1. The first continuation of a message uses seq 0.
//
// Frames longer than CONTROL_POINT_LENGTH are rejected. init() starts a new
// message and discards any previously assembled state.
class FrameAssembler {
 public:
  explicit FrameAssembler(size_t maxMessageSize = MAX_MESSAGE_SIZE);

  // Parses an initiating fragment. Returns false on a malformed frame, a
  // continuation frame, an oversized frame, or a declared length above the
  // configured maximum. The assembler is left uninitialized on failure.
  bool init(util::ByteSpan frame);

  // Appends a continuation fragment. Returns false before init(), after the
  // message is complete, on an oversized frame, or when the sequence number
  // does not match the expected value. A rejected fragment does not modify the
  // assembled payload.
  bool append(util::ByteSpan frame);

  bool complete() const;
  uint8_t cmd() const;
  util::Bytes payload() const;
  void reset();

 private:
  size_t maxMessageSize_;
  bool initialized_ = false;
  bool complete_ = false;
  uint8_t cmd_ = 0;
  size_t declaredLength_ = 0;
  uint8_t expectedSeq_ = 0;
  util::Bytes buffer_;
};

// Splits a payload into an initiating fragment followed by continuation
// fragments, concatenated back-to-back in a single buffer. `frameSize` is the
// on-air fragment size (control point write length); it must be at least 4 for
// a non-empty payload so that the initiating fragment can carry data, and at
// most CONTROL_POINT_LENGTH. Returns an empty buffer if the payload exceeds
// MAX_MESSAGE_SIZE or if `frameSize` is outside those bounds.
util::Bytes splitFrame(uint8_t cmd, util::ByteSpan payload, size_t frameSize);

// Frames one KEEPALIVE status byte as a complete CTAP BLE message. KEEPALIVE
// uses the same initiating-frame header as every other CTAP command; sending
// the raw two bytes `0x82 || status` is malformed and is rejected by Windows.
util::Bytes frameKeepalive(uint8_t status, size_t frameSize);

}  // namespace fido_ble
