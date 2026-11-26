#include "FidoFraming.h"

#include <algorithm>

namespace fido_ble {

namespace {

constexpr size_t INIT_HEADER_SIZE = 3;
constexpr size_t CONT_HEADER_SIZE = 1;
constexpr uint8_t SEQ_MASK = 0x7F;

}  // namespace

FrameAssembler::FrameAssembler(size_t maxMessageSize)
    : maxMessageSize_(maxMessageSize) {}

void FrameAssembler::reset() {
  initialized_ = false;
  complete_ = false;
  cmd_ = 0;
  declaredLength_ = 0;
  expectedSeq_ = 0;
  buffer_.clear();
}

bool FrameAssembler::init(util::ByteSpan frame) {
  reset();

  if (frame.data == nullptr || frame.size < INIT_HEADER_SIZE) {
    return false;
  }
  if (frame.size > CONTROL_POINT_LENGTH) {
    return false;
  }
  // A continuation fragment has the most significant bit clear.
  if ((frame.data[0] & 0x80) == 0) {
    return false;
  }

  const size_t declared =
      (static_cast<size_t>(frame.data[1]) << 8) | frame.data[2];
  if (declared > maxMessageSize_) {
    return false;
  }

  cmd_ = frame.data[0];
  declaredLength_ = declared;

  const size_t available = frame.size - INIT_HEADER_SIZE;
  const size_t take = std::min(available, declaredLength_);
  buffer_.reserve(declaredLength_);
  buffer_.insert(buffer_.end(), frame.data + INIT_HEADER_SIZE,
                 frame.data + INIT_HEADER_SIZE + take);

  initialized_ = true;
  complete_ = (buffer_.size() == declaredLength_);
  return true;
}

bool FrameAssembler::append(util::ByteSpan frame) {
  if (!initialized_ || complete_) {
    return false;
  }
  if (frame.data == nullptr || frame.size < CONT_HEADER_SIZE) {
    return false;
  }
  if (frame.size > CONTROL_POINT_LENGTH) {
    return false;
  }
  if (frame.data[0] != expectedSeq_) {
    return false;
  }

  const size_t remaining = declaredLength_ - buffer_.size();
  const size_t available = frame.size - CONT_HEADER_SIZE;
  const size_t take = std::min(available, remaining);
  buffer_.insert(buffer_.end(), frame.data + CONT_HEADER_SIZE,
                 frame.data + CONT_HEADER_SIZE + take);

  expectedSeq_ = static_cast<uint8_t>((expectedSeq_ + 1) & SEQ_MASK);
  complete_ = (buffer_.size() == declaredLength_);
  return true;
}

bool FrameAssembler::complete() const { return complete_; }

uint8_t FrameAssembler::cmd() const { return cmd_; }

util::Bytes FrameAssembler::payload() const { return buffer_; }

util::Bytes splitFrame(uint8_t cmd, util::ByteSpan payload, size_t frameSize) {
  util::Bytes frames;

  if (frameSize < INIT_HEADER_SIZE) {
    return frames;
  }
  if (frameSize > CONTROL_POINT_LENGTH) {
    return frames;
  }
  if (payload.size > MAX_MESSAGE_SIZE) {
    return frames;
  }
  if (payload.size > 0 && frameSize <= INIT_HEADER_SIZE) {
    return frames;
  }
  if (payload.data == nullptr && payload.size > 0) {
    return frames;
  }

  frames.reserve(payload.size + INIT_HEADER_SIZE + 1);

  frames.push_back(static_cast<uint8_t>(0x80 | cmd));
  frames.push_back(static_cast<uint8_t>((payload.size >> 8) & 0xFF));
  frames.push_back(static_cast<uint8_t>(payload.size & 0xFF));

  const size_t initTake =
      std::min(payload.size, frameSize - INIT_HEADER_SIZE);
  if (initTake > 0) {
    frames.insert(frames.end(), payload.data, payload.data + initTake);
  }

  size_t offset = initTake;
  uint8_t seq = 0;
  while (offset < payload.size) {
    frames.push_back(seq);
    const size_t take = std::min(payload.size - offset, frameSize - 1);
    frames.insert(frames.end(), payload.data + offset,
                  payload.data + offset + take);
    offset += take;
    seq = static_cast<uint8_t>((seq + 1) & SEQ_MASK);
  }

  return frames;
}

util::Bytes frameKeepalive(uint8_t status, size_t frameSize) {
  const uint8_t payload[1] = {status};
  return splitFrame(CMD_KEEPALIVE, util::ByteSpan(payload, sizeof(payload)),
                    frameSize);
}

}  // namespace fido_ble
