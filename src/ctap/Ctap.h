#pragma once

#include "../util/Bytes.h"
#include "Types.h"

namespace fido2 {
class Authenticator;
}  // namespace fido2

namespace ctap {

// Decodes one CTAP2 request ({1: command, 2: parameters}) and forwards it to
// the matching Authenticator method. `response` is cleared on entry and is only
// populated by methods that produce a CBOR payload. Parsing errors are detected
// before the authenticator is invoked.
Status dispatch(util::ByteSpan request, util::Bytes& response,
                fido2::Authenticator& authenticator);

// Encodes the complete authenticatorGetInfo response into `response`.
// Implemented in GetInfo.cpp so the authenticator stays a thin façade.
Status encodeGetInfo(util::Bytes& response);

}  // namespace ctap
