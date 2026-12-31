/*
 * Copyright (C) 1996-2023 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

#ifndef SQUID_SRC_SECURITY_ENCRYPTORANSWER_H
#define SQUID_SRC_SECURITY_ENCRYPTORANSWER_H

#include "base/CbcPointer.h"
#include "comm/forward.h"

class ErrorState;

namespace Security {

/// Peer encrypted connection setup results (supplied via a callback).
/// The connection to peer was secured if and only if the error member is nil.
class EncryptorAnswer
{
public:
    EncryptorAnswer(): tunneled(false) {}
    ~EncryptorAnswer(); ///< deletes error if it is still set
    Comm::ConnectionPointer conn; ///< peer connection (secured on success)

    // XXX: Declaring this triggers "use of deleted function" errors, which
    // means that AsyncCalls may copy these objects. Existing code probably
    // avoids those copies, but that may silently change, resulting in lost
    // answer.errors and the corresponding assertion failures (at best).
    // \sa TunnelErrorPointer for a safer solution.
    // EncryptorAnswer(const EncryptorAnswer &) = delete;

    /// answer recipients must clear the error member in order to keep its info
    /// XXX: We should refcount ErrorState instead of cbdata-protecting it.
    CbcPointer<ErrorState> error; ///< problem details (nil on success)

    /// whether we spliced the connections instead of negotiating encryption
    bool tunneled;
};

std::ostream &operator <<(std::ostream &, const EncryptorAnswer &);

} // namespace Security

#endif /* SQUID_SRC_SECURITY_ENCRYPTORANSWER_H */

