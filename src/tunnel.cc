/*
 * Copyright (C) 1996-2023 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

/* DEBUG: section 26    Secure Sockets Layer Proxy */

#include "squid.h"
#include "acl/FilledChecklist.h"
#include "base/AsyncCallbacks.h"
#include "base/CbcPointer.h"
#include "base/JobWait.h"
#include "base/Raw.h"
#include "BodyPipe.h"
#include "CachePeer.h"
#include "cbdata.h"
#include "client_side.h"
#include "client_side_request.h"
#include "clients/HttpTunneler.h"
#include "clients/ProxyProtocolWriter.h"
#include "comm.h"
#include "comm/Connection.h"
#include "comm/ConnOpener.h"
#include "comm/Read.h"
#include "comm/Write.h"
#include "error/Detail.h"
#include "errorpage.h"
#include "fd.h"
#include "fde.h"
#include "FwdState.h"
#include "globals.h"
#include "HappyConnOpener.h"
#include "http.h"
#include "http/StatusCode.h"
#include "http/Stream.h"
#include "HttpRequest.h"
#include "icmp/net_db.h"
#include "ip/QosConfig.h"
#include "LogTags.h"
#include "MemBuf.h"
#include "neighbors.h"
#include "PeerSelectState.h"
#include "proxyp/Header.h"
#include "ResolvedPeers.h"
#include "sbuf/SBuf.h"
#include "sbuf/Stream.h"
#include "security/BlindPeerConnector.h"
#include "SquidConfig.h"
#include "StatCounters.h"
#if USE_OPENSSL
#include "ssl/bio.h"
#include "ssl/ServerBump.h"
#endif
#include "tools.h"
#include "tunnel.h"
#if USE_DELAY_POOLS
#include "DelayId.h"
#endif

#if USE_ADAPTATION
#include "adaptation/AccessCheck.h"
#include "adaptation/Answer.h"
#include "adaptation/Config.h"
#include "adaptation/Iterator.h"
#include "adaptation/ServiceGroups.h"
#endif

#include <climits>
#include <cerrno>

// XXX: Copied from src/base/OnOff.h in modern Squid branches.
#ifndef SQUID_SRC_BASE_ONOFF_H
#define SQUID_SRC_BASE_ONOFF_H

/// safer than bool in a list of integer-like function parameters
enum class OnOff { off, on };

/// whether the given value is "off"; this convenience function converts OnOff
/// to boolean values without the caller explicitly doing an equality comparison
inline bool operator !(const OnOff value) { return value == OnOff::off; }

#endif /* SQUID_SRC_BASE_ONOFF_H */

#if USE_ADAPTATION

/// Used for delivering ErrorState to TunnelStateData in TunnelAdaptationAnswer.
/// This cannot be std::unique_ptr until AsyncCalls support non-copyable args.
/// This cannot be std::shared_ptr<ErrorState> because it cannot release().
/// XXX: We should refcount ErrorState objects instead of cbdata-protecting them.
/// \sa Security::EncryptorAnswer for the first buggy attempt to solve this problem.
using TunnelErrorPointer = std::shared_ptr< std::unique_ptr<ErrorState> >;

/// TunnelAdaptationAccessCheck result.
class TunnelAdaptationAnswer
{
public:
    static TunnelAdaptationAnswer Bypass() { return TunnelAdaptationAnswer(); }

    /// No tunneled bytes adaptation requested in our direction.
    TunnelAdaptationAnswer() = default;

    /// Terminate the tunnel.
    explicit TunnelAdaptationAnswer(const TunnelErrorPointer &anError): error(anError) {}

    /// Adaptation of bytes tunneled in our direction is in progress.
    explicit TunnelAdaptationAnswer(const Http::MessagePointer &m): adaptedMessage(m) {}

    /// A tunnel-terminating problem (if any).
    TunnelErrorPointer error;

    /// A being-adapted message. Nil when no adaptation is going on.
    Http::MessagePointer adaptedMessage;
};

static std::ostream &operator <<(std::ostream &, const TunnelAdaptationAnswer &);

/// Manages an asynchronous adaptation_access check for adapting bytes read from
/// a TunnelStateData::Connection object
class TunnelAdaptationAccessCheck: public Adaptation::Initiator
{
    CBDATA_CHILD(TunnelAdaptationAccessCheck);

public:
    /// Whether TunnelStateData should pipe bytes read at our vectoring point to us.
    using Answer = TunnelAdaptationAnswer;

    TunnelAdaptationAccessCheck(const Adaptation::ServiceFilter &, const AsyncCallback<Answer> &);

private:
    /// Stop if our initiator is gone or is no longer interested in our results.
    /// Asynchronous callback methods use this check to terminate this job when
    /// it is no longer needed.
    /// \retval true indicates that the job is stopping; the callback should just exit
    bool abortOnBadInitiator();

    /// call sendAnswer() with an error containing the given detail
    void endHarshly(const ErrorDetail::Pointer &);

    /// Inform our initiator about the chosen adaptation path.
    void sendAnswer(const Answer &);

    /// noteAdaptationAnswer() helper that deals with answers having true `final` flag
    ErrorDetail::Pointer grokFinalAnswer(const Adaptation::Answer &);

    /* AsyncJob API */
    void start() override;
    bool doneAll() const override;
    void swanSong() override;

    /* Adaptation::Initiator API */
    void noteAdaptationAclCheckDone(Adaptation::ServiceGroupPointer) override;
    void noteAdaptationAnswer(const Adaptation::Answer &) override;

private:
    Adaptation::ServiceFilter filter_; ///< adaptation service search parameters
    AsyncCallback<Answer> callback_; ///< answer destination

    /// primary adaptation decision maker and adaptation task handler
    CbcPointer<Adaptation::Initiate> adaptationSource_;

    /// A being-adapted message. Nil when no adaptation is going in.
    Http::MessagePointer adaptedMessage;
};

#endif /* USE_ADAPTATION */

/// Manages a TCP tunnel between an existing client connection and a server,
/// shuffling bytes between client-to-Squid and Squid-to-server connections
/// using a pair of unidirectional BodyPipe objects. Supports adaptation of
/// those bytes.
///
/// When a Squid-to-server connection is not provided at the job configuration
/// time (see commitToServer()), selects and attempts to connect to a server.
///
/// XXX: Duplicates a lot of FwdState functionality and code related to
/// selecting a server and establishing a server connection.
///
/// XXX: The transition to AsyncJob is incomplete; some calls still need to be
/// converted to AsyncJob calls (at least).
class TunnelStateData: public PeerSelectionInitiator, public BodyProducer, public BodyConsumer
{
    CBDATA_CHILD(TunnelStateData);

public:
    TunnelStateData(ClientHttpRequest *);
    ~TunnelStateData() override;
    TunnelStateData(const TunnelStateData &); // do not implement
    TunnelStateData &operator =(const TunnelStateData &); // do not implement

    class Connection;
    static void ReadClient(const Comm::ConnectionPointer &, char *buf, size_t len, Comm::Flag errcode, int xerrno, void *data);
    static void ReadServer(const Comm::ConnectionPointer &, char *buf, size_t len, Comm::Flag errcode, int xerrno, void *data);
    static void WriteClientDone(const Comm::ConnectionPointer &, char *buf, size_t len, Comm::Flag flag, int xerrno, void *data);
    static void WriteServerDone(const Comm::ConnectionPointer &, char *buf, size_t len, Comm::Flag flag, int xerrno, void *data);

    bool noConnections() const;
    /// closes both client and server connections
    void closeConnections();

    char *url;
    CbcPointer<ClientHttpRequest> http;
    HttpRequest::Pointer request;
    AccessLogEntryPointer al;

    const char * getHost() const {
        return (server.conn != nullptr && server.conn->getPeer() ? server.conn->getPeer()->host : request->url.host());
    };

    /// store the given to-server connection; prohibit retries and do not look
    /// for any other destinations
    void commitToServer(const Comm::ConnectionPointer &);

    /// Whether the client sent a CONNECT request to us.
    bool clientExpectsConnectResponse() const {
        // If we are forcing a tunnel after receiving a client CONNECT, then we
        // have already responded to that CONNECT before tunnel.cc started.
        if (request && request->flags.forceTunnel)
            return false;
#if USE_OPENSSL
        // We are bumping and we had already send "OK CONNECTED"
        if (http.valid() && http->getConn() && http->getConn()->serverBump() && http->getConn()->serverBump()->at(XactionStep::tlsBump2, XactionStep::tlsBump3))
            return false;
#endif
        return !(request != nullptr &&
                 (request->flags.interceptTproxy || request->flags.intercepted));
    }

    /// starts connecting to the next hop, either for the first time or while
    /// recovering from the previous connect failure
    void startConnecting();
    void closePendingConnection(const Comm::ConnectionPointer &conn, const char *reason);

    /// called when negotiations with the peer have been successfully completed
    void notePeerReadyToShovel(const Comm::ConnectionPointer &);

    /// Names a boolean Connection::closeSilently() parameter value.
    using ResetWhenClosing = OnOff;

    class Connection
    {

    public:
        Connection(const char *aSideName, TunnelStateData *anOwner);
        ~Connection();

        /// initiates Comm::Connection ownership, including closure monitoring
        template <typename Method>
        void initConnection(const Comm::ConnectionPointer &aConn, Method method, const char *name, TunnelStateData *tunnelState);

        /// Become responsible for supplying bytes (read from our socket) to the
        /// given BodyPipe object. Must be called during our initialization.
        /// \sa consumeFrom()
        void produceFor(const BodyPipe::Pointer &);

        /// Become responsible for consuming bytes from the given BodyPipe (and
        /// writing them to our socket).
        void consumeFrom(const BodyPipe::Pointer &);

        /// Note zero or more tunneled bytes that were inadvertently read from
        /// our socket before we started reading ourselves.
        /// \pre we have not started reading ourselves
        void importPreReadBytes(const SBuf &);

        /// Closes an open connection, via comm_remove_close_handler() if requested.
        /// Does not inform a connection closure callback given to initConnection().
        /// Terminates adaptationAccessWait (if any).
        /// Does nothing if the connection is already closed.
        /// \pre !writer
        void closeSilently(ResetWhenClosing);

        /// whether all previously buffered bytes have been consumed and no new
        /// bytes can be read/buffered
        bool exhausted() const { return !len && (receivedEof || !IsConnOpen(conn)); }

        /// Whether we should write TCP RST to the socket (when/if possible).
        /// If called after we closed the socket, returns what would have
        /// happened if the socket was still open.
        /// \sa sendEof()
        bool expectingToResetWhenClosing() const;

        /// reacts to the external closure of our connection
        void noteClosure();

        /// reacts to a successful zero-size read(2)
        void noteEof();

        /// Initiates signalling our peer (if any) that we will not write to
        /// this connection. Does nothing on subsequent calls.
        void sendEof();

        /// The maximum number of bytes we can buffer while/after reading. This
        /// function covers both I/O buffer (i.e. `buf`) and
        /// `bytesDestinationActive` storage capacity. It does not cover
        /// delay pool needs (\sa bytesWanted())
        /// \pre !len
        /// \pre !bytesDestinationActive
        size_t availableBufferSpaceSize() const;

        /// pushes preReadBytes into bytesDestinationActive; must precede any socket reading
        void handlePreReadBytes();

        int bytesWanted(int lower=0, int upper = INT_MAX) const;
        void bytesIn(int const &);
#if USE_DELAY_POOLS

        void setDelayId(DelayId const &);
#endif

        /// Consumes and starts writing all the buffered bytes into the socket.
        /// Does nothing if the buffer is empty.
        /// \sa writerCallback
        void writeAll();

        /// Writes the given bytes into the socket, absorbing MemBuf memory.
        /// Except when writing CONNECT responses, external callers should use writeAll() instead.
        /// \pre bytes.wasStolen() is false
        /// \post bytes.wasStolen() is true
        void write(MemBuf &bytes, AsyncCall::Pointer &);

        void error(int const xerrno);
        int debugLevelForError(int const xerrno) const;

        void dataSent (size_t amount);

        int len;

        /// The role of the agent we are communicating with.
        /// This string literal is only used for debugging.
        const char * const side;

        char *buf;

        AsyncCall::Pointer reader; ///< pending comm_read callback

        IOCB *writerCallback = nullptr; ///< owner function for making `writer` callbacks
        AsyncCall::Pointer writer; ///< pending Comm::Write callback

        uint64_t *size_ptr;      /* pointer to size in an ConnStateData for logging */

        Comm::ConnectionPointer conn;    ///< The currently connected connection.
        uint8_t delayedLoops; ///< how many times a read on this connection has been postponed.

        /// Raw bytes discovered before we started reading the tunnel (e.g.,
        /// they can be CONNECT request or CONNECT response parsing leftovers).
        SBuf preReadBytes;

        bool dirty; ///< whether write() has been called (at least once)

        bool receivedEof = false; ///< whether read() has returned zero bytes
        bool sentEof = false; ///< whether we shutdown(2) the connection for writing

        // XXX: make these an AsyncCall when event API can handle them
        TunnelStateData *readPending;
        EVH *readPendingFunc;

        BodyPipe::Pointer bytesSource; ///< where to get bytes for writing to our socket
        BodyPipe::Pointer bytesDestination; ///< where to put bytes that were read from our socket
        BodyPipe::Pointer bytesDestinationActive; ///< bytesDestination while we are producing and nil at other times

#if USE_DELAY_POOLS

        DelayId delayId;
#endif

#if USE_ADAPTATION
        /// waits for the adaptation_access check for the bytes read from this
        /// connection (i.e. the REQMOD check for the client-to-Squid Connection
        /// and the RESPMOD check for the Squid-to-server one)
        JobWait<TunnelAdaptationAccessCheck> adaptationAccessWait;
#endif

    private:
        /// The tunnel object we belong to. Never nil.
        TunnelStateData * const owner_;

        /// the registered close handler for the connection
        AsyncCall::Pointer closer;

        bool sendResetAtEof_ = false; ///< whether to close via TCP RST after we are done reading
    };

    Connection client, server;
    int *status_ptr;        ///< pointer for logging HTTP status

    time_t startTime; ///< object creation time, before any peer selection/connection attempts
    ResolvedPeersPointer destinations; ///< paths for forwarding the request
    bool destinationsFound; ///< At least one candidate path found

    /// whether the decision to tunnel to a particular destination was final
    bool committedToServer;

    int n_tries; ///< the number of forwarding attempts so far

    /// a reason to ban reforwarding attempts (or nil)
    const char *banRetries;

    // TODO: remove after fixing deferred reads in TunnelStateData::copyRead()
    CodeContext::Pointer codeContext; ///< our creator context

    /// waits for a transport connection to the peer to be established/opened
    JobWait<HappyConnOpener> transportWait;

    /// waits for the PROXY protocol header to be sent
    JobWait<ProxyProtocolWriter> proxyProtocolWait;

    /// waits for the established transport connection to be secured/encrypted
    JobWait<Security::PeerConnector> encryptionWait;

    /// waits for an HTTP CONNECT tunnel through a cache_peer to be negotiated
    /// over the (encrypted, if needed) transport connection to that cache_peer
    JobWait<Http::Tunneler> peerWait;

    /// Measures time spent on selecting and communicating with peers.
    PeeringActivityTimer peeringTimer;

    void copyRead(Connection &from, Connection &to, IOCB *completion);

    /// continue to set up connection to a peer, going async for SSL peers
    void connectToPeer(const Comm::ConnectionPointer &);
    void secureConnectionToPeer(const Comm::ConnectionPointer &);

    /* PeerSelectionInitiator API */
    void noteDestination(Comm::ConnectionPointer conn) override;
    void noteDestinationsEnd(ErrorState *selectionError) override;

    void syncHierNote(const Comm::ConnectionPointer &server, const char *origin);

    /// called when a connection has been successfully established or
    /// when all candidate destinations have been tried and all have failed
    void noteConnection(HappyConnOpenerAnswer &);

    /// Start using an established connection
    void connectDone(const Comm::ConnectionPointer &conn, const char *origin, const bool reused);

    void notifyConnOpener();

    void saveError(ErrorState *finalError);
    void sendError(ErrorState *finalError, const char *reason);

private:
    void usePinned();

    /// callback handler for the Security::PeerConnector encryptor
    void noteSecurityPeerConnectorAnswer(Security::EncryptorAnswer &);

    /// called after connection setup (including any encryption)
    void connectedToPeer(const Comm::ConnectionPointer &);
    void establishTunnelThruProxy(const Comm::ConnectionPointer &);

    template <typename StepStart>
    void advanceDestination(const char *stepDescription, const Comm::ConnectionPointer &conn, const StepStart &startStep);

    /// \returns whether the request should be retried (nil) or the description why it should not
    const char *checkRetry();

    bool transporting() const;

    // TODO: convert to unique_ptr
    /// details of the "last tunneling attempt" failure (if it failed)
    ErrorState *savedError = nullptr;

    /// resumes operations after the (possibly failed) HTTP CONNECT exchange
    void tunnelEstablishmentDone(Http::TunnelerAnswer &answer);

    void finishWritingAndDelete(Connection &);

    void cancelStep(const char *reason);

    bool exhaustedTries() const;
    void updateAttempts(int);

    void sendProxyProtocolHeader(const Comm::ConnectionPointer &);
    void proxyProtocolHeaderSent(ProxyProtocolWriterAnswer &);
    void connectToPeerIfNeeded(const Comm::ConnectionPointer &);

    /// Tells `client` to send tunneled bytes directly to the `server` and vice versa.
    /// \sa ensureBodyPipeConsumption()
    void startDirectBodyPipeConsumption();

    /* AsyncJob API */
    void start() override;
    bool doneAll() const override;
    void swanSong() override;
    const char *status() const override;

    /* BodyProducer API */
    void noteMoreBodySpaceAvailable(RefCount<BodyPipe>) override;
    void noteBodyConsumerAborted(RefCount<BodyPipe>) override;

    /* BodyConsumer API */
    void noteMoreBodyDataAvailable(BodyPipe::Pointer) override;
    void noteBodyProductionEnded(BodyPipe::Pointer) override;
    void noteBodyProducerAborted(BodyPipe::Pointer) override;

#if USE_ADAPTATION

    /// Starts deciding whether to send tunnel bytes to adaptation services.
    void startAdaptationAccessCheck();

    /// AdaptationAccessCheck answer recipient for client-to-Squid Connection
    void noteReqmodAdaptationCheckDone(TunnelAdaptationAccessCheck::Answer &);

    /// AdaptationAccessCheck answer recipient for Squid-to-server Connection
    void noteRespmodAdaptationCheckDone(TunnelAdaptationAccessCheck::Answer &);

    /// Ends job after closing still-open TCP connections (if any).
    /// Comm will send TCP RST on connections closed by this method.
    /// May release() (and save) the given error.
    void endHarshly(std::unique_ptr<ErrorState> &);

#endif /* USE_ADAPTATION */

    /// packed PROXY protocol header that we need to send (or nil)
    std::optional<SBuf> proxyProtocolHeader;

public:
    /* These methods will become private when their legacy callers become methods themselves */

    /// set Connection::bytesSource for both tunnel ends now or make sure it will be set eventually
    void ensureBodyPipeConsumption();

    bool keepGoingAfterRead(size_t len, Comm::Flag errcode, int xerrno, Connection &from, Connection &to);
    void copy(size_t len, Connection &from, Connection &to, IOCB *);
    void readServer(char *buf, size_t len, Comm::Flag errcode, int xerrno);
    void readClient(char *buf, size_t len, Comm::Flag errcode, int xerrno);
    void writeClientDone(char *buf, size_t len, Comm::Flag flag, int xerrno);
    void writeServerDone(char *buf, size_t len, Comm::Flag flag, int xerrno);

    void copyClientBytes();
    void copyServerBytes();

    /// handles client-to-Squid connection closure
    void clientClosed(const CommCloseCbParams &);

    /// handles Squid-to-server connection closure
    void serverClosed(const CommCloseCbParams &);

    /// tries connecting to another destination, if available,
    /// otherwise, initiates the transaction termination
    void retryOrBail(const char *context);
};

static ERCB tunnelErrorComplete;
static CTCB tunnelTimeout;
static EVH tunnelDelayedClientRead;
static EVH tunnelDelayedServerRead;

static std::ostream &
operator <<(std::ostream &os, const TunnelStateData::Connection &c)
{
    os << '{';
    os << c.side;

    if (c.conn)
        os << ' ' << c.conn->id;

    if (c.len)
        os << " buf=" << c.len;

    if (c.writer)
        os << " writing";
    else if (!c.dirty)
        os << " clean";

    if (c.delayedLoops)
        os << " delayedLoops=" << c.delayedLoops;
    if (c.readPending)
        os << " delaying";

    if (c.receivedEof)
        os << " rEOF";

    if (c.sentEof)
        os << " wEOF";

    if (c.adaptationAccessWait)
        os << " adapt=" << c.adaptationAccessWait;

    if (c.bytesSource)
        os << " bytesSource=" << c.bytesSource->status();

    if (c.bytesDestination)
        os << " bytesDestination=" << c.bytesDestination->status();

    os << '}';
    return os;
}

/* TunnelAdaptationAccessCheck */

CBDATA_CLASS_INIT(TunnelAdaptationAccessCheck);

TunnelAdaptationAccessCheck::TunnelAdaptationAccessCheck(const Adaptation::ServiceFilter &filter, const AsyncCallback<Answer> &callback):
    AsyncJob("TunnelAdaptationAccessCheck"),
    filter_(filter), // TODO: Find a better name
    callback_(callback)
{
}

void
TunnelAdaptationAccessCheck::start()
{
    AsyncJob::start();
    if (abortOnBadInitiator())
        return;

    if (!Adaptation::AccessCheck::Start(filter_, this))
        sendAnswer(Answer::Bypass());
}

bool
TunnelAdaptationAccessCheck::doneAll() const
{
    return !callback_;
}

void
TunnelAdaptationAccessCheck::swanSong()
{
    if (callback_) {
        // Something went wrong, preventing a sendAnswer() call.
        static const auto d = MakeNamedErrorDetail("TUNNEL_MOD_SWANSONG");
        endHarshly(d);
        return;
    }

    if (adaptationSource_.set())
        announceInitiatorAbort(adaptationSource_);

    Adaptation::Initiator::swanSong();
}

void
TunnelAdaptationAccessCheck::noteAdaptationAnswer(const Adaptation::Answer &answer)
{
    debugs(26, 5, "got " << answer);
    clearAdaptation(adaptationSource_); // we do not expect more answers

    if (abortOnBadInitiator()) {
        // See Client::handleAdaptedHeader() code for the reason this is needed.
        // XXX: We should not (have to remember to) do this in callbacks,
        // especially since an asynchronous call may not be fired at all. The
        // call object owns the resource and should handle this cleanup instead!
        if (answer.kind == Adaptation::Answer::akForward) {
            if (answer.message->body_pipe)
                answer.message->body_pipe->expectNoConsumption();
        }
        return;
    }

    if (answer.kind == Adaptation::Answer::akError && !answer.final) {
        debugs(26, 5, "bypassing REQMOD error");
        // TODO: Remember and log the error we are bypassing here?
        sendAnswer(Answer::Bypass());
        return;
    }

    if (const auto errorDetail = grokFinalAnswer(answer))
        return endHarshly(errorDetail);

    // tell TunnelStateData where to get adapted tunneled bytes
    Assure(answer.message);
    Assure(answer.message->body_pipe);
    sendAnswer(Answer(answer.message));
}

ErrorDetail::Pointer
TunnelAdaptationAccessCheck::grokFinalAnswer(const Adaptation::Answer &answer)
{
    switch (answer.kind) {
    case Adaptation::Answer::akForward: {
        // The "adaptation_of_tunnels expects ..." checks below are not
        // comprehensive. They only cover typical cases where a service unaware
        // of unique adaptation_of_tunnels needs is used in an misguided or
        // misconfigured attempt to analyze tunneled bytes. We can tighten this
        // further, but that is difficult to get right without false alarms.
        //
        // Unlike eCAP, ICAP protocol does not trigger akBlock answers, so we
        // would have to guess when the service meant to block tunneled bytes.
        // TODO: We need to decide and document how an ICAP service will signal
        // blocking (besides terminating the corresponding ICAP TCP connection).

        const auto adaptedReply = dynamic_cast<const HttpReply*>(answer.message.getRaw());

        if (adaptedReply && filter_.method == Adaptation::methodReqmod) {
            debugs(26, DBG_IMPORTANT, "ERROR: adaptation_of_tunnels expects a request in positive REQMOD responses" <<
                   Debug::Extra << "adapted response status code: " << adaptedReply->sline.status());
            static const auto d = MakeNamedErrorDetail("TUNNEL_MOD_SATISFACTION");
            return d;
        }

        if (adaptedReply && adaptedReply->sline.status() != Http::scOkay) {
            debugs(26, DBG_IMPORTANT, "ERROR: adaptation_of_tunnels expects an HTTP 200 (OK) status code in positive RESPMOD responses" <<
                   Debug::Extra << "adapted response status code: " << adaptedReply->sline.status());
            static const auto d = MakeNamedErrorDetail("TUNNEL_MOD_STATUS");
            return d;
        }

        Assure(answer.message);
        if (!answer.message->body_pipe) {
            debugs(26, DBG_IMPORTANT, "ERROR: adaptation_of_tunnels expects an HTTP body in positive service responses");
            static const auto d = MakeNamedErrorDetail("TUNNEL_MOD_BODY");
            return d;
        }

        return nullptr;
    }

    case Adaptation::Answer::akBlock: {
        static const auto d = MakeNamedErrorDetail("TUNNEL_MOD_BLOCK");
        return d;
    }

    case Adaptation::Answer::akError: {
        Assure(answer.final); // other errors were bypassed earlier above
        static const auto d = MakeNamedErrorDetail("TUNNEL_MOD_FAILURE");
        return d;
    }
    }

    // GCC emits -Wreturn-type warnings without this code
    Assure(!"unreachable code");
    return nullptr;
}

bool
TunnelAdaptationAccessCheck::abortOnBadInitiator()
{
    Assure(callback_);
    if (!callback_->canceled())
        return false;

    mustStop("initiator is gone or lost interest");
    (void)callback_.release(); // TODO: Add AsyncCallback::reset().
    Assure(doneAll());
    return true;
}

void
TunnelAdaptationAccessCheck::endHarshly(const ErrorDetail::Pointer &errDetail)
{
    debugs(26, 3, errDetail);

    const auto errorRaw = new ErrorState(ERR_CANNOT_FORWARD, Http::scServiceUnavailable, filter_.request, filter_.al);
    const auto error = std::make_shared< std::unique_ptr<ErrorState> >(errorRaw);
    error->get()->detailError(errDetail);
    sendAnswer(Answer(error));
}

void
TunnelAdaptationAccessCheck::noteAdaptationAclCheckDone(Adaptation::ServiceGroupPointer group)
{
    if (abortOnBadInitiator())
        return;

    if (!group)
        return sendAnswer(Answer::Bypass());

    Assure(filter_.request);
    const auto virginHeader = filter_.reply ? filter_.reply : static_cast<Http::Message*>(filter_.request);
    const auto virginCause = filter_.reply ? filter_.request : nullptr;

    adaptationSource_ = initiateAdaptation(new Adaptation::Iterator(virginHeader, virginCause, filter_.al, group));
    Assure(initiated(adaptationSource_));
    // and wait for noteAdaptationAnswer()
}

void
TunnelAdaptationAccessCheck::sendAnswer(const Answer &answer)
{
    if (!callback_)
        return; // we have informed the tunnel already

    callback_.answer() = answer;
    ScheduleCallHere(callback_.release());
}

std::ostream &
operator <<(std::ostream &os, const TunnelAdaptationAnswer &a)
{
    if (a.error)
        os << a.error->get();
    else if (a.adaptedMessage)
        os << "adapt-via-" << a.adaptedMessage->body_pipe;
    else
        os << "no-adaptation";
    return os;
}

/* TunnelStateData */

void
TunnelStateData::serverClosed(const CommCloseCbParams &)
{
    server.noteClosure();

    peeringTimer.stop();
}

void
TunnelStateData::clientClosed(const CommCloseCbParams &)
{
    client.noteClosure();
}

/// Gracefully handles non-retriable connection closure. If necessary, either
/// starts closing the given connection or waits for its pending write to
/// finish. Otherwise, immediately destroys the tunnel object.
/// \prec The other Connection is not open.
void
TunnelStateData::finishWritingAndDelete(Connection &remainingConnection)
{
    if (noConnections())
        return deleteThis("bailed");

    // XXX: The code below should precede the noConnections() check above. When
    // there is no writer, we should trigger an immediate noConnections()
    // outcome instead of waiting for an asynchronous call to our own closure
    // callback (that will call this method again). We should not move this code
    // until a noConnections() outcome guarantees a nil writer because such a
    // move will unnecessary delay deleteThis().

    if (remainingConnection.writer) {
        debugs(26, 5, "waiting to finish writing to " << remainingConnection);
        // the write completion callback must close its remainingConnection
        // after noticing that the other connection is gone
        return;
    }

    // XXX: Stop abusing connection closure callback for terminating tunneling
    // in cases like this, where our code knows that tunneling must end. The
    // closure callback should be dedicated to handling rare connection closures
    // originated _outside_ of TunnelStateData (e.g., during shutdown). In all
    // other cases, our own close()-calling code must detail the
    // closure-triggering error (if any) _and_ clear all callbacks: Our code
    // does not need to be (asynchronously) notified of the closure that it
    // itself has initiated! Until that (significant) refactoring,
    // serverClosed() and clientClosed() callbacks will continue to mishandle
    // those rare closures as regular ones, and access.log records will continue
    // to lack some tunneling error indicators/details.
    //
    // This asynchronous close() leads to another finishWritingAndDelete() call
    // but with true noConnections() that finally triggers deleteThis().
    remainingConnection.conn->close();
}

// TODO: Replace with a reusable API guaranteeing non-nil pointer forwarding.
/// safely extracts HttpRequest from a never-nil ClientHttpRequest pointer
static auto &
guaranteedRequest(const ClientHttpRequest * const cr)
{
    Assure(cr);
    Assure(cr->request);
    return *cr->request;
}

TunnelStateData::TunnelStateData(ClientHttpRequest *clientRequest) :
    AsyncJob("TunnelStateData"),
    client("client", this),
    server("server", this),
    startTime(squid_curtime),
    destinations(new ResolvedPeers()),
    destinationsFound(false),
    committedToServer(false),
    n_tries(0),
    banRetries(nullptr),
    codeContext(CodeContext::Current()),
    peeringTimer(&guaranteedRequest(clientRequest))
{
    debugs(26, 3, "TunnelStateData constructed this=" << this);
    client.readPendingFunc = &tunnelDelayedClientRead;
    server.readPendingFunc = &tunnelDelayedServerRead;

    assert(clientRequest);
    url = xstrdup(clientRequest->uri);
    request = clientRequest->request;
    Must(request);
    server.size_ptr = &clientRequest->out.size;
    client.size_ptr = &clientRequest->al->http.clientRequestSz.payloadData;
    status_ptr = &clientRequest->al->http.code;
    al = clientRequest->al;
    http = clientRequest;

    al->cache.code.update(LOG_TCP_TUNNEL);

    client.produceFor(BodyPipe::Pointer::Make(this));
    server.produceFor(BodyPipe::Pointer::Make(this));

    client.writerCallback = WriteClientDone;
    server.writerCallback = WriteServerDone;

    client.initConnection(clientRequest->getConn()->clientConnection, &TunnelStateData::clientClosed, "TunnelStateData::clientClosed", this);

    AsyncCall::Pointer timeoutCall = commCbCall(5, 4, "tunnelTimeout",
                                     CommTimeoutCbPtrFun(tunnelTimeout, this));
    commSetConnTimeout(client.conn, Config.Timeout.lifetime, timeoutCall);
}

TunnelStateData::~TunnelStateData()
{
    debugs(26, 3, "TunnelStateData destructed this=" << this);
    assert(noConnections());
    xfree(url);
    cancelStep("~TunnelStateData");
    delete savedError;
}

TunnelStateData::Connection::Connection(const char * const aSide, TunnelStateData * const anOwner):
    len(0),
    side(aSide),
    buf(static_cast<char *>(xmalloc(SQUID_TCP_SO_RCVBUF))),
    size_ptr(nullptr),
    delayedLoops(0),
    dirty(false),
    readPending(nullptr),
    readPendingFunc(nullptr),
    owner_(anOwner) // warning: points to a being-constructed object
{
    Assure(owner_);
}

TunnelStateData::Connection::~Connection()
{
    if (bytesDestinationActive)
        owner_->stopProducingFor(bytesDestinationActive, false);

    if (bytesSource)
        owner_->stopConsumingFrom(bytesSource);

    if (readPending)
        eventDelete(readPendingFunc, readPending);

    safe_free(buf);
}

const char *
TunnelStateData::checkRetry()
{
    if (shutting_down)
        return "shutting down";
    if (exhaustedTries())
        return "exhausted tries";
    if (!FwdState::EnoughTimeToReForward(startTime))
        return "forwarding timeout";
    if (banRetries)
        return banRetries;
    if (noConnections())
        return "no connections";

    // TODO: Use std::optional for peer_reply_status to avoid treating zero value specially.
    if (request->hier.peer_reply_status != Http::scNone && !Http::IsReforwardableStatus(request->hier.peer_reply_status))
        return "received HTTP status code is not reforwardable";

    // TODO: check pinned connections; see FwdState::pinnedCanRetry()
    return nullptr;
}

void
TunnelStateData::retryOrBail(const char *context)
{
    assert(!server.conn);

    const auto *bailDescription = checkRetry();
    if (!bailDescription) {
        if (!destinations->empty())
            return startConnecting(); // try connecting to another destination

        if (subscribed) {
            debugs(26, 4, "wait for more destinations to try");
            return; // expect a noteDestination*() call
        }

        // fall through to bail
    }

    /* bail */

    // TODO: Too early? Finishing writing may take time. Consider stopping this
    // timer only when the last connection closes: We never retry client.conn
    // and, hence, quit when both connection are closed.
    peeringTimer.stop();

    // TODO: Add sendSavedErrorOr(err_type type, Http::StatusCode, context).
    // Then, the remaining method code (below) should become the common part of
    // sendNewError() and sendSavedErrorOr(), used in "error detected" cases.
    if (!savedError)
        saveError(new ErrorState(ERR_CANNOT_FORWARD, Http::scInternalServerError, request.getRaw(), al));
    const auto canSendError = Comm::IsConnOpen(client.conn) && !client.dirty &&
                              clientExpectsConnectResponse();
    if (canSendError)
        return sendError(savedError, bailDescription ? bailDescription : context);
    *status_ptr = savedError->httpStatus;

    // TODO: Refactor FwdState::updateAleWithFinalError(), this code, and
    // ErrorState::BuildHttpReply() to ensure consistent/efficient ALE updates.
    al->updateError(Error(savedError->type, savedError->detail));

    // XXX: The result of the above updateError() call may be lost in some cases
    // because prepareLogWithRequestDetails() resets `aLogEntry->request->error`
    // to `request->error`. Above, we updated `aLogEntry->request->error`. The
    // affected cases may include those where `aLogEntry->request` is the virgin
    // CONNECT request, and the second `request` is the adapted CONNECT. Both
    // requests could fail. It is not yet clear how to access-log all failures,
    // but perhaps we should store them exclusively in ALE instead of
    // duplicating (or, in our fake PUT request case, tripling!) their storage
    // location and, hence, making it difficult to log the _first_ error.
    if (const auto h = http.valid())
        h->updateError(Error(savedError->type, savedError->detail));

    finishWritingAndDelete(client);
}

size_t
TunnelStateData::Connection::availableBufferSpaceSize() const
{
    Assure(bytesDestinationActive);
    const auto bodyPipeSpaceSize = static_cast<size_t>(bytesDestinationActive->buf().potentialSpaceSize());

    Assure(!len); // we can use ioBufCapacity value here because the buffer is empty
    const auto ioBufCapacity = size_t(SQUID_TCP_SO_RCVBUF); // see our constructor

    // comm_read() and DelayId::bytesWanted() APIs still use int for I/O sizes.
    // This limit makes subsequent casting of our size_t result to `int` safe.
    const auto maxInt = static_cast<size_t>(std::numeric_limits<int>::max());

    return static_cast<int>(std::min({bodyPipeSpaceSize, ioBufCapacity, maxInt}));
}

int
TunnelStateData::Connection::bytesWanted(int lowerbound, int upperbound) const
{
#if USE_DELAY_POOLS
    return delayId.bytesWanted(lowerbound, upperbound);
#else
    (void)lowerbound;
    return upperbound;
#endif
}

void
TunnelStateData::Connection::bytesIn(int const &count)
{
    debugs(26, 3, "len=" << len << " + count=" << count);
#if USE_DELAY_POOLS
    delayId.bytesIn(count);
#endif

    len += count;
}

/// update "hierarchy" annotations with a new (possibly failed) destination
/// \param origin the name of the origin server we were trying to reach
void
TunnelStateData::syncHierNote(const Comm::ConnectionPointer &conn, const char *origin)
{
    request->hier.resetPeerNotes(conn, origin);
    al->hier.resetPeerNotes(conn, origin);
}

/// sets n_tries to the given value (while keeping ALE in sync)
void
TunnelStateData::updateAttempts(const int newValue)
{
    Assure(n_tries <= newValue); // n_tries cannot decrease

    // Squid probably creates at most one FwdState/TunnelStateData object per
    // ALE, but, unlike an assignment would, this increment logic works even if
    // Squid uses multiple such objects for a given ALE in some esoteric cases.
    al->requestAttempts += (newValue - n_tries);

    n_tries = newValue;
    debugs(26, 5, n_tries);
}

int
TunnelStateData::Connection::debugLevelForError(int const xerrno) const
{
#ifdef ECONNRESET

    if (xerrno == ECONNRESET)
        return 2;

#endif

    if (ignoreErrno(xerrno))
        return 3;

    return 1;
}

/* Read from server side and queue it for writing to the client */
void
TunnelStateData::ReadServer(const Comm::ConnectionPointer &c, char *buf, size_t len, Comm::Flag errcode, int xerrno, void *data)
{
    TunnelStateData *tunnelState = (TunnelStateData *)data;
    assert(cbdataReferenceValid(tunnelState));
    debugs(26, 3, c);

    tunnelState->readServer(buf, len, errcode, xerrno);
}

void
TunnelStateData::readServer(char *, size_t len, Comm::Flag errcode, int xerrno)
{
    debugs(26, 3, server << ", read " << len << " bytes, err=" << errcode);
    server.delayedLoops=0;
    server.reader = nullptr;

    /*
     * Bail out early on Comm::ERR_CLOSING
     * - close handlers will tidy up for us
     */

    if (errcode == Comm::ERR_CLOSING)
        return;

    if (errcode == Comm::OK)
        al->cache.responseReadTimer.update();

    if (len > 0) {
        server.bytesIn(len);
        statCounter.server.all.kbytes_in += len;
        statCounter.server.other.kbytes_in += len;
        request->hier.notePeerRead();
    }

    if (keepGoingAfterRead(len, errcode, xerrno, server, client))
        copy(len, server, client, WriteClientDone);
}

void
TunnelStateData::Connection::closeSilently(const ResetWhenClosing resetWhenClosing)
{
    if (Comm::IsConnOpen(conn)) {
        // If a reading and/or writing handler is active, and our owner_
        // survives that long, the handler will receive ERR_CLOSING and
        // correctly ignore it.
        Assure(closer);
        comm_remove_close_handler(conn->fd, closer);
        closer = nullptr;
        if (!resetWhenClosing)
            conn->close();
        else
            comm_reset_close(conn);
        conn = nullptr;

        // It is possible that we are still in adaptationAccessWait! The bytes
        // we read can still be in the bytesDestination BodyPipe, waiting to be
        // adapted and/or written to the other tunnel side.

        // XXX: If we are the `client`: With the client-to-Squid connection
        // closed in ConnStateData::keepRunningAfterClientClosure() mode, nobody
        // monitors Config.Timeout.lifetime. This alleged bug probably exists
        // even without keepRunningAfterClientClosure(): ConnStateData monitors
        // other client timeouts while commSetConnTimeout() supports only one!
    }
}

void
TunnelStateData::Connection::error(int const xerrno)
{
    debugs(50, debugLevelForError(xerrno), *this << ": read/write failure: " << xstrerr(xerrno));

    if (!ignoreErrno(xerrno))
        conn->close();
}

/* Read from client side and queue it for writing to the server */
void
TunnelStateData::ReadClient(const Comm::ConnectionPointer &, char *buf, size_t len, Comm::Flag errcode, int xerrno, void *data)
{
    TunnelStateData *tunnelState = (TunnelStateData *)data;
    assert (cbdataReferenceValid (tunnelState));

    tunnelState->readClient(buf, len, errcode, xerrno);
}

void
TunnelStateData::readClient(char *, size_t len, Comm::Flag errcode, int xerrno)
{
    debugs(26, 3, client << ", read " << len << " bytes, err=" << errcode);
    client.delayedLoops=0;
    client.reader = nullptr;

    /*
     * Bail out early on Comm::ERR_CLOSING
     * - close handlers will tidy up for us
     */

    if (errcode == Comm::ERR_CLOSING)
        return;

    if (errcode == Comm::OK)
        al->cache.requestReadTimer.update();

    if (len > 0) {
        client.bytesIn(len);
        statCounter.client_http.kbytes_in += len;
    }

    if (keepGoingAfterRead(len, errcode, xerrno, client, server))
        copy(len, client, server, WriteServerDone);
}

/// Updates state after reading from client or server.
/// Returns whether the caller should use the data just read.
bool
TunnelStateData::keepGoingAfterRead(size_t len, Comm::Flag errcode, int xerrno, Connection &from, Connection &to)
{
    debugs(26, 3, "from=" << from << "; writing to=" << to);

    /* I think this is to prevent free-while-in-a-callback behaviour
     * - RBC 20030229
     * from.conn->close() / to.conn->close() done here trigger close callbacks which may free TunnelStateData
     */
    const CbcPointer<TunnelStateData> safetyLock(this);

    /* Bump the source connection read timeout on any activity */
    if (Comm::IsConnOpen(from.conn)) {
        AsyncCall::Pointer timeoutCall = commCbCall(5, 4, "tunnelTimeout",
                                         CommTimeoutCbPtrFun(tunnelTimeout, this));
        commSetConnTimeout(from.conn, Config.Timeout.read, timeoutCall);
    }

    /* Bump the dest connection read timeout on any activity */
    /* see Bug 3659: tunnels can be weird, with very long one-way transfers */
    if (Comm::IsConnOpen(to.conn)) {
        AsyncCall::Pointer timeoutCall = commCbCall(5, 4, "tunnelTimeout",
                                         CommTimeoutCbPtrFun(tunnelTimeout, this));
        commSetConnTimeout(to.conn, Config.Timeout.read, timeoutCall);
    }

    if (errcode) {
        from.error (xerrno);
        return false;
    }

    if (len == 0) {
        from.noteEof();
        return false;
    }

    // Stop reading from source if the destination is gone. This both increases
    // `from` chances to realize what happened at the `to` end and terminates an
    // otherwise potentially infinite stream of incoming `from` bytes.
    if (!Comm::IsConnOpen(to.conn)) {
        debugs(26, 3, "closing " << from << " because " << to << " is gone");
        from.conn->close();
        return false;
    }

    Assure(len > 0);
    return true;
}

void
TunnelStateData::copy(size_t len, Connection &from, Connection &to, IOCB *completion)
{
    (void)to; // XXX
    (void)completion; // XXX

    Assure(from.len >= 0); // to make the cast below safe (XXX: duplicates Assure below)
    Assure(len == size_t(from.len)); // TODO: Remove unnecessary parameter OR update from.len here!

    Assure(from.bytesDestinationActive);
    const auto putSize = from.bytesDestinationActive->putMoreData(from.buf, from.len);
    Assure(from.len >= 0); // TODO: Use size_t for Connection::len.
    Assure(putSize == size_t(from.len)); // availableBufferSpaceSize() ensures that

    from.len = 0;
    // bytesDestinationActive consumer will get a noteMoreBodyDataAvailable() call

    if (&from == &client) // XXX
        copyClientBytes();
    else
        copyServerBytes();
}

void
TunnelStateData::noteMoreBodyDataAvailable(BodyPipe::Pointer bp)
{
    const auto gotBytesForWritingToClient = (client.bytesSource == bp);
    auto &side = gotBytesForWritingToClient ? client : server;
    side.writeAll();
}

void
TunnelStateData::noteBodyProductionEnded(BodyPipe::Pointer bp)
{
    // TODO: Encapsulate as sideConsumingFrom(bp).
    const auto toClient = (client.bytesSource == bp);
    auto &side = toClient ? client : server;

    if (bp->exhausted()) {
        Assure(!side.expectingToResetWhenClosing());
        side.sendEof();
        return;
    }

    Assure(side.writer); // will sendEof() after finishing writing
}

void
TunnelStateData::noteBodyProducerAborted(const BodyPipe::Pointer bp)
{
    const auto toClient = (client.bytesSource == bp);
    auto &side = toClient ? client : server;
    Assure(side.expectingToResetWhenClosing());

    auto error = std::make_unique<ErrorState>(ERR_CANNOT_FORWARD, Http::scServiceUnavailable, request.getRaw(), al);
    // TODO: Use two details and reuse WITH_CLIENT/WITH_SERVER for the second one
    static const auto toClientDetail = MakeNamedErrorDetail("TUNNEL_BODY_ABORT_TO_CLIENT");
    static const auto toServerDetail = MakeNamedErrorDetail("TUNNEL_BODY_ABORT_TO_SERVER");
    error->detailError(toClient ? toClientDetail : toServerDetail);
    endHarshly(error);
}

void
TunnelStateData::noteMoreBodySpaceAvailable(BodyPipe::Pointer bp)
{
    if (client.bytesDestinationActive == bp) {
        copyClientBytes();
    } else {
        Assure(server.bytesDestinationActive == bp);
        copyServerBytes();
    }
}

void
TunnelStateData::noteBodyConsumerAborted(BodyPipe::Pointer bp)
{
    const auto fromClient = (client.bytesDestination == bp);
    // Sending RST is for writers. Writers get bytes from bytesSource. This
    // expectation reflects that. The aborted body consumer is on the reader
    // side, but the reader should not send a RST. It is the other side that is
    // affected by reader's inability to deliver bytes (for writing).
    auto &affectedSide = fromClient ? server : client;
    Assure(affectedSide.expectingToResetWhenClosing());

    auto error = std::make_unique<ErrorState>(ERR_CANNOT_FORWARD, Http::scServiceUnavailable, request.getRaw(), al);
    // TODO: Use two details and reuse WITH_CLIENT/WITH_SERVER for the second one
    static const auto fromClientDetail = MakeNamedErrorDetail("TUNNEL_BODY_ABORT_FROM_CLIENT");
    static const auto fromServerDetail = MakeNamedErrorDetail("TUNNEL_BODY_ABORT_FROM_SERVER");
    error->detailError(fromClient ? fromClientDetail : fromServerDetail);
    endHarshly(error);
}

bool
TunnelStateData::Connection::expectingToResetWhenClosing() const
{
    return !(bytesSource && bytesSource->productionEndedSuccessfully() && bytesSource->exhausted());
}

void
TunnelStateData::Connection::writeAll()
{
    if (writer) {
        debugs(26, 5, "already writing: " << writer);
        return;
    }

    if (!bytesSource) {
        debugs(26, 5, "still waiting for the source of writeable bytes");
        return;
    }

    MemBuf bytes;
    if (!bytesSource->getMoreData(bytes)) {
        debugs(26, 5, "nothing to write");

        if (bytesSource->exhausted())
            sendEof(); // no closure choice expectations to assert here: will send TCP RST or close nicely, as needed

        return;
    }

    const auto callbackName = (writerCallback == &TunnelStateData::WriteClientDone) ? "TunnelStateData::WriteClientDone" : "TunnelStateData::WriteServerDone";
    AsyncCall::Pointer callback = commCbCall(5, 5, callbackName, CommIoCbPtrFun(writerCallback, owner_));
    write(bytes, callback);
}

/* Writes data from the client buffer to the server side */
void
TunnelStateData::WriteServerDone(const Comm::ConnectionPointer &, char *buf, size_t len, Comm::Flag flag, int xerrno, void *data)
{
    TunnelStateData *tunnelState = (TunnelStateData *)data;
    assert (cbdataReferenceValid (tunnelState));
    tunnelState->server.writer = nullptr;

    tunnelState->writeServerDone(buf, len, flag, xerrno);
}

void
TunnelStateData::writeServerDone(char *, size_t len, Comm::Flag flag, int xerrno)
{
    debugs(26, 3, server << ", " << len << " bytes written, flag=" << flag);

    if (flag == Comm::ERR_CLOSING)
        return;

    request->hier.notePeerWrite();

    /* Error? */
    if (flag != Comm::OK) {
        debugs(26, 4, "to-server write failed: " << xerrno);
        server.error(xerrno); // may call comm_close
        return;
    }

    al->cache.requestWriteTimer.update();

    /* Valid data */
    statCounter.server.all.kbytes_out += len;
    statCounter.server.other.kbytes_out += len;
    client.dataSent(len);

    server.writeAll();
}

/* Writes data from the server buffer to the client side */
void
TunnelStateData::WriteClientDone(const Comm::ConnectionPointer &, char *buf, size_t len, Comm::Flag flag, int xerrno, void *data)
{
    TunnelStateData *tunnelState = (TunnelStateData *)data;
    assert (cbdataReferenceValid (tunnelState));
    tunnelState->client.writer = nullptr;

    tunnelState->writeClientDone(buf, len, flag, xerrno);
}

void
TunnelStateData::Connection::dataSent(size_t amount)
{
    debugs(26, 3, "amount=" << amount);
    /* increment total object size */
    if (size_ptr)
        *size_ptr += amount;
}

void
TunnelStateData::Connection::write(MemBuf &bytes, AsyncCall::Pointer &callback)
{
    writer = callback;
    dirty = true;
    Comm::Write(conn, &bytes, callback);
}

template <typename Method>
void
TunnelStateData::Connection::initConnection(const Comm::ConnectionPointer &aConn, Method method, const char *name, TunnelStateData *tunnelState)
{
    debugs(26, 3, *this << " uses " << aConn);
    Must(!Comm::IsConnOpen(conn));
    Must(!closer);
    Must(Comm::IsConnOpen(aConn));
    conn = aConn;

    Assure(owner_);
    Assure(owner_ == tunnelState); // TODO: Remove this effectively unused parameter
    using Dialer = CommCbMemFunT<TunnelStateData, CommCloseCbParams>;
    // expand JobCallback(26, 4, Dialer, owner_, method) while supplying a meaningful method name
    closer = asyncCall(26, 4, name, Dialer(CbcPointer<Dialer::DestClass>(owner_), method));
    comm_add_close_handler(conn->fd, closer);
}

void
TunnelStateData::Connection::noteClosure()
{
    conn = nullptr;
    closer = nullptr;
    writer = nullptr; // may already be nil
    if (!receivedEof && bytesDestinationActive)
        owner_->stopProducingFor(bytesDestinationActive, false);
}

void
TunnelStateData::Connection::noteEof()
{
    debugs(26, 3, "from " << *this);
    receivedEof = true;
    owner_->stopProducingFor(bytesDestinationActive, true);

    if (sendResetAtEof_)
        return closeSilently(ResetWhenClosing::on); // close a problematic connection that sendEof() could not

    if (sentEof)
        return closeSilently(ResetWhenClosing::off); // close a connection that sendEof() half-closed

    // else continue to write to a connection that our peer has half-closed
}

void
TunnelStateData::Connection::sendEof()
{
    debugs(26, 3, "to " << *this);
    if (!sentEof && IsConnOpen(conn)) {
        if (writer) {
            // Wait for writing to end: Successful writeAll() will eventually call us again.
            return;
        }

        // bytesSource produced everything, and we consumed everything produced
        const auto signalSuccessfulWritingCompletion = !expectingToResetWhenClosing();

        if (receivedEof) {
            sentEof = true;
            closeSilently(signalSuccessfulWritingCompletion ? ResetWhenClosing::off : ResetWhenClosing::on);
            return;
        }

        if (signalSuccessfulWritingCompletion) {
            sentEof = true;
            Comm::HalfClose(conn->fd);
            return;
        }

        debugs(26, 5, "keep reading despite production problems at the bytesSource");
        sendResetAtEof_ = true;
        // Wait for noteEof(). It will be called by keepGoingAfterRead().
        // Checking that we expect a keepGoingAfterRead() call is difficult, but
        // all readers end up feeding bytesDestinationActive.
        Assure(bytesDestinationActive);
        Assure(bytesDestinationActive->stillProducing(owner_));
    }
}

void
TunnelStateData::writeClientDone(char *, size_t len, Comm::Flag flag, int xerrno)
{
    debugs(26, 3, client << ", " << len << " bytes written, flag=" << flag);

    if (flag == Comm::ERR_CLOSING)
        return;

    /* Error? */
    if (flag != Comm::OK) {
        debugs(26, 4, "to-client write failed: " << xerrno);
        client.error(xerrno); // may call comm_close
        return;
    }

    al->cache.responseWriteTimer.update();

    /* Valid data */
    statCounter.client_http.kbytes_out += len;
    server.dataSent(len);

    client.writeAll();
}

static void
tunnelTimeout(const CommTimeoutCbParams &io)
{
    TunnelStateData *tunnelState = static_cast<TunnelStateData *>(io.data);
    debugs(26, 3, io.conn);
    /* Temporary lock to protect our own feets (comm_close -> tunnelClientClosed -> Free) */
    CbcPointer<TunnelStateData> safetyLock(tunnelState);

    tunnelState->closeConnections();
}

void
TunnelStateData::closePendingConnection(const Comm::ConnectionPointer &conn, const char *reason)
{
    debugs(26, 3, "because " << reason << "; " << conn);
    assert(!server.conn);
    if (IsConnOpen(conn))
        conn->close();
}

void
TunnelStateData::closeConnections()
{
    if (Comm::IsConnOpen(server.conn))
        server.conn->close();
    if (Comm::IsConnOpen(client.conn))
        client.conn->close();
}

static void
tunnelDelayedClientRead(void *data)
{
    if (!data)
        return;

    TunnelStateData *tunnel = static_cast<TunnelStateData*>(data);
    const auto savedContext = CodeContext::Current();
    CodeContext::Reset(tunnel->codeContext);
    tunnel->client.readPending = nullptr;
    static uint64_t counter=0;
    debugs(26, 7, "Client read(2) delayed " << ++counter << " times");
    tunnel->copyRead(tunnel->client, tunnel->server, TunnelStateData::ReadClient);
    CodeContext::Reset(savedContext);
}

static void
tunnelDelayedServerRead(void *data)
{
    if (!data)
        return;

    TunnelStateData *tunnel = static_cast<TunnelStateData*>(data);
    const auto savedContext = CodeContext::Current();
    CodeContext::Reset(tunnel->codeContext);
    tunnel->server.readPending = nullptr;
    static uint64_t counter=0;
    debugs(26, 7, "Server read(2) delayed " << ++counter << " times");
    tunnel->copyRead(tunnel->server, tunnel->client, TunnelStateData::ReadServer);
    CodeContext::Reset(savedContext);
}

void
TunnelStateData::copyRead(Connection &from, Connection &to, IOCB * const completion)
{
    debugs(26, 5, "from=" << from << "; writing to=" << to);

    if (from.reader) {
        debugs(26, 5, "already reading");
        return;
    }

    if (from.readPending) {
        debugs(26, 5, "delayed by delay pools");
        return;
    }

    // There are only two copyRead() callers (for each tunnel direction):
    // * copyClientBytes() does not call copyRead() with from.preReadBytes.
    // * tunnelDelayedClientRead() is not reached until after this assertion.
    Assure(from.preReadBytes.isEmpty());

    if (from.len) {
        // Positive from.len implies that we failed to consume some of the
        // from.buf bytes after copying pre-read bytes or after the last read.
        // That can only happen when the bytesDestination body pipe was full at
        // that time. We still may be able to read more into from.buf, but we
        // simplify by only reading into an empty buffer.
        debugs(26, 5, "must drain I/O buffer first: " << from.len << " + " << from.bytesDestination);
        return;
    }

    assert(from.len == 0);

    // Stop reading from source if the destination is gone. This both increases
    // `from` chances to realize what happened at the `to` end and terminates an
    // otherwise potentially infinite stream of incoming `from` bytes.
    if (!Comm::IsConnOpen(to.conn)) {
        debugs(26, 4, "closing " << from << " because " << to << " is gone");
        from.conn->close();
        return;
    }

    const auto spaceSize = from.availableBufferSpaceSize();
    if (!spaceSize) {
        debugs(26, 5, "must drain body pipe first: " << from.bytesDestination);
        return;
    }

    // If only the minimum permitted read size is going to be attempted
    // then we schedule an event to try again in a few I/O cycles.
    // Allow at least 1 byte to be read every (0.3*10) seconds.
    int bw = from.bytesWanted(1, static_cast<int>(spaceSize));
    // XXX: Delay pools must not delay client-to-Squid traffic (i.e. when
    // from.readPendingFunc is tunnelDelayedClientRead()).
    // XXX: Bug #4913: For delay pools, use delayRead() API instead.
    if (bw == 1 && ++from.delayedLoops < 10) {
        from.readPending = this;
        eventAdd("tunnelDelayedServerRead", from.readPendingFunc, from.readPending, 0.3, true);
        return;
    }

    // XXX: This legacy callback lacks AsyncJob protection. However, check
    // whether the read handler is ready for those protections (i.e. do not
    // expect inCall to be nil).
    from.reader = commCbCall(5,4, "TunnelBlindCopyReadHandler", CommIoCbPtrFun(completion, this));
    comm_read(from.conn, from.buf, bw, from.reader);
}

// TODO: Move.
void
TunnelStateData::Connection::importPreReadBytes(const SBuf &bytes)
{
    Assure(!reader);
    Assure(!len);
    Assure(!(bytesDestination && bytesDestination->producedSize()));

    Assure(preReadBytes.isEmpty());
    preReadBytes = bytes;

    debugs(26, 3, side << Raw("pre-read bytes", preReadBytes.rawContent(), preReadBytes.length()).hex());
}

void
TunnelStateData::Connection::handlePreReadBytes()
{
    debugs(26, 5, "from " << side << ": " << preReadBytes.length());
    Assure(!preReadBytes.isEmpty());

    // no availableBufferSpaceSize() check here because we are putting pre-read
    // bytes directly into bytesDestinationActive rather than going through I/O.
    Assure(!len);
    Assure(!reader);
    Assure(bytesDestinationActive);
    const auto putSize = bytesDestinationActive->putMoreData(preReadBytes.rawContent(), preReadBytes.length());
    if (!putSize) {
        debugs(26, 5, "must drain body pipe first: " << bytesDestinationActive);
        return;
    }
    preReadBytes.consume(putSize);

    debugs(26, 7, "progress: " << putSize << '+' << preReadBytes.length());

    if (!preReadBytes.isEmpty()) {
        Assure(bytesDestinationActive);
        Assure(bytesDestinationActive->stillProducing(owner_));
        Assure(bytesDestinationActive->buf().hasContent()); // there is something to consume
        Assure(!bytesDestinationActive->buf().hasSpace()); // the consumer knows we are waiting
        debugs(26, 5, "wait for noteMoreBodySpaceAvailable() or noteBodyConsumerAborted()");
    }
}

void
TunnelStateData::copyClientBytes()
{
    // XXX: copyServerBytes() duplicates our code
    if (!client.preReadBytes.isEmpty())
        client.handlePreReadBytes(); // may make client.preReadBytes empty

    if (client.preReadBytes.isEmpty())
        copyRead(client, server, ReadClient);
    // else case has been handled by client.handlePreReadBytes() above
}

void
TunnelStateData::copyServerBytes()
{
    if (!server.preReadBytes.isEmpty())
        server.handlePreReadBytes(); // may make server.preReadBytes empty

    if (server.preReadBytes.isEmpty())
        copyRead(server, client, ReadServer);
    // else case has been handled by server.handlePreReadBytes() above
}

/**
 * Set the HTTP status for this request and sets the read handlers for client
 * and server side connections.
 */
static void
tunnelStartShoveling(TunnelStateData *tunnelState)
{
    debugs(26, 3, tunnelState->client << ' ' << tunnelState->server);

    assert(!tunnelState->transportWait);
    assert(!tunnelState->encryptionWait);
    assert(!tunnelState->peerWait);

    assert(tunnelState->server.conn);
    AsyncCall::Pointer timeoutCall = commCbCall(5, 4, "tunnelTimeout",
                                     CommTimeoutCbPtrFun(tunnelTimeout, tunnelState));
    commSetConnTimeout(tunnelState->server.conn, Config.Timeout.read, timeoutCall);

    *tunnelState->status_ptr = Http::scOkay;
    if (cbdataReferenceValid(tunnelState)) {

        tunnelState->ensureBodyPipeConsumption();

        if (tunnelState->http.valid() && tunnelState->http->getConn() && !tunnelState->http->getConn()->inBuf.isEmpty()) {
            SBuf * const in = &tunnelState->http->getConn()->inBuf;
            tunnelState->client.importPreReadBytes(*in);
            in->consume(); // ConnStateData buffer accounting after the shuffle.
        }

        tunnelState->copyClientBytes();
        tunnelState->copyServerBytes();
    }
}

void
TunnelStateData::startDirectBodyPipeConsumption()
{
    client.consumeFrom(server.bytesDestination);
    server.consumeFrom(client.bytesDestination);
}

void
TunnelStateData::ensureBodyPipeConsumption()
{
#if USE_ADAPTATION
    startAdaptationAccessCheck();
#else
    startDirectBodyPipeConsumption();
#endif
}

#if USE_ADAPTATION
void
TunnelStateData::startAdaptationAccessCheck()
{
    debugs(26, 7, "appliesToTunnels=" << Adaptation::Config::appliesToTunnels);
    if (!Adaptation::Config::appliesToTunnels) {
        startDirectBodyPipeConsumption();
        return;
    }

    // XXX: If an AccessCheck job never calls us back (e.g., because it threw;
    // AccessCheck lacks a swanSong() that would notify its initiator), the
    // corresponding tunnel direction stays blocked.
    // Other AccessCheck initiators share this problem.
    // The blocked direction does not time out on its own because each read in
    // the other direction resets the timeouts of both connections (see
    // keepGoingAfterRead()). The tunnel stays open until the other direction
    // ends (e.g., EOF) or stays idle for read_timeout.

    // XXX: Decide whether this fake transaction should share master transaction
    // with the "parent" CONNECT transaction:
    // * yes: Add MasterXaction::MakePortless<...initTunnelAdaptation>...
    //        and access.log logging code (at least).
    // * no: Explain how tunnel adaptation decisions are going to be relayed in
    //       access.log records that already relay CONNECT adaptation decisions.

    const HttpRequest::Pointer fakePutRequest = request->clone();
    fakePutRequest->method = Http::METHOD_PUT;
    // XXX: A PUT request with an absolute URL needs a URL scheme, but the Uri
    // object cloned above lacks one because CONNECT URLs do not have an
    // explicit scheme. Consider using a relative URL instead of specifying a
    // likely incorrect fake scheme OR send a "whether Squid is bumping" signal
    // by selecting from `http` and `https` schemes.
    fakePutRequest->url.setScheme(AnyP::PROTO_HTTP);
    // Make HttpRequest::expectingBody() true.
    fakePutRequest->header.putStr(Http::HdrType::TRANSFER_ENCODING, "chunked");
    Assure(!fakePutRequest->body_pipe);
    fakePutRequest->body_pipe = client.bytesDestination;

    const HttpReply::Pointer fakeOkReply = new HttpReply;
    fakeOkReply->sline.set(Http::ProtocolVersion(), Http::scOkay);
    Assure(!fakeOkReply->body_pipe);
    fakeOkReply->body_pipe = server.bytesDestination;

    const AccessLogEntryPointer fakeAle = new AccessLogEntry();
    fakeAle->cache.start_time = current_time;
    fakeAle->tcpClient = al->tcpClient;
    fakeAle->cache.port = al->cache.port;
    fakeAle->cache.caddr = al->cache.caddr;
    fakeAle->proxyProtocolHeader = al->proxyProtocolHeader;
#if USE_OPENSSL
    fakeAle->cache.sslClientCert = al->cache.sslClientCert;
#endif
    fakeAle->hier = al->hier;
    fakeAle->request = fakePutRequest.getRaw();
    HTTPMSGLOCK(fakeAle->request);
    fakeAle->syncNotes(fakePutRequest.getRaw());
    fakeAle->url = fakePutRequest->effectiveRequestUri();
    fakeAle->reply = fakeOkReply;

    const Adaptation::ServiceFilter reqmodSearch(Adaptation::methodReqmod, Adaptation::pointPreCache, fakePutRequest.getRaw(), nullptr, fakeAle);
    const auto reqmodCallback = asyncCallback(26, 3, TunnelStateData::noteReqmodAdaptationCheckDone, this);
    const auto reqmodJob = new TunnelAdaptationAccessCheck(reqmodSearch, reqmodCallback);
    client.adaptationAccessWait.start(reqmodJob, reqmodCallback);

    const Adaptation::ServiceFilter respmodSearch(Adaptation::methodRespmod, Adaptation::pointPreCache, fakePutRequest.getRaw(), fakeOkReply.getRaw(), fakeAle);
    const auto respmodCallback = asyncCallback(26, 3, TunnelStateData::noteRespmodAdaptationCheckDone, this);
    const auto respmodJob = new TunnelAdaptationAccessCheck(respmodSearch, respmodCallback);
    server.adaptationAccessWait.start(respmodJob, respmodCallback);
}

void
TunnelStateData::start()
{
    AsyncJob::start();

    if (http.valid() && http->getConn())
        http->getConn()->keepRunningAfterClientClosure(); // our swanSong() will stop it

    if (committedToServer) {
        // Our tunnelStartShoveling() requires open server.conn. Something could
        // start closing that connection before we were called. However, we
        // cannot be called after server.noteClosure() because subsequent
        // finishWritingAndDelete() would have deleted our non-writing job. We
        // would not be writing because we never write before start().
        tunnelStartShoveling(this);
    } else {
        debugs(26, 3, client);
        startSelectingDestinations(request.getRaw(), al, nullptr);
    }
}

void
TunnelStateData::swanSong()
{
    client.closeSilently(ResetWhenClosing::on);
    server.closeSilently(ResetWhenClosing::on);

    // XXX: Current code does not distinguish successful tunnel end from the
    // following two known and other special tunnel-killing events. Hence, we do
    // not access-log errors when such special conditions do happen.
    //
    // * callException(): The job is terminated by throwing an exception.
    // * handleStopRequest(): The job is terminated by an external force.
    //
    // We can and probably should add event-specific error logging code (TODO),
    // but that "create an error in each error event handler" approach will miss
    // unknown (i.e. "other") events. We need to mark a successful end somehow!

    // ConnStateData pipeline should contain the CONNECT we are performing
    // but it may be invalid already (bug 4392)
    if (const auto h = http.valid()) {
        if (const auto c = h->getConn()) {
            if (const auto ctx = c->pipeline.front())
                ctx->finished();
            Stop(c);
        }
    }

    BodyConsumer::swanSong();
    BodyProducer::swanSong();
}

bool
TunnelStateData::doneAll() const
{
#if USE_ADAPTATION
    // We ignore adaptationAccessWait because adaptation waiting can only start
    // after we commitToServer(). At that point, true noConnections() result
    // cannot change -- we will not open another to-server connection. And
    // without client and server connections, it is probably best to abort any
    // pending adaptation, even if we have some (pre)read virgin bytes to adapt.
#endif
    return !transportWait && !proxyProtocolWait && !encryptionWait && !peerWait && noConnections();
}

void
TunnelStateData::noteReqmodAdaptationCheckDone(TunnelAdaptationAccessCheck::Answer &answer)
{
    client.adaptationAccessWait.finish();

    if (answer.error)
        return endHarshly(*answer.error);

    server.consumeFrom(answer.adaptedMessage ? answer.adaptedMessage->body_pipe : client.bytesDestination);
}

void
TunnelStateData::Connection::produceFor(const BodyPipe::Pointer &destination)
{
    Assure(destination != bytesSource); // no loop

    Assure(destination);
    Assure(destination->stillProducing(owner_));
    Assure(!bytesDestination);
    bytesDestination = destination;
    Assure(!bytesDestinationActive);
    bytesDestinationActive = bytesDestination;
}

void
TunnelStateData::Connection::consumeFrom(const BodyPipe::Pointer &source)
{
    Assure(source != bytesDestination); // no loop

    Assure(source);
    Assure(!bytesSource);
    bytesSource = source;

    const auto didSetConsumer = bytesSource->setConsumerIfNotLate(owner_);
    // assume that adaptation does not auto-consume on various failures
    Assure(didSetConsumer);
}

void
TunnelStateData::endHarshly(std::unique_ptr<ErrorState> &newError)
{
    Assure(newError);
    debugs(26, 3, newError.get());

    // XXX: Partially duplicates the "bail" part of retryOrBail(), including
    // that code problems.
    peeringTimer.stop();

    if (!savedError) { // first error wins
        saveError(newError.release());
        Assure(savedError);
    }

    *status_ptr = savedError->httpStatus;
    al->updateError(Error(savedError->type, savedError->detail));
    if (const auto h = http.valid())
        h->updateError(Error(savedError->type, savedError->detail));

    // XXX: The above updated CONNECT ALE. Should not we update PUT ALE as well? And access-log that PUT??

    // We do not let any pending I/O to finish after one adaptation direction signaled termination.
    client.closeSilently(ResetWhenClosing::on);
    server.closeSilently(ResetWhenClosing::on);

    // Unlike retryOrBail(), we are only reachable via AsyncJob callbacks that
    // will automatically destroy this stopped job via callEnd()
    mustStop("non-bypassable error");
    Assure(inCall);
}

void
TunnelStateData::noteRespmodAdaptationCheckDone(TunnelAdaptationAccessCheck::Answer &answer)
{
    server.adaptationAccessWait.finish();

    if (answer.error)
        return endHarshly(*answer.error);

    client.consumeFrom(answer.adaptedMessage ? answer.adaptedMessage->body_pipe : server.bytesDestination);
}

#endif /* USE_ADAPTATION */

/**
 * All the pieces we need to write to client and/or server connection
 * have been written.
 * Call the tunnelStartShoveling to start the blind pump.
 */
static void
tunnelConnectedWriteDone(const Comm::ConnectionPointer &conn, char *, size_t len, Comm::Flag flag, int, void *data)
{
    TunnelStateData *tunnelState = (TunnelStateData *)data;
    debugs(26, 3, tunnelState->client << ", flag=" << flag);
    tunnelState->client.writer = nullptr;

    if (flag == Comm::ERR_CLOSING)
        return;

    if (flag != Comm::OK) {
        *tunnelState->status_ptr = Http::scInternalServerError;
        tunnelErrorComplete(conn->fd, data, 0);
        return;
    }

    if (auto http = tunnelState->http.get()) {
        http->out.headers_sz += len;
        http->out.size += len;
    }

    tunnelStartShoveling(tunnelState);
}

void
TunnelStateData::tunnelEstablishmentDone(Http::TunnelerAnswer &answer)
{
    peerWait.finish();
    server.len = 0;

    // XXX: al->http.code (i.e. *status_ptr) should not be (re)set
    // until we actually start responding to the client. Right here/now, we only
    // know how this cache_peer has responded to us.
    if (answer.peerResponseStatus != Http::scNone)
        *status_ptr = answer.peerResponseStatus;

    auto sawProblem = false;

    if (!answer.positive()) {
        sawProblem = true;
        assert(!answer.conn);
    } else if (!Comm::IsConnOpen(answer.conn) || fd_table[answer.conn->fd].closing()) {
        sawProblem = true;
        closePendingConnection(answer.conn, "conn was closed while waiting for tunnelEstablishmentDone");
    }

    if (!sawProblem) {
        assert(answer.positive()); // paranoid
        server.importPreReadBytes(answer.leftovers); // post-200 OK bytes (if any)
        notePeerReadyToShovel(answer.conn);
        return;
    }

    ErrorState *error = nullptr;
    if (answer.positive()) {
        error = new ErrorState(ERR_CANNOT_FORWARD, Http::scServiceUnavailable, request.getRaw(), al);
    } else {
        error = answer.squidError.get();
        Must(error);
        answer.squidError.clear(); // preserve error for errorSendComplete()
    }
    assert(error);
    saveError(error);
    retryOrBail("tunneler error");
}

void
TunnelStateData::notePeerReadyToShovel(const Comm::ConnectionPointer &conn)
{
    assert(!client.dirty);
    commitToServer(conn);

    if (!clientExpectsConnectResponse())
        tunnelStartShoveling(this); // ssl-bumped connection, be quiet
    else {
        *status_ptr = Http::scOkay;
        AsyncCall::Pointer call = commCbCall(5,5, "tunnelConnectedWriteDone",
                                             CommIoCbPtrFun(tunnelConnectedWriteDone, this));
        al->reply = HttpReply::MakeConnectionEstablished();
        const auto mb = al->reply->pack();
        client.write(*mb, call);
        delete mb;
    }
}

void
TunnelStateData::commitToServer(const Comm::ConnectionPointer &conn)
{
    committedToServer = true;
    banRetries = "committed to server";
    PeerSelectionInitiator::subscribed = false; // may already be false
    server.initConnection(conn, &TunnelStateData::serverClosed, "TunnelStateData::serverClosed", this);
}

static void
tunnelErrorComplete(int fd/*const Comm::ConnectionPointer &*/, void *data, size_t)
{
    TunnelStateData *tunnelState = (TunnelStateData *)data;
    debugs(26, 3, "FD " << fd);
    assert(tunnelState != nullptr);
    /* temporary lock to save our own feets (comm_close -> tunnelClientClosed -> Free) */
    CbcPointer<TunnelStateData> safetyLock(tunnelState);

    if (Comm::IsConnOpen(tunnelState->client.conn))
        tunnelState->client.conn->close();

    if (Comm::IsConnOpen(tunnelState->server.conn))
        tunnelState->server.conn->close();
}

void
TunnelStateData::noteConnection(HappyConnOpener::Answer &answer)
{
    transportWait.finish();

    updateAttempts(answer.n_tries);

    ErrorState *error = nullptr;
    if ((error = answer.error.get())) {
        banRetries = "HappyConnOpener gave up";
        Must(!Comm::IsConnOpen(answer.conn));
        syncHierNote(answer.conn, request->url.host());
        answer.error.clear();
    } else if (!Comm::IsConnOpen(answer.conn) || fd_table[answer.conn->fd].closing()) {
        error = new ErrorState(ERR_CANNOT_FORWARD, Http::scServiceUnavailable, request.getRaw(), al);
        closePendingConnection(answer.conn, "conn was closed while waiting for  noteConnection");
    }

    if (error) {
        saveError(error);
        retryOrBail("tried all destinations");
        return;
    }

    connectDone(answer.conn, request->url.host(), answer.reused);
}

void
TunnelStateData::connectDone(const Comm::ConnectionPointer &conn, const char *origin, const bool reused)
{
    Must(Comm::IsConnOpen(conn));

    if (reused)
        ResetMarkingsToServer(request.getRaw(), *conn);
    // else Comm::ConnOpener already applied proper/current markings

    // TODO: add pconn race state tracking

    syncHierNote(conn, origin);

#if USE_DELAY_POOLS
    /* no point using the delayIsNoDelay stuff since tunnel is nice and simple */
    if (conn->getPeer() && conn->getPeer()->options.no_delay)
        server.setDelayId(DelayId());
#endif

    netdbPingSite(request->url.host());

    if (proxyProtocolHeader) {
        return advanceDestination("send proxy protocol header", conn, [this, &conn]() {
            sendProxyProtocolHeader(conn);
        });
    }

    connectToPeerIfNeeded(conn);
}

/// handles an established unencrypted TCP connection to peer after we checked
/// and satisfied any applicable PROXY protocol requirements
void
TunnelStateData::connectToPeerIfNeeded(const Comm::ConnectionPointer &conn)
{
    request->peer_host = conn->getPeer() ? conn->getPeer()->host : nullptr;

    bool toOrigin = false; // same semantics as StateFlags::toOrigin
    if (const auto * const peer = conn->getPeer()) {
        request->prepForPeering(*peer);
        toOrigin = peer->options.originserver;
    } else {
        request->prepForDirect();
        toOrigin = true;
    }

    if (!toOrigin)
        connectToPeer(conn);
    else {
        notePeerReadyToShovel(conn);
    }
}

void
TunnelStateData::sendProxyProtocolHeader(const Comm::ConnectionPointer &conn)
{
    Assure(proxyProtocolHeader);
    const auto callback = asyncCallback(26, 4, TunnelStateData::proxyProtocolHeaderSent, this);
    const auto proxyProtocolWriter = new ProxyProtocolWriter(*proxyProtocolHeader, conn, request, callback, al);
    proxyProtocolWait.start(proxyProtocolWriter, callback);
}

/// callback to resume operations after writing a PROXY protocol header
void
TunnelStateData::proxyProtocolHeaderSent(ProxyProtocolWriterAnswer &answer)
{
    proxyProtocolWait.finish();

    ErrorState *error = nullptr;
    if (!answer.positive()) {
        Assure(!answer.conn);
        error = answer.squidError.get();
        Assure(error);
        answer.squidError.clear(); // preserve error for fail()
    } else if (!Comm::IsConnOpen(answer.conn) || fd_table[answer.conn->fd].closing()) {
        // The socket could get closed while our callback was queued. Sync
        // Connection. XXX: Connection::fd may already be stale/invalid here.
        closePendingConnection(answer.conn, "conn was closed while waiting for TunnelStateData::proxyProtocolHeaderSent");
        error = new ErrorState(ERR_CANNOT_FORWARD, Http::scServiceUnavailable, request.getRaw(), al);
    }

    if (error) {
        saveError(error);
        retryOrBail("proxy protocol error");
        return;
    }

    connectToPeerIfNeeded(answer.conn);
}

/// whether we have used up all permitted forwarding attempts
bool
TunnelStateData::exhaustedTries() const
{
    return n_tries >= Config.forward_max_tries;
}

void
tunnelStart(ClientHttpRequest * http)
{
    debugs(26, 3, MYNAME);
    /* Create state structure. */
    TunnelStateData *tunnelState = nullptr;
    ErrorState *err = nullptr;
    HttpRequest *request = http->request;
    char *url = http->uri;

    /*
     * client_addr.isNoAddr()  indicates this is an "internal" request
     * from peer_digest.c, asn.c, netdb.c, etc and should always
     * be allowed.  yuck, I know.
     */

    if (Config.accessList.miss && !request->client_addr.isNoAddr()) {
        /*
         * Check if this host is allowed to fetch MISSES from us (miss_access)
         * default is to allow.
         */
        ACLFilledChecklist ch(Config.accessList.miss, request, nullptr);
        ch.al = http->al;
        ch.src_addr = request->client_addr;
        ch.my_addr = request->my_addr;
        ch.syncAle(request, http->log_uri);
        if (ch.fastCheck().denied()) {
            debugs(26, 4, "MISS access forbidden.");
            http->updateLoggingTags(LOG_TCP_TUNNEL);
            err = new ErrorState(ERR_FORWARDING_DENIED, Http::scForbidden, request, http->al);
            http->al->http.code = Http::scForbidden;

            // XXX: Move miss_access check inside TunnelStateData to reduce code
            // duplication among errorSend() callers.
            if (http->getConn()->closedOnError())
                return;

            errorSend(http->getConn()->clientConnection, err);
            return;
        }
    }

    debugs(26, 3, request->method << ' ' << url << ' ' << request->http_ver);
    ++statCounter.server.all.requests;
    ++statCounter.server.other.requests;

    tunnelState = new TunnelStateData(http);
#if USE_DELAY_POOLS
    tunnelState->server.setDelayId(DelayId::DelayClient(http));
#endif
    AsyncJob::Start(tunnelState);
}

void
TunnelStateData::connectToPeer(const Comm::ConnectionPointer &conn)
{
    if (const auto p = conn->getPeer()) {
        if (p->secure.encryptTransport)
            return advanceDestination("secure connection to peer", conn, [this,&conn] {
            secureConnectionToPeer(conn);
        });
    }

    connectedToPeer(conn);
}

/// encrypts an established TCP connection to peer
void
TunnelStateData::secureConnectionToPeer(const Comm::ConnectionPointer &conn)
{
    const auto callback = asyncCallback(5, 4, TunnelStateData::noteSecurityPeerConnectorAnswer, this);
    const auto connector = new Security::BlindPeerConnector(request, conn, callback, al);
    encryptionWait.start(connector, callback);
}

/// starts a preparation step for an established connection; retries on failures
template <typename StepStart>
void
TunnelStateData::advanceDestination(const char *stepDescription, const Comm::ConnectionPointer &conn, const StepStart &startStep)
{
    // TODO: Extract destination-specific handling from TunnelStateData so that
    // all the awkward, limited-scope advanceDestination() calls can be replaced
    // with a single simple try/catch,retry block.
    try {
        startStep();
        // now wait for the step callback
    } catch (...) {
        debugs (26, 2, "exception while trying to " << stepDescription << ": " << CurrentException);
        closePendingConnection(conn, "connection preparation exception");
        if (!savedError)
            saveError(new ErrorState(ERR_CANNOT_FORWARD, Http::scInternalServerError, request.getRaw(), al));
        retryOrBail(stepDescription);
    }
}

/// callback handler for the connection encryptor
void
TunnelStateData::noteSecurityPeerConnectorAnswer(Security::EncryptorAnswer &answer)
{
    encryptionWait.finish();

    ErrorState *error = nullptr;
    assert(!answer.tunneled);
    if ((error = answer.error.get())) {
        assert(!answer.conn);
        answer.error.clear();
    } else if (!Comm::IsConnOpen(answer.conn) || fd_table[answer.conn->fd].closing()) {
        error = new ErrorState(ERR_CANNOT_FORWARD, Http::scServiceUnavailable, request.getRaw(), al);
        closePendingConnection(answer.conn, "conn was closed while waiting for noteSecurityPeerConnectorAnswer");
    }

    if (error) {
        saveError(error);
        retryOrBail("TLS peer connection error");
        return;
    }

    connectedToPeer(answer.conn);
}

void
TunnelStateData::connectedToPeer(const Comm::ConnectionPointer &conn)
{
    advanceDestination("establish tunnel through proxy", conn, [this,&conn] {
        establishTunnelThruProxy(conn);
    });
}

void
TunnelStateData::establishTunnelThruProxy(const Comm::ConnectionPointer &conn)
{
    const auto callback = asyncCallback(5, 4, TunnelStateData::tunnelEstablishmentDone, this);
    const auto tunneler = new Http::Tunneler(conn, request, callback, Config.Timeout.lifetime, al);
#if USE_DELAY_POOLS
    tunneler->setDelayId(server.delayId);
#endif
    peerWait.start(tunneler, callback);
}

void
TunnelStateData::noteDestination(Comm::ConnectionPointer path)
{
    destinationsFound = true;

    if (!path) { // decided to use a pinned connection
        // We can call usePinned() without fear of clashing with an earlier
        // forwarding attempt because PINNED must be the first destination.
        assert(destinations->empty());
        usePinned();
        return;
    }

    destinations->addPath(path);

    if (transportWait) {
        assert(!transporting());
        notifyConnOpener();
        return; // and continue to wait for tunnelConnectDone() callback
    }

    if (transporting())
        return; // and continue to receive destinations for backup

    startConnecting();
}

void
TunnelStateData::noteDestinationsEnd(ErrorState *selectionError)
{
    PeerSelectionInitiator::subscribed = false;
    destinations->destinationsFinalized = true;
    if (!destinationsFound) {

        // XXX: Honor clientExpectsConnectResponse() before replying.

        if (selectionError)
            return sendError(selectionError, "path selection has failed");

        // TODO: Merge with FwdState and remove this likely unnecessary check.
        if (savedError)
            return sendError(savedError, "path selection found no paths (with an impossible early error)");

        return sendError(new ErrorState(ERR_CANNOT_FORWARD, Http::scInternalServerError, request.getRaw(), al),
                         "path selection found no paths");
    }
    // else continue to use one of the previously noted destinations;
    // if all of them fail, tunneling as whole will fail
    Must(!selectionError); // finding at least one path means selection succeeded

    if (transportWait) {
        assert(!transporting());
        notifyConnOpener();
        return; // and continue to wait for the noteConnection() callback
    }

    if (transporting()) {
        // We are already using a previously opened connection (but were also
        // receiving more destinations in case we need to re-forward).
        debugs(17, 7, "keep transporting");
        return;
    }

    // destinationsFound, but none of them worked, and we were waiting for more
    assert(savedError);
    // XXX: Honor clientExpectsConnectResponse() before replying.
    sendError(savedError, "all found paths have failed");
}

/// Whether a tunneling attempt to some selected destination X is in progress
/// (after successfully opening/reusing a transport connection to X).
/// \sa transportWait
bool
TunnelStateData::transporting() const
{
    return proxyProtocolWait || encryptionWait || peerWait || committedToServer;
}

/// remembers an error to be used if there will be no more connection attempts
void
TunnelStateData::saveError(ErrorState *error)
{
    debugs(26, 4, savedError << " ? " << error);
    assert(error);
    delete savedError; // may be nil
    savedError = error;
}

/// Starts sending the given error message to the client, leading to the
/// eventual transaction termination. Call with savedError to send savedError.
void
TunnelStateData::sendError(ErrorState *finalError, const char *reason)
{
    debugs(26, 3, "aborting transaction for " << reason);

    peeringTimer.stop();

    cancelStep(reason);

    assert(finalError);

    // get rid of any cached error unless that is what the caller is sending
    if (savedError != finalError)
        delete savedError; // may be nil
    savedError = nullptr;

    // we cannot try other destinations after responding with an error
    PeerSelectionInitiator::subscribed = false; // may already be false

    *status_ptr = finalError->httpStatus;
    finalError->callback = tunnelErrorComplete;
    // XXX: `callback_data` is not cbdata-protected, so this code path is only
    // safe if `this` does not get destroyed until tunnelErrorComplete().
    finalError->callback_data = this;

    if (http->getConn()->closedOnError())
        return;

    errorSend(client.conn, finalError);
}

/// Notify a pending subtask, if any, that we no longer need its help. We do not
/// have to do this -- the subtask job will eventually end -- but ending it
/// earlier reduces waste and may reduce DoS attack surface.
void
TunnelStateData::cancelStep(const char *reason)
{
    transportWait.cancel(reason);
    encryptionWait.cancel(reason);
    peerWait.cancel(reason);
}

void
TunnelStateData::startConnecting()
{
    assert(!destinations->empty());
    assert(!transporting());

    delete savedError; // may still be nil
    savedError = nullptr;
    request->hier.peer_reply_status = Http::scNone;

    proxyProtocolHeader = OutgoingProxyProtocolHeader(request, al);

    const auto callback = asyncCallback(17, 5, TunnelStateData::noteConnection, this);
    const auto cs = new HappyConnOpener(destinations, callback, request, startTime, n_tries, al);
    cs->setHost(request->url.host());
    cs->setRetriable(false);
    cs->allowPersistent(false);
    destinations->notificationPending = true; // start() is async
    transportWait.start(cs, callback);
}

/// send request on an existing connection dedicated to the requesting client
void
TunnelStateData::usePinned()
{
    Must(request);
    const auto connManager = request->pinnedConnection();
    try {
        const auto serverConn = ConnStateData::BorrowPinnedConnection(request.getRaw(), al);
        debugs(26, 7, "pinned peer connection: " << serverConn);

        updateAttempts(n_tries + 1);

        // Set HttpRequest pinned related flags for consistency even if
        // they are not really used by tunnel.cc code.
        request->flags.pinned = true;
        if (connManager->pinnedAuth())
            request->flags.auth = true;

        // the server may close the pinned connection before this request
        const auto reused = true;
        connectDone(serverConn, connManager->pinning.host, reused);
    } catch (ErrorState * const error) {
        syncHierNote(nullptr, connManager ? connManager->pinning.host : request->url.host());
        // XXX: Honor clientExpectsConnectResponse() before replying.
        // a PINNED path failure is fatal; do not wait for more paths
        sendError(error, "pinned path failure");
        return;
    }

}

CBDATA_CLASS_INIT(TunnelStateData);

bool
TunnelStateData::noConnections() const
{
    return !Comm::IsConnOpen(server.conn) && !Comm::IsConnOpen(client.conn);
}

#if USE_DELAY_POOLS
void
TunnelStateData::Connection::setDelayId(DelayId const &newDelay)
{
    delayId = newDelay;
}

#endif

/// makes sure connection opener knows that the destinations have changed
void
TunnelStateData::notifyConnOpener()
{
    if (destinations->notificationPending) {
        debugs(17, 7, "reusing pending notification");
    } else {
        destinations->notificationPending = true;
        CallJobHere(17, 5, transportWait.job(), HappyConnOpener, noteCandidatesChange);
    }
}

const char *
TunnelStateData::status() const
{
    static SBuf buf;
    buf.clear();

    SBufStream os(buf);
    os.write(" [", 2);

    os << client;
    if (committedToServer)
        os << server;

    os << ' ' << id << ']';
    buf = os.buf();
    return buf.c_str();
}

/**
 * Sets up a TCP tunnel through Squid and starts shoveling traffic.
 * \param request the request that initiated/caused this tunnel
 * \param clientConn the already accepted client-to-Squid TCP connection
 * \param srvConn the already established Squid-to-server TCP connection
 * \param preReadServerData server-sent bytes to be forwarded to the client
 */
void
switchToTunnel(HttpRequest *request, const Comm::ConnectionPointer &clientConn, const Comm::ConnectionPointer &srvConn, const SBuf &preReadServerData)
{
    Must(Comm::IsConnOpen(clientConn));
    Must(Comm::IsConnOpen(srvConn));

    debugs(26,5, "Revert to tunnel FD " << clientConn->fd << " with FD " << srvConn->fd);

    /* Create state structure. */
    ++statCounter.server.all.requests;
    ++statCounter.server.other.requests;

    auto conn = request->clientConnectionManager.get();
    Must(conn);
    Http::StreamPointer context = conn->pipeline.front();
    Must(context && context->http);

    debugs(26, 3, request->method << " " << context->http->uri << " " << request->http_ver);

    TunnelStateData *tunnelState = new TunnelStateData(context->http);
    tunnelState->commitToServer(srvConn);

    request->hier.resetPeerNotes(srvConn, tunnelState->getHost());

#if USE_DELAY_POOLS
    /* no point using the delayIsNoDelay stuff since tunnel is nice and simple */
    if (!srvConn->getPeer() || !srvConn->getPeer()->options.no_delay)
        tunnelState->server.setDelayId(DelayId::DelayClient(context->http));
#endif

    request->peer_host = srvConn->getPeer() ? srvConn->getPeer()->host : nullptr;

    debugs(26, 4, "determine post-connect handling pathway.");
    if (const auto peer = srvConn->getPeer())
        request->prepForPeering(*peer);
    else
        request->prepForDirect();

    tunnelState->server.importPreReadBytes(preReadServerData);

    AsyncJob::Start(tunnelState);
}

