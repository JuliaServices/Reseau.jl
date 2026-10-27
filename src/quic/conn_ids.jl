# Connection IDs (RFC 9000 Section 5.1): the peer's, which this endpoint
# sends to, and its own, which the peer sends to, each with a sequence number
# and a stateless reset token (Section 10.3). `_PeerConnIDs` follows quic-go's
# connIDManager and `_LocalConnIDs` its connIDGenerator. Both queue the frames
# they need sent; the connection sends them in 1-RTT packets.

# The peer's connection IDs this endpoint keeps, the one in use included,
# advertised as active_connection_id_limit (quic-go's MaxActiveConnectionIDs).
const _MAX_ACTIVE_CONNECTION_IDS = 4
# The most connection IDs this endpoint issues at once (quic-go's
# MaxIssuedConnectionIDs).
const _MAX_ISSUED_CONNECTION_IDS = 6
# On average, this many packets go to one of the peer's connection IDs before
# the next is used (quic-go's PacketsPerConnectionID); the actual count is
# random, to hide the loss rate from on-path observers.
const _PACKETS_PER_CONNECTION_ID = 10_000
const _RESET_TOKEN_LEN = 16
# A stateless reset is at least this long: a short header's first byte, at
# least 4 unpredictable bytes, and the token (RFC 9000 Section 10.3).
const _MIN_STATELESS_RESET_LEN = 21

# Sent-frame kinds (see `_SentFrame`): a NEW_CONNECTION_ID or
# RETIRE_CONNECTION_ID frame, its sequence number kept as `offset`.
const _SF_NEW_CONNECTION_ID = 0x10
const _SF_RETIRE_CONNECTION_ID = 0x11

"""
    _reset_token(key, cid) -> Vector{UInt8}

The stateless reset token for one of this endpoint's connection IDs: the
first 16 bytes of HMAC-SHA256 over `cid` with the endpoint's stateless reset
key, so that the endpoint can still compute it after losing the connection's
state, or random bytes without a key, as in quic-go.
"""
function _reset_token(key::Union{Nothing, Vector{UInt8}}, cid::AbstractVector{UInt8})::Vector{UInt8}
    key === nothing && return rand(Random.RandomDevice(), UInt8, _RESET_TOKEN_LEN)
    mac = _hmac_data(_HASH_SHA256, key, cid)
    token = mac[1:_RESET_TOKEN_LEN]
    _securezero!(mac)
    return token
end

struct _PeerConnID
    seq::UInt64
    cid::Vector{UInt8}
    reset_token::Vector{UInt8}
end

"""
    _PeerConnIDs

The connection IDs the peer issued, as quic-go's connIDManager keeps them:
the one in use (`active_*`), with its stateless reset token once known, and
the rest by sequence number in `queue`. The first switch to a new one comes as
soon as the handshake completes and one is available, and later ones after
`packets_per_cid` packets while at least half the limit is queued.
`retire_queue` holds the sequence numbers to send RETIRE_CONNECTION_ID for.
"""
mutable struct _PeerConnIDs
    queue::Vector{_PeerConnID}
    handshake_complete::Bool
    active_seq::UInt64
    highest_retired::UInt64
    active_cid::Vector{UInt8}
    active_reset_token::Union{Nothing, Vector{UInt8}}
    packets_since_change::Int
    packets_per_cid::Int
    retire_queue::Vector{UInt64}
end

_PeerConnIDs(initial_dcid::Vector{UInt8}) =
    _PeerConnIDs(_PeerConnID[], false, UInt64(0), UInt64(0), initial_dcid, nothing, 0, 0, UInt64[])

"""
    _peer_cids_add!(m, seq, retire_prior_to, cid, reset_token) -> nothing or _TransportError

Handle a NEW_CONNECTION_ID frame (RFC 9000 Section 19.15): retire what its
Retire Prior To covers, switching away from the connection ID in use if
needed, and keep the new one, up to `_MAX_ACTIVE_CONNECTION_IDS` in all.
"""
function _peer_cids_add!(
        m::_PeerConnIDs,
        seq::UInt64,
        retire_prior_to::UInt64,
        cid::AbstractVector{UInt8},
        reset_token::AbstractVector{UInt8},
    )::Union{Nothing, _TransportError}
    err = _peer_cids_add_frame!(m, seq, retire_prior_to, cid, reset_token)
    err === nothing || return err
    length(m.queue) >= _MAX_ACTIVE_CONNECTION_IDS &&
        return _TransportError(_CONNECTION_ID_LIMIT_ERROR, UInt64(0x18), "too many connection IDs")
    return nothing
end

function _peer_cids_add_frame!(
        m::_PeerConnIDs,
        seq::UInt64,
        retire_prior_to::UInt64,
        cid::AbstractVector{UInt8},
        reset_token::AbstractVector{UInt8},
    )::Union{Nothing, _TransportError}
    # A reordered frame for a connection ID already retired, or older than the
    # one in use, is retired at once.
    if seq < m.active_seq || seq < m.highest_retired
        push!(m.retire_queue, seq)
        return nothing
    end
    # Retire queued connection IDs below Retire Prior To; the one in use is
    # replaced below.
    if retire_prior_to > m.highest_retired
        n = 0
        for e in m.queue
            e.seq >= retire_prior_to && break
            push!(m.retire_queue, e.seq)
            n += 1
        end
        deleteat!(m.queue, 1:n)
        m.highest_retired = retire_prior_to
    end
    seq == m.active_seq && return nothing
    err = _peer_cids_insert!(m, seq, cid, reset_token)
    err === nothing || return err
    # The queue cannot be empty here.
    m.active_seq < retire_prior_to && _peer_cids_update!(m)
    return nothing
end

function _peer_cids_insert!(
        m::_PeerConnIDs,
        seq::UInt64,
        cid::AbstractVector{UInt8},
        reset_token::AbstractVector{UInt8},
    )::Union{Nothing, _TransportError}
    if isempty(m.queue) || m.queue[end].seq < seq
        push!(m.queue, _PeerConnID(seq, Vector{UInt8}(cid), Vector{UInt8}(reset_token)))
        return nothing
    end
    for (i, e) in enumerate(m.queue)
        if e.seq == seq
            e.cid == cid ||
                return _TransportError(_PROTOCOL_VIOLATION, UInt64(0x18), "received conflicting connection IDs for sequence number $seq")
            e.reset_token == reset_token ||
                return _TransportError(_PROTOCOL_VIOLATION, UInt64(0x18), "received conflicting stateless reset tokens for sequence number $seq")
            return nothing
        end
        if e.seq > seq
            insert!(m.queue, i, _PeerConnID(seq, Vector{UInt8}(cid), Vector{UInt8}(reset_token)))
            return nothing
        end
    end
    return nothing
end

# Retires the connection ID in use for the first one queued.
function _peer_cids_update!(m::_PeerConnIDs)::Nothing
    push!(m.retire_queue, m.active_seq)
    m.highest_retired = max(m.highest_retired, m.active_seq)
    e = popfirst!(m.queue)
    m.active_seq = e.seq
    m.active_cid = e.cid
    m.active_reset_token = e.reset_token
    m.packets_since_change = 0
    m.packets_per_cid = _PACKETS_PER_CONNECTION_ID ÷ 2 + rand(0:(_PACKETS_PER_CONNECTION_ID - 1))
    return nothing
end

# The client changes the connection ID it sends to after a Retry, and for the
# one the server chose in its first Initial (RFC 9000 Section 7.2).
function _peer_cids_change_initial!(m::_PeerConnIDs, cid::Vector{UInt8})::Nothing
    m.active_seq == 0 || throw(ArgumentError("expected the first connection ID to have sequence number 0"))
    m.active_cid = cid
    return nothing
end

# The server's stateless_reset_token transport parameter, for its first
# connection ID.
function _peer_cids_set_reset_token!(m::_PeerConnIDs, token::Vector{UInt8})::Nothing
    m.active_seq == 0 || throw(ArgumentError("expected the first connection ID to have sequence number 0"))
    m.active_reset_token = token
    return nothing
end

# The connection ID in the server's preferred_address transport parameter,
# which has sequence number 1 (RFC 9000 Section 5.1.1).
_peer_cids_add_preferred!(m::_PeerConnIDs, cid::AbstractVector{UInt8}, reset_token::AbstractVector{UInt8}) =
    _peer_cids_insert!(m, UInt64(1), cid, reset_token)

_peer_cids_sent_packet!(m::_PeerConnIDs)::Nothing = (m.packets_since_change += 1; nothing)

function _peer_cids_should_update(m::_PeerConnIDs)::Bool
    m.handshake_complete || return false
    # The first change comes as early as possible.
    !isempty(m.queue) && m.active_seq == 0 && return true
    return 2 * length(m.queue) >= _MAX_ACTIVE_CONNECTION_IDS && m.packets_since_change >= m.packets_per_cid
end

"The connection ID to send 1-RTT packets to, switching to the next first when due."
function _peer_cids_get!(m::_PeerConnIDs)::Vector{UInt8}
    _peer_cids_should_update(m) && _peer_cids_update!(m)
    return m.active_cid
end

struct _LocalConnID
    seq::UInt64
    cid::Vector{UInt8}
    reset_token::Vector{UInt8}
end

# Differs from quic-go: a server's endpoint routes the Destination Connection
# ID of the client's first Initial until the connection ends, rather than
# retiring it once the handshake completes, so a late copy of that Initial
# cannot start a second connection.
"""
    _LocalConnIDs

This endpoint's connection IDs, as quic-go's connIDGenerator issues them:
those the peer may use (`active`, sequence number 0 being the one chosen
for the handshake), and the highest sequence number issued. `new_queue`
holds the sequence numbers to send NEW_CONNECTION_ID for; `added` and
`retired` the connection IDs the endpoint has yet to start or stop routing
here.
"""
mutable struct _LocalConnIDs
    active::Vector{_LocalConnID}
    highest_seq::UInt64
    reset_key::Union{Nothing, Vector{UInt8}}
    new_queue::Vector{UInt64}
    added::Vector{Vector{UInt8}}
    retired::Vector{Vector{UInt8}}
end

function _LocalConnIDs(initial_cid::Vector{UInt8}, reset_key::Union{Nothing, Vector{UInt8}})
    first = _LocalConnID(UInt64(0), initial_cid, _reset_token(reset_key, initial_cid))
    return _LocalConnIDs([first], UInt64(0), reset_key, UInt64[], Vector{UInt8}[], Vector{UInt8}[])
end

_local_cid_index(g::_LocalConnIDs, seq::UInt64)::Union{Nothing, Int} = findfirst(e -> e.seq == seq, g.active)

"""
    _local_cids_set_max_active!(g, limit)

Issue connection IDs up to the peer's active_connection_id_limit, which
counts the one used in the handshake, and at most
`_MAX_ISSUED_CONNECTION_IDS`.
"""
function _local_cids_set_max_active!(g::_LocalConnIDs, limit::UInt64)::Nothing
    for _ in length(g.active):(Int(min(limit, UInt64(_MAX_ISSUED_CONNECTION_IDS))) - 1)
        _local_cids_issue!(g)
    end
    return nothing
end

"""
    _local_cids_retire!(g, seq, packet_dcid) -> nothing or _TransportError

Handle a RETIRE_CONNECTION_ID frame (RFC 9000 Section 19.16) that arrived in
a packet sent to `packet_dcid`, issuing a replacement unless the retired
connection ID was the handshake's.
"""
function _local_cids_retire!(g::_LocalConnIDs, seq::UInt64, packet_dcid::AbstractVector{UInt8})::Union{Nothing, _TransportError}
    seq > g.highest_seq &&
        return _TransportError(_PROTOCOL_VIOLATION, UInt64(0x19), "retired connection ID $seq (highest issued: $(g.highest_seq))")
    i = _local_cid_index(g, seq)
    # Already retired: a duplicate frame.
    i === nothing && return nothing
    e = g.active[i]
    e.cid == packet_dcid &&
        return _TransportError(_PROTOCOL_VIOLATION, UInt64(0x19), "retired connection ID $seq, which was used as the Destination Connection ID on this packet")
    deleteat!(g.active, i)
    push!(g.retired, e.cid)
    seq == 0 || _local_cids_issue!(g)
    return nothing
end

function _local_cids_issue!(g::_LocalConnIDs)::Nothing
    cid = _random_cid()
    g.highest_seq += 1
    push!(g.active, _LocalConnID(g.highest_seq, cid, _reset_token(g.reset_key, cid)))
    push!(g.added, cid)
    push!(g.new_queue, g.highest_seq)
    return nothing
end
