using Test
using Reseau

# Connection IDs and what hangs off them (RFC 9000): Retry (Section
# 17.2.5), stateless resets (Section 10.3), and the NEW_CONNECTION_ID and
# RETIRE_CONNECTION_ID frames (Sections 5.1, 19.15, 19.16), with connections
# driven in memory.
# quic_go_conn_ids_tests.jl ports quic-go's unit tests of the connection ID
# bookkeeping itself.

@isdefined(_QcnHarness) || include("quic_harness.jl")

const QCI = Reseau.QUIC

# The first packet of a datagram.
_qci_header(dgram) = first(QCI._datagram_packets(dgram, 1, length(dgram), QCI._LOCAL_CID_LEN))

# A Retry from the server for the client's first Initial `dgram`, moving it
# to `rscid`; the integrity tag is computed over `odcid`.
function _qci_retry(dgram, rscid; token = Vector{UInt8}("retry token"), odcid = nothing)
    hdr = _qci_header(dgram)
    return QCI._retry_packet(QCI._QUIC_V1, dgram[hdr.scid], rscid, token, odcid === nothing ? dgram[hdr.dcid] : odcid)
end

# A harness whose client followed a Retry: returns it with the Retry's Source
# Connection ID, the server not yet created. `server_retry_scid` is what the
# server then puts in retry_source_connection_id.
function _qci_retried_harness(; server_retry_scid = :rscid)
    h = _QcnHarness()
    first_dgram = QCI._next_datagram!(h.client, h.now)
    rscid = rand(UInt8, 8)
    QCI._receive_datagram!(h.client, _qci_retry(first_dgram, rscid), h.now)
    dgram = QCI._next_datagram!(h.client, h.now)
    hdr = _qci_header(dgram)
    rs = server_retry_scid === :rscid ? rscid : server_retry_scid
    h.server = QCI._accept_connection(h.server_config, dgram, hdr, h.now;
        original_dcid = h.client.original_dcid, retry_scid = rs)
    QCI._receive_datagram!(h.server, dgram, h.now)
    return h, rscid, first_dgram, dgram
end

# A stateless reset of `len` bytes ending with `token`.
function _qci_reset(token; len = 42)
    reset = rand(UInt8, len - 16)
    reset[1] = (reset[1] & 0x7f) | 0x40
    return vcat(reset, token)
end

_qci_settle!(h) = _qcn_run!(h; done = h -> false, max_time = h.now + 1_000_000_000)

@testset "QUIC connection IDs, Retry, and stateless resets" begin
    @testset "a client follows a Retry (RFC 9000 Section 17.2.5)" begin
        h, rscid, first_dgram, dgram = _qci_retried_harness()
        client = h.client
        @test client.retry_scid == rscid
        @test client.peer_cid == rscid
        # The new Initial goes to the Retry's Source Connection ID, carries its
        # token, keeps the client's own connection ID, and numbers on.
        hdr = _qci_header(dgram)
        @test hdr.type == QCI._PacketType.Initial
        @test dgram[hdr.dcid] == rscid
        @test dgram[hdr.scid] == client.local_cid
        @test dgram[hdr.token] == Vector{UInt8}("retry token")
        @test length(dgram) >= 1200
        @test client.spaces[QCI._INITIAL_SPACE].next_pn == 2
        # Nothing of the first Initial is still in flight.
        @test [p.pn for p in client.spaces[QCI._INITIAL_SPACE].sent] == [1]
        @test _qcn_run!(h)
        @test client.error === nothing && h.server.error === nothing
        @test client.peer_params.original_destination_connection_id == client.original_dcid
        @test client.peer_params.retry_source_connection_id == rscid
        # The token proved the client's address, so the server is not held to
        # three times what it received (RFC 9000 Section 8.1.2).
        @test h.server.retry_scid == rscid
        @test h.server.address_validated
    end

    @testset "a client ignores Retries it must not follow" begin
        # quic-go connection_test.go "handling Retry": "ignores Retry packets
        # with the a wrong Integrity tag", "ignores Retry packets if the server
        # didn't change the connection ID", "ignores Retry packets after
        # receiving a regular packet"; and RFC 9000 Section 17.2.5.2: only
        # one Retry, and none with an empty token.
        h = _QcnHarness()
        client = h.client
        dgram = QCI._next_datagram!(client, h.now)
        odcid = copy(client.original_dcid)
        bad_tag = _qci_retry(dgram, rand(UInt8, 8))
        bad_tag[end] ⊻= 0x01
        QCI._receive_datagram!(client, bad_tag, h.now)
        @test client.retry_scid === nothing && client.peer_cid == odcid
        QCI._receive_datagram!(client, _qci_retry(dgram, odcid), h.now)
        @test client.retry_scid === nothing && client.peer_cid == odcid
        # An empty token: built by hand, since `_retry_packet` refuses one.
        hdr = _qci_header(dgram)
        empty_token = UInt8[0xf0, 0x00, 0x00, 0x00, 0x01, UInt8(length(hdr.scid)), dgram[hdr.scid]..., 0x08, rand(UInt8, 8)...]
        append!(empty_token, QCI._retry_integrity_tag(odcid, empty_token))
        QCI._receive_datagram!(client, empty_token, h.now)
        @test client.retry_scid === nothing && client.peer_cid == odcid
        # One Retry is followed; a second is not.
        rscid = rand(UInt8, 8)
        QCI._receive_datagram!(client, _qci_retry(dgram, rscid), h.now)
        @test client.retry_scid == rscid
        token = copy(client.retry_token)
        QCI._receive_datagram!(client, _qci_retry(dgram, rand(UInt8, 8); token = UInt8[1, 2, 3]), h.now)
        @test client.retry_scid == rscid && client.peer_cid == rscid && client.retry_token == token
        @test client.state == QCI._ConnState.Handshaking
        # Nor after a packet from the server.
        h2 = _QcnHarness()
        @test _qcn_run!(h2)
        cid = copy(h2.client.peer_cid)
        QCI._receive_datagram!(h2.client, _qci_retry(dgram, rand(UInt8, 8); odcid = h2.client.original_dcid), h2.now)
        @test h2.client.retry_scid === nothing && h2.client.peer_cid == cid
    end

    @testset "after a Retry the server must authenticate it (RFC 9000 Section 7.3)" begin
        # quic-go connection_test.go "transport parameters": "errors if the
        # transport parameters don't contain the retry_source_connection_id,
        # if a Retry was performed", "... contain the wrong
        # retry_source_connection_id, if a Retry was performed", "... contain
        # the retry_source_connection_id, if no Retry was performed".
        h, rscid, _, _ = _qci_retried_harness()
        @test _qcn_run!(h)
        client = h.client
        good = client.peer_params
        check(params) = QCI._check_peer_transport_parameters(client, params)
        @test check(good) === nothing
        err = check(_qcn_with(good; retry_source_connection_id = nothing))
        @test err isa QCI._TransportError && err.code == QCI._TRANSPORT_PARAMETER_ERROR
        @test err.reason == "missing retry_source_connection_id"
        err = check(_qcn_with(good; retry_source_connection_id = rand(UInt8, 8)))
        @test err isa QCI._TransportError && err.code == QCI._TRANSPORT_PARAMETER_ERROR
        h2 = _QcnHarness()
        @test _qcn_run!(h2)
        err = QCI._check_peer_transport_parameters(h2.client, _qcn_with(h2.client.peer_params; retry_source_connection_id = rscid))
        @test err isa QCI._TransportError && err.code == QCI._TRANSPORT_PARAMETER_ERROR
        @test err.reason == "received retry_source_connection_id, although no Retry was performed"
        # And end to end: a server that leaves it out fails the handshake.
        h3, _, _, _ = _qci_retried_harness(; server_retry_scid = nothing)
        @test !_qcn_run!(h3; max_time = h3.now + 5_000_000_000)
        @test h3.client.error !== nothing && h3.client.error.code == QCI._TRANSPORT_PARAMETER_ERROR
    end

    @testset "connection IDs are issued, used, and retired after the handshake" begin
        h = _QcnHarness()
        @test _qcn_run!(h)
        _qci_settle!(h)
        client, server = h.client, h.server
        limit = QCI._MAX_ACTIVE_CONNECTION_IDS
        @test client.local_params.active_connection_id_limit == limit
        # Each side issued up to the other's limit, counting the handshake's.
        for conn in (client, server)
            @test conn.local_cids.highest_seq == limit - 1
            @test conn.peer_cids.active_seq == 1
            @test length(conn.peer_cids.queue) == limit - 2
        end
        # Both switched to the other's first new connection ID and retired the
        # handshake's, which is not replaced.
        @test [e.seq for e in server.local_cids.active] == 1:(limit - 1)
        @test [e.seq for e in client.local_cids.active] == 1:(limit - 1)
        @test server.local_cids.retired == [server.local_cid]
        @test client.peer_cids.active_cid == server.local_cids.active[1].cid
        # 1-RTT packets go to it, and long header ones would too: a datagram
        # has one Destination Connection ID (RFC 9000 Section 12.2).
        last_client = _qcn_sent(h, true)[end].bytes
        @test last_client[2:9] == server.local_cids.active[1].cid
        @test client.peer_cid == server.local_cid
        # Its stateless reset token is now the one checked.
        @test client.peer_cids.active_reset_token == server.local_cids.active[1].reset_token
        @test client.peer_cids.active_reset_token != client.peer_params.stateless_reset_token
    end

    @testset "lost connection ID frames are sent again" begin
        h = _QcnHarness()
        @test _qcn_run!(h)
        _qci_settle!(h)
        server = h.server
        f = QCI._SentFrame(QCI._SF_NEW_CONNECTION_ID, UInt64(0), Int64(2), Int64(0), false)
        QCI._on_frame_lost!(server, server.spaces[3], f)
        @test server.local_cids.new_queue == UInt64[2]
        # Not twice, and not once retired.
        QCI._on_frame_lost!(server, server.spaces[3], f)
        @test server.local_cids.new_queue == UInt64[2]
        _qci_settle!(h)
        @test isempty(server.local_cids.new_queue)
        QCI._on_frame_lost!(server, server.spaces[3], QCI._SentFrame(QCI._SF_NEW_CONNECTION_ID, UInt64(0), Int64(0), Int64(0), false))
        @test isempty(server.local_cids.new_queue)
        client = h.client
        QCI._on_frame_lost!(client, client.spaces[3], QCI._SentFrame(QCI._SF_RETIRE_CONNECTION_ID, UInt64(0), Int64(0), Int64(0), false))
        @test client.peer_cids.retire_queue == UInt64[0]
        _qci_settle!(h)
        @test isempty(client.peer_cids.retire_queue)
        @test client.error === nothing && server.error === nothing
    end

    @testset "Retire Prior To moves the peer off its connection IDs (RFC 9000 Section 5.1.2)" begin
        h = _QcnHarness()
        @test _qcn_run!(h)
        _qci_settle!(h)
        client, server = h.client, h.server
        # The server issues a new connection ID retiring all those before it.
        ids = server.local_cids
        new_cid = rand(UInt8, 8)
        token = rand(UInt8, 16)
        ids.highest_seq += 1
        @test ids.highest_seq == 4
        push!(ids.active, QCI._LocalConnID(UInt64(4), new_cid, token))
        _qcn_inject!(h, false, _qcn_frames(QCI._append_new_connection_id_frame!, UInt64(4), UInt64(4), new_cid, token))
        @test client.error === nothing
        @test client.peer_cids.active_seq == 4
        @test client.peer_cids.active_cid == new_cid
        @test client.peer_cids.active_reset_token == token
        @test isempty(client.peer_cids.queue)
        @test sort(client.peer_cids.retire_queue) == UInt64[1, 2, 3]
        _qci_settle!(h)
        # The server replaced the three retired, and the client keeps them.
        @test [e.seq for e in server.local_cids.active] == 4:7
        @test [e.seq for e in client.peer_cids.queue] == 5:7
        @test client.peer_cids.active_seq == 4
        @test client.error === nothing && server.error === nothing
    end

    @testset "connection ID frames that break the rules close the connection" begin
        # More connection IDs than active_connection_id_limit (RFC 9000
        # Section 5.1.1).
        h = _QcnHarness()
        @test _qcn_run!(h)
        _qci_settle!(h)
        frames = UInt8[]
        for seq in 10:13
            QCI._append_new_connection_id_frame!(frames, UInt64(seq), UInt64(0), rand(UInt8, 8), rand(UInt8, 16))
        end
        _qcn_inject!(h, false, frames)
        @test h.client.error !== nothing && h.client.error.code == QCI._CONNECTION_ID_LIMIT_ERROR
        # A sequence number reused for another connection ID.
        h = _QcnHarness()
        @test _qcn_run!(h)
        _qci_settle!(h)
        seq = h.client.peer_cids.queue[1].seq
        _qcn_inject!(h, false, _qcn_frames(QCI._append_new_connection_id_frame!, seq, UInt64(0), rand(UInt8, 8), rand(UInt8, 16)))
        @test h.client.error !== nothing && h.client.error.code == QCI._PROTOCOL_VIOLATION
        # From a peer whose connection ID is empty (Section 19.15).
        h = _QcnHarness()
        @test _qcn_run!(h)
        h.client.peer_cid = UInt8[]
        _qcn_inject!(h, false, _qcn_frames(QCI._append_new_connection_id_frame!, UInt64(9), UInt64(0), rand(UInt8, 8), rand(UInt8, 16)))
        @test h.client.error !== nothing && h.client.error.code == QCI._PROTOCOL_VIOLATION
        # Retiring a connection ID never issued, or the one the packet was
        # sent to (Section 19.16).
        h = _QcnHarness()
        @test _qcn_run!(h)
        _qci_settle!(h)
        _qcn_inject!(h, true, _qcn_frames(QCI._append_retire_connection_id_frame!, UInt64(99)))
        @test h.server.error !== nothing && h.server.error.code == QCI._PROTOCOL_VIOLATION
        h = _QcnHarness()
        @test _qcn_run!(h)
        _qci_settle!(h)
        _qcn_inject!(h, true, _qcn_frames(QCI._append_retire_connection_id_frame!, h.client.peer_cids.active_seq))
        @test h.server.error !== nothing && h.server.error.code == QCI._PROTOCOL_VIOLATION
        # Retiring one already retired is a duplicate, and fine.
        h = _QcnHarness()
        @test _qcn_run!(h)
        _qci_settle!(h)
        _qcn_inject!(h, true, _qcn_frames(QCI._append_retire_connection_id_frame!, UInt64(0)))
        @test h.server.error === nothing
    end

    @testset "a stateless reset ends the connection at once (RFC 9000 Section 10.3.1)" begin
        h = _QcnHarness()
        @test _qcn_run!(h)
        _qci_settle!(h)
        client = h.client
        token = client.peer_cids.active_reset_token
        # Not resets: another token, a retired connection ID's token, too
        # short, or a long header.
        for dgram in (_qci_reset(rand(UInt8, 16)), _qci_reset(client.peer_params.stateless_reset_token),
                      _qci_reset(token; len = 20), (r = _qci_reset(token); r[1] |= 0x80; r))
            QCI._receive_datagram!(client, dgram, h.now)
            client.state == QCI._ConnState.Confirmed || @test false
        end
        for len in (21, 42, 1200)
            h = _QcnHarness()
            @test _qcn_run!(h)
            _qci_settle!(h)
            client = h.client
            # Nothing more is sent, even with data waiting.
            QCI._stream_write!(client, QCI._open_stream!(client)::UInt64, UInt8[1, 2, 3])
            QCI._receive_datagram!(client, _qci_reset(client.peer_cids.active_reset_token; len), h.now)
            @test client.state == QCI._ConnState.Draining
            @test client.peer_error.reason == "stateless reset"
            @test QCI._next_datagram!(client, h.now) === nothing
        end
        # A closing client takes a reset too, and stops resending
        # CONNECTION_CLOSE.
        h = _QcnHarness()
        @test _qcn_run!(h)
        _qci_settle!(h)
        client = h.client
        QCI._close_connection!(client, UInt64(0), "", h.now)
        @test QCI._next_datagram!(client, h.now) !== nothing
        QCI._receive_datagram!(client, _qci_reset(client.peer_cids.active_reset_token), h.now)
        @test client.state == QCI._ConnState.Draining
        QCI._receive_datagram!(client, _qci_reset(rand(UInt8, 16)), h.now)
        @test QCI._next_datagram!(client, h.now) === nothing
    end

    @testset "a server's stateless reset tokens come from its key" begin
        key = rand(UInt8, 32)
        h = _QcnHarness()
        dgram = QCI._next_datagram!(h.client, h.now)
        h.server = QCI._accept_connection(h.server_config, dgram, _qci_header(dgram), h.now; reset_key = key)
        QCI._receive_datagram!(h.server, dgram, h.now)
        @test _qcn_run!(h)
        _qci_settle!(h)
        server = h.server
        @test server.local_params.stateless_reset_token == QCI._reset_token(key, server.local_cid)
        @test h.client.peer_params.stateless_reset_token == QCI._reset_token(key, server.local_cid)
        for e in server.local_cids.active
            @test e.reset_token == QCI._reset_token(key, e.cid)
        end
        # Without a key they are random.
        @test QCI._reset_token(nothing, server.local_cid) != QCI._reset_token(nothing, server.local_cid)
    end
end
