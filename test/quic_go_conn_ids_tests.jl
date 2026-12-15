using Test
using Reseau

# Ported from quic-go v0.48.2 (github.com/quic-go/quic-go@v0.48.2):
#   conn_id_manager_test.go
#   conn_id_generator_test.go
#
# Each Go `It` is a @testset named after its Describe/Context/It path. Where
# we behave differently from Go, a `# Differs from quic-go:` note says why.
#
# How quic-go's pieces map onto Reseau's (src/quic/conn_ids.jl):
#   - connIDManager is `_PeerConnIDs`: Add is `_peer_cids_add!` with the
#     frame's fields, Get `_peer_cids_get!`, SentPacket
#     `_peer_cids_sent_packet!`, ChangeInitialConnID
#     `_peer_cids_change_initial!`, SetStatelessResetToken
#     `_peer_cids_set_reset_token!`, and SetHandshakeComplete sets
#     `handshake_complete`. The RETIRE_CONNECTION_ID frames it queues are the
#     sequence numbers in `retire_queue`. quic-go's add/remove token callbacks
#     register the token of the connection ID in use with the transport;
#     Reseau checks that one token, `active_reset_token`, directly, so a
#     "removed" token is one no longer active.
#   - connIDGenerator is `_LocalConnIDs`: SetMaxActiveConnIDs is
#     `_local_cids_set_max_active!`, Retire `_local_cids_retire!`. The
#     NEW_CONNECTION_ID frames it queues are the sequence numbers in
#     `new_queue`; the connection IDs added and retired with the transport are
#     `added` and `retired`, which the endpoint applies to its routes. Tokens
#     come from the endpoint's stateless reset key (`_reset_token`), not a
#     callback.
#   - Errors are `_TransportError`s; Go's plain errors for conflicting
#     NEW_CONNECTION_ID frames are PROTOCOL_VIOLATION here.
#
# Not applicable:
#   conn_id_manager_test.go "removes the currently active stateless reset
#     token when it is closed": there is no token registry to remove it from;
#     a closed connection stops checking for resets.
#   conn_id_generator_test.go
#     "retires the client's initial destination connection ID when the
#       handshake completes": # Differs from quic-go: the endpoint routes the
#       client's first Destination Connection ID until the connection ends, so
#       a late copy of the client's first Initial cannot start a second
#       connection (quic-go keeps routing it 5 s after retiring it).
#     "removes all connection IDs", "replaces with a closed connection for all
#       connection IDs": the endpoint drops all of a connection's routes when
#       it ends (`_remove_slot!`), which the API tests cover.

const QGD = Reseau.QUIC

_qgd_cid(b...) = UInt8[b...]
# Go's StatelessResetToken literals list fewer than 16 bytes; the rest are 0.
_qgd_token(b...) = (t = zeros(UInt8, 16); t[1:length(b)] .= b; t)
_qgd_fill_token(b) = fill(UInt8(b), 16)

@testset "quic-go connection ID manager and generator" begin
    @testset "Connection ID Manager" begin
        initial = _qgd_cid(0, 0, 0, 0)
        new_manager() = QGD._PeerConnIDs(copy(initial))
        add!(m, seq, cid; retire_prior_to = 0, token = zeros(UInt8, 16)) =
            QGD._peer_cids_add!(m, UInt64(seq), UInt64(retire_prior_to), cid, token)
        # Takes the first queued connection ID, as the Go test's get().
        function get!(m)
            isempty(m.queue) && return (UInt8[], zeros(UInt8, 16))
            e = popfirst!(m.queue)
            return (e.cid, e.reset_token)
        end

        @testset "returns the initial connection ID" begin
            m = new_manager()
            @test QGD._peer_cids_get!(m) == initial
        end

        @testset "changes the initial connection ID" begin
            m = new_manager()
            QGD._peer_cids_change_initial!(m, _qgd_cid(1, 2, 3, 4, 5))
            @test QGD._peer_cids_get!(m) == _qgd_cid(1, 2, 3, 4, 5)
        end

        @testset "sets the token for the first connection ID" begin
            m = new_manager()
            token = _qgd_token(1:16...)
            QGD._peer_cids_set_reset_token!(m, token)
            @test m.active_reset_token == token
        end

        @testset "adds and gets connection IDs" begin
            m = new_manager()
            @test add!(m, 10, _qgd_cid(2, 3, 4, 5); token = _qgd_token(0xe, 0xd, 0xc, 0xb, 0xa, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0)) === nothing
            @test add!(m, 4, _qgd_cid(1, 2, 3, 4); token = _qgd_token(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0xb, 0xc, 0xd, 0xe)) === nothing
            c1, rt1 = get!(m)
            @test c1 == _qgd_cid(1, 2, 3, 4)
            @test rt1 == _qgd_token(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0xb, 0xc, 0xd, 0xe)
            c2, rt2 = get!(m)
            @test c2 == _qgd_cid(2, 3, 4, 5)
            @test rt2 == _qgd_token(0xe, 0xd, 0xc, 0xb, 0xa, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0)
            c3, _ = get!(m)
            @test isempty(c3)
        end

        @testset "accepts duplicates" begin
            m = new_manager()
            token = _qgd_token(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0xb, 0xc, 0xd, 0xe)
            @test add!(m, 1, _qgd_cid(1, 2, 3, 4); token) === nothing
            @test add!(m, 1, _qgd_cid(1, 2, 3, 4); token) === nothing
            c1, rt1 = get!(m)
            @test c1 == _qgd_cid(1, 2, 3, 4)
            @test rt1 == token
            c2, _ = get!(m)
            @test isempty(c2)
        end

        @testset "ignores duplicates for the currently used connection ID" begin
            m = new_manager()
            token = _qgd_token(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0xb, 0xc, 0xd, 0xe)
            m.handshake_complete = true
            @test add!(m, 1, _qgd_cid(1, 2, 3, 4); token) === nothing
            @test QGD._peer_cids_get!(m) == _qgd_cid(1, 2, 3, 4)
            c, _ = get!(m)
            @test isempty(c)
            # Now send the same connection ID again. It should not be queued.
            @test add!(m, 1, _qgd_cid(1, 2, 3, 4); token) === nothing
            c, _ = get!(m)
            @test isempty(c)
        end

        @testset "rejects duplicates with different connection IDs" begin
            m = new_manager()
            @test add!(m, 42, _qgd_cid(1, 2, 3, 4)) === nothing
            err = add!(m, 42, _qgd_cid(2, 3, 4, 5))
            @test err isa QGD._TransportError && err.code == QGD._PROTOCOL_VIOLATION
            @test err.reason == "received conflicting connection IDs for sequence number 42"
        end

        @testset "rejects duplicates with different connection IDs (stateless reset tokens)" begin
            m = new_manager()
            @test add!(m, 42, _qgd_cid(1, 2, 3, 4); token = _qgd_token(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0xb, 0xc, 0xd, 0xe)) === nothing
            err = add!(m, 42, _qgd_cid(1, 2, 3, 4); token = _qgd_token(0xe, 0xd, 0xc, 0xb, 0xa, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0))
            @test err isa QGD._TransportError && err.code == QGD._PROTOCOL_VIOLATION
            @test err.reason == "received conflicting stateless reset tokens for sequence number 42"
        end

        @testset "retires connection IDs" begin
            m = new_manager()
            @test add!(m, 10, _qgd_cid(1, 2, 3, 4)) === nothing
            @test add!(m, 13, _qgd_cid(2, 3, 4, 5)) === nothing
            @test isempty(m.retire_queue)
            @test add!(m, 17, _qgd_cid(3, 4, 5, 6); retire_prior_to = 14) === nothing
            @test m.retire_queue == UInt64[10, 13, 0]
            @test QGD._peer_cids_get!(m) == _qgd_cid(3, 4, 5, 6)
        end

        @testset "ignores reordered connection IDs, if their sequence number was already retired" begin
            m = new_manager()
            @test add!(m, 10, _qgd_cid(1, 2, 3, 4); retire_prior_to = 5) === nothing
            @test m.retire_queue == UInt64[0]
            empty!(m.retire_queue)
            # If this NEW_CONNECTION_ID frame hadn't been reordered, we would have retired it before.
            # Make sure it gets retired immediately now.
            @test add!(m, 4, _qgd_cid(4, 3, 2, 1)) === nothing
            @test m.retire_queue == UInt64[4]
        end

        @testset "ignores reordered connection IDs, if their sequence number was already retired or less than active" begin
            m = new_manager()
            @test add!(m, 10, _qgd_cid(0xde, 0xad, 0xbe, 0xef); retire_prior_to = 5) === nothing
            @test m.retire_queue == UInt64[0]
            empty!(m.retire_queue)
            @test QGD._peer_cids_get!(m) == _qgd_cid(0xde, 0xad, 0xbe, 0xef)
            @test add!(m, 9, _qgd_cid(0xde, 0xca, 0xfb, 0xad); retire_prior_to = 5) === nothing
            @test m.retire_queue == UInt64[9]
        end

        @testset "accepts retransmissions for the connection ID that is in use" begin
            m = new_manager()
            cid = _qgd_cid(1, 2, 3, 4)
            @test add!(m, 1, cid) === nothing
            m.handshake_complete = true
            @test isempty(m.retire_queue)
            @test QGD._peer_cids_get!(m) == cid
            @test m.retire_queue == UInt64[0]
            empty!(m.retire_queue)
            @test add!(m, 1, cid) === nothing
            @test isempty(m.retire_queue)
        end

        @testset "errors when the peer sends too connection IDs" begin
            m = new_manager()
            for i in 1:(QGD._MAX_ACTIVE_CONNECTION_IDS - 1)
                @test add!(m, i, _qgd_cid(i, i, i, i); token = _qgd_fill_token(i)) === nothing
            end
            err = add!(m, 9999, _qgd_cid(1, 2, 3, 4); token = _qgd_token(1:16...))
            @test err isa QGD._TransportError && err.code == QGD._CONNECTION_ID_LIMIT_ERROR
        end

        @testset "initiates the first connection ID update as soon as possible" begin
            m = new_manager()
            @test QGD._peer_cids_get!(m) == initial
            m.handshake_complete = true
            @test add!(m, 1, _qgd_cid(1, 2, 3, 4); token = _qgd_token(16:-1:1...)) === nothing
            @test QGD._peer_cids_get!(m) == _qgd_cid(1, 2, 3, 4)
        end

        @testset "waits until handshake completion before initiating a connection ID update" begin
            m = new_manager()
            @test QGD._peer_cids_get!(m) == initial
            @test add!(m, 1, _qgd_cid(1, 2, 3, 4); token = _qgd_token(16:-1:1...)) === nothing
            @test QGD._peer_cids_get!(m) == initial
            m.handshake_complete = true
            @test QGD._peer_cids_get!(m) == _qgd_cid(1, 2, 3, 4)
        end

        @testset "initiates subsequent updates when enough packets are sent" begin
            m = new_manager()
            s = 1
            while s < QGD._MAX_ACTIVE_CONNECTION_IDS
                @test add!(m, s, _qgd_cid(s, s, s, s); token = _qgd_fill_token(s)) === nothing
                s += 1
            end
            m.handshake_complete = true
            last_cid = QGD._peer_cids_get!(m)
            @test last_cid == _qgd_cid(1, 1, 1, 1)
            counter = 0
            for _ in 1:(50 * QGD._PACKETS_PER_CONNECTION_ID)
                QGD._peer_cids_sent_packet!(m)
                cid = QGD._peer_cids_get!(m)
                if cid != last_cid
                    counter += 1
                    # The new connection ID's token replaced the old one's.
                    m.active_reset_token == _qgd_fill_token(cid[1]) || @test false
                    last_cid = cid
                    add!(m, s, _qgd_cid(s % 256, s % 256, s % 256, s % 256); token = _qgd_fill_token(s % 256)) === nothing || @test false
                    s += 1
                end
            end
            @test 40 <= counter <= 60
        end

        @testset "retires delayed connection IDs that arrive after a higher connection ID was already retired" begin
            m = new_manager()
            for s in 10:(10 + QGD._MAX_ACTIVE_CONNECTION_IDS ÷ 2)
                @test add!(m, s, _qgd_cid(s, s, s, s); token = _qgd_fill_token(s)) === nothing
            end
            m.handshake_complete = true
            @test QGD._peer_cids_get!(m) == _qgd_cid(10, 10, 10, 10)
            while true
                QGD._peer_cids_sent_packet!(m)
                QGD._peer_cids_get!(m) == _qgd_cid(11, 11, 11, 11) && break
            end
            # The active conn ID is now {11, 11, 11, 11}
            @test m.queue[1].cid == _qgd_cid(12, 12, 12, 12)
            # Add a delayed connection ID. It should just be ignored now.
            empty!(m.retire_queue)
            @test add!(m, 5, _qgd_cid(5, 5, 5, 5); token = _qgd_fill_token(5)) === nothing
            @test m.queue[1].cid == _qgd_cid(12, 12, 12, 12)
            @test m.retire_queue == UInt64[5]
        end

        @testset "only initiates subsequent updates when enough if enough connection IDs are queued" begin
            m = new_manager()
            for i in 1:(QGD._MAX_ACTIVE_CONNECTION_IDS ÷ 2)
                @test add!(m, i, _qgd_cid(i, i, i, i); token = _qgd_fill_token(i)) === nothing
            end
            m.handshake_complete = true
            @test QGD._peer_cids_get!(m) == _qgd_cid(1, 1, 1, 1)
            for _ in 1:(2 * QGD._PACKETS_PER_CONNECTION_ID)
                QGD._peer_cids_sent_packet!(m)
            end
            @test QGD._peer_cids_get!(m) == _qgd_cid(1, 1, 1, 1)
            @test m.active_reset_token == _qgd_fill_token(1)
            @test add!(m, 1337, _qgd_cid(1, 3, 3, 7)) === nothing
            @test QGD._peer_cids_get!(m) == _qgd_cid(2, 2, 2, 2)
            # The token of {1, 1, 1, 1} is no longer checked.
            @test m.active_reset_token == _qgd_fill_token(2)
        end
    end

    @testset "Connection ID Generator" begin
        initial = _qgd_cid(1, 2, 3, 4, 5, 6, 7)
        key = rand(UInt8, 32)
        new_generator() = QGD._LocalConnIDs(copy(initial), key)
        cid_of(g, seq) = g.active[QGD._local_cid_index(g, UInt64(seq))].cid
        token_of(g, seq) = g.active[QGD._local_cid_index(g, UInt64(seq))].reset_token

        @testset "issues new connection IDs" begin
            g = new_generator()
            QGD._local_cids_set_max_active!(g, UInt64(4))
            @test isempty(g.retired)
            @test length(g.added) == 3
            @test allunique(g.added)
            @test g.new_queue == UInt64[1, 2, 3]
            for seq in 1:3
                # Differs from quic-go: issued connection IDs have the length
                # of every connection ID this endpoint chooses, not the
                # handshake one's.
                @test length(cid_of(g, seq)) == QGD._LOCAL_CID_LEN
                @test token_of(g, seq) == QGD._reset_token(key, cid_of(g, seq))
            end
        end

        @testset "limits the number of connection IDs that it issues" begin
            g = new_generator()
            QGD._local_cids_set_max_active!(g, UInt64(9999999))
            @test isempty(g.retired)
            @test length(g.added) == QGD._MAX_ISSUED_CONNECTION_IDS - 1
            @test length(g.new_queue) == QGD._MAX_ISSUED_CONNECTION_IDS - 1
        end

        @testset "dealing with 0-RTT" begin
            @testset "doesn't issue new connection IDs when SetMaxActiveConnIDs is called with the same value" begin
                g = new_generator()
                QGD._local_cids_set_max_active!(g, UInt64(4))
                @test length(g.new_queue) == 3
                empty!(g.new_queue)
                QGD._local_cids_set_max_active!(g, UInt64(4))
                @test isempty(g.new_queue)
            end

            @testset "issues more connection IDs if the server allows a higher limit on the resumed connection" begin
                g = new_generator()
                QGD._local_cids_set_max_active!(g, UInt64(3))
                @test length(g.new_queue) == 2
                empty!(g.new_queue)
                QGD._local_cids_set_max_active!(g, UInt64(6))
                @test length(g.new_queue) == 3
            end

            @testset "issues more connection IDs if the server allows a higher limit on the resumed connection, when connection IDs were retired in between" begin
                g = new_generator()
                QGD._local_cids_set_max_active!(g, UInt64(3))
                @test length(g.new_queue) == 2
                empty!(g.new_queue)
                @test QGD._local_cids_retire!(g, UInt64(1), UInt8[]) === nothing
                @test length(g.new_queue) == 1
                empty!(g.new_queue)
                QGD._local_cids_set_max_active!(g, UInt64(6))
                @test length(g.new_queue) == 3
            end
        end

        @testset "errors if the peers tries to retire a connection ID that wasn't yet issued" begin
            g = new_generator()
            err = QGD._local_cids_retire!(g, UInt64(1), UInt8[])
            @test err isa QGD._TransportError && err.code == QGD._PROTOCOL_VIOLATION
            @test err.reason == "retired connection ID 1 (highest issued: 0)"
        end

        @testset "errors if the peers tries to retire a connection ID in a packet with that connection ID" begin
            g = new_generator()
            QGD._local_cids_set_max_active!(g, UInt64(4))
            @test !isempty(g.new_queue)
            seq = g.new_queue[1]
            err = QGD._local_cids_retire!(g, seq, cid_of(g, seq))
            @test err isa QGD._TransportError && err.code == QGD._PROTOCOL_VIOLATION
            @test err.reason == "retired connection ID $seq, which was used as the Destination Connection ID on this packet"
        end

        @testset "issues new connection IDs, when old ones are retired" begin
            g = new_generator()
            QGD._local_cids_set_max_active!(g, UInt64(5))
            empty!(g.new_queue)
            @test isempty(g.retired)
            @test QGD._local_cids_retire!(g, UInt64(3), UInt8[]) === nothing
            @test g.new_queue == UInt64[5]
            @test length(cid_of(g, 5)) == QGD._LOCAL_CID_LEN
        end

        @testset "retires the initial connection ID" begin
            g = new_generator()
            @test QGD._local_cids_retire!(g, UInt64(0), UInt8[]) === nothing
            @test g.retired == [initial]
            @test isempty(g.added)
        end

        @testset "handles duplicate retirements" begin
            g = new_generator()
            QGD._local_cids_set_max_active!(g, UInt64(11))
            empty!(g.new_queue)
            @test isempty(g.retired)
            @test QGD._local_cids_retire!(g, UInt64(5), UInt8[]) === nothing
            @test length(g.retired) == 1
            @test length(g.new_queue) == 1
            @test QGD._local_cids_retire!(g, UInt64(5), UInt8[]) === nothing
            @test length(g.retired) == 1
            @test length(g.new_queue) == 1
        end
    end
end
