using Test
using Reseau

# Interop with quic-go over loopback UDP, through the helper in
# quic_go_interop/: a Reseau client against a quic-go server, and a quic-go
# client against a Reseau server, moving data on bidirectional and
# unidirectional streams through the public endpoint API, and resuming TLS
# sessions both ways. quic-go starts a key update after 100 packets, so these
# transfers also cover key updates; both sides switch to the connection IDs
# the other issues once the handshake completes. Then Retry each way, and
# stateless resets each way after a server restarts with the same key. Runs
# when a Go 1.22+ toolchain is on PATH and the quic-go module is cached or can
# be downloaded.

const QGI = Reseau.QUIC
const TLGI = Reseau.TLS
const UDGI = Reseau.UDP

const _QGI_DIR = joinpath(@__DIR__, "quic_go_interop")
const _QGI_CERT = joinpath(@__DIR__, "resources", "unittests.crt")
const _QGI_KEY = joinpath(@__DIR__, "resources", "unittests.key")
const _QGI_ALPN = "reseau-interop"
const _QGI_STREAMS = 4
const _QGI_SIZE = 256 * 1024

function _qgi_go()::Union{Nothing, String}
    go = Sys.which("go")
    go === nothing && return nothing
    version = try
        readchomp(addenv(`$go env GOVERSION`, "GOTOOLCHAIN" => "local"))
    catch
        return nothing
    end
    m = match(r"^go(\d+)\.(\d+)", version)
    m === nothing && return nothing
    return (parse(Int, m[1]), parse(Int, m[2])) >= (1, 22) ? go : nothing
end

# Builds the helper, or returns `nothing` when quic-go cannot be fetched.
function _qgi_build(go::String, dir::String)::Union{Nothing, String}
    bin = joinpath(dir, Sys.iswindows() ? "quic_go_interop.exe" : "quic_go_interop")
    log = joinpath(dir, "build.log")
    cmd = addenv(Cmd(`$go build -o $bin .`; dir = _QGI_DIR), "GOTOOLCHAIN" => "local", "CGO_ENABLED" => "0")
    if !success(pipeline(cmd; stdout = log, stderr = log))
        @info "Skipping quic-go interop: the helper did not build" log = read(log, String)
        return nothing
    end
    return bin
end

_qgi_data(n) = rand(UInt8, n)

# quic-go warns when it cannot enlarge the socket buffers; the transfers here are small.
_qgi_cmd(cmd) = addenv(cmd, "QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING" => "true")

# Reads `f(conn)` for a connection's internal state under its endpoint's lock.
_qgi_state(f, c::QGI.Connection) = lock(() -> f(c.slot.conn), c.ep.lock)

# A Reseau client opens `_QGI_STREAMS` bidirectional streams and one
# unidirectional stream to the quic-go server, each from its own task, and
# returns what it sent and what came back on each, keyed by stream ID. The
# reply to the unidirectional stream is under `uni_reply`.
function _qgi_client_transfer(conn::QGI.Connection, deadline::Int64)
    sent = Dict{UInt64, Vector{UInt8}}()
    got = Dict{UInt64, Vector{UInt8}}()
    tasks = Task[]
    for _ in 1:_QGI_STREAMS
        s = QGI.open_stream(conn; deadline_ns = deadline)
        data = _qgi_data(_QGI_SIZE)
        sent[QGI.stream_id(s)] = data
        QGI.set_read_deadline!(s, deadline)
        QGI.set_write_deadline!(s, deadline)
        push!(tasks, Threads.@spawn begin
            writer = Threads.@spawn (write(s, data); closewrite(s))
            echoed = read(s)
            wait(writer)
            QGI.stream_id(s) => echoed
        end)
    end
    uni = QGI.open_stream(conn; bidi = false, deadline_ns = deadline)
    uni_sent = _qgi_data(_QGI_SIZE)
    QGI.set_write_deadline!(uni, deadline)
    uni_writer = Threads.@spawn (write(uni, uni_sent); closewrite(uni))
    reply = QGI.accept_stream(conn; deadline_ns = deadline)
    QGI.set_read_deadline!(reply, deadline)
    uni_reply = QGI.stream_id(reply)
    got[uni_reply] = read(reply)
    wait(uni_writer)
    for t in tasks
        id, echoed = fetch(t)
        got[id] = echoed
    end
    return (; sent, got, uni_sent, uni_reply, reply_bidi = QGI.isbidi(reply))
end

# The Reseau server echoes bidirectional streams and answers each
# unidirectional stream with one of its own carrying the same bytes, as the
# quic-go server does, until the peer closes the connection. Returns how many
# streams it finished and the error that ended the connection.
function _qgi_serve(conn::QGI.Connection)
    tasks = Task[]
    err = try
        while true
            s = QGI.accept_stream(conn)
            push!(tasks, Threads.@spawn begin
                data = read(s)
                if QGI.isbidi(s)
                    write(s, data)
                    closewrite(s)
                else
                    reply = QGI.open_stream(conn; bidi = false)
                    write(reply, data)
                    closewrite(reply)
                end
                true
            end)
        end
    catch ex
        ex isa QGI.ConnectionError || rethrow()
        ex
    end
    # The quic-go client closes the connection only once it has checked
    # everything, so every stream has finished by now.
    return count(fetch, tasks), err
end

# Starts the quic-go server with `extra` flags; returns the process, its stdin
# (closing it stops the server), its port, and its log file.
function _qgi_start_server(bin, dir, name, extra::Vector{String})
    stdin_pipe = Pipe()
    stdout_pipe = Pipe()
    stderr_log = joinpath(dir, "$name.log")
    flags = "-addr" in extra ? extra : vcat(["-addr", "127.0.0.1:0"], extra)
    proc = run(pipeline(_qgi_cmd(`$bin server -cert $_QGI_CERT -key $_QGI_KEY $flags`);
        stdin = stdin_pipe, stdout = stdout_pipe, stderr = stderr_log); wait = false)
    close(stdout_pipe.in)
    m = match(r"^ADDR 127\.0\.0\.1:(\d+)$", readline(stdout_pipe))
    m === nothing && error("the quic-go server did not start: " * read(stderr_log, String))
    return proc, stdin_pipe, parse(Int, m[1]), stderr_log
end

# Sends `msg` on a new stream and returns what the quic-go server echoes.
function _qgi_echo(conn::QGI.Connection, deadline::Int64; msg::String = "ping")
    s = QGI.open_stream(conn; deadline_ns = deadline)
    QGI.set_read_deadline!(s, deadline)
    write(s, msg)
    closewrite(s)
    return String(read(s))
end

@testset "QUIC interop with quic-go" begin
    go = _qgi_go()
    if go === nothing
        @info "Skipping quic-go interop: no Go 1.22+ toolchain on PATH"
        return
    end
    mktempdir() do dir
        bin = _qgi_build(go, dir)
        bin === nothing && return

        @testset "Reseau client, quic-go server" begin
            stdin_pipe = Pipe()
            stdout_pipe = Pipe()
            stderr_log = joinpath(dir, "server.log")
            proc = run(pipeline(_qgi_cmd(`$bin server -cert $_QGI_CERT -key $_QGI_KEY -addr 127.0.0.1:0`);
                stdin = stdin_pipe, stdout = stdout_pipe, stderr = stderr_log); wait = false)
            close(stdout_pipe.in)
            client = nothing
            try
                line = readline(stdout_pipe)
                m = match(r"^ADDR 127\.0\.0\.1:(\d+)$", line)
                @test m !== nothing
                port = parse(Int, m[1])
                deadline = Int64(time_ns()) + 60_000_000_000
                config = TLGI.Config(verify_peer = false, server_name = "localhost", alpn_protocols = [_QGI_ALPN])
                client = QGI.connect(UDGI.loopback_addr(port), config; deadline_ns = deadline)
                @test QGI.alpn_protocol(client) == _QGI_ALPN
                r = _qgi_client_transfer(client, deadline)
                @test length(r.sent) == _QGI_STREAMS
                for (id, sent) in r.sent
                    @test r.got[id] == sent
                end
                @test !r.reply_bidi && r.got[r.uni_reply] == r.uni_sent
                @test _qgi_state(c -> c.error === nothing && c.peer_error === nothing, client)
                @test _qgi_state(c -> c.key_updates, client) >= 1
                # Each side moved to a connection ID the other issued: the
                # client to quic-go's, and quic-go to one of the client's,
                # retiring the handshake's.
                @test _qgi_state(c -> c.peer_cids.active_seq, client) >= 1
                @test _qgi_state(c -> c.local_cids.highest_seq, client) >= 1
                @test _qgi_state(c -> QGI._local_cid_index(c.local_cids, UInt64(0)) === nothing, client)
                # quic-go sent its session ticket with HANDSHAKE_DONE.
                @test _qgi_state(c -> !TLGI.connection_state(c.tls).did_resume, client)
                @test _qgi_state(c -> TLGI.connection_state(c.tls).has_resumable_session, client)
                close(client; code = 0, reason = "done")
                # Wait out the closing period, so quic-go sees the close.
                QGI._wait_endpoint_done(client.ep, Int64(time_ns()) + 5_000_000_000)

                # A second connection with the same config resumes.
                client = QGI.connect(UDGI.loopback_addr(port), config; deadline_ns = deadline)
                @test _qgi_state(c -> TLGI.connection_state(c.tls).did_resume, client)
                close(client; code = 0, reason = "done")
                QGI._wait_endpoint_done(client.ep, Int64(time_ns()) + 5_000_000_000)
            finally
                client === nothing || close(client)
                close(stdin_pipe)
                wait(proc)
            end
            log = read(stderr_log, String)
            isempty(log) || @info "quic-go server log" log
        end

        @testset "quic-go client, Reseau server" begin
            config = TLGI.Config(verify_peer = false, cert_file = _QGI_CERT, key_file = _QGI_KEY, alpn_protocols = [_QGI_ALPN])
            listener = QGI.listen(UDGI.loopback_addr(0), config)
            out_log = joinpath(dir, "client.out")
            err_log = joinpath(dir, "client.log")
            server = nothing
            try
                port = QGI.local_addr(listener).port
                proc = run(pipeline(_qgi_cmd(`$bin client -addr 127.0.0.1:$port -size $_QGI_SIZE -streams $_QGI_STREAMS`);
                    stdout = out_log, stderr = err_log); wait = false)
                deadline = Int64(time_ns()) + 60_000_000_000
                server = QGI.accept(listener; deadline_ns = deadline)
                @test QGI.alpn_protocol(server) == _QGI_ALPN
                echoed, err = _qgi_serve(server)
                @test echoed == _QGI_STREAMS + 1
                @test err.remote && err.app && err.code == 0
                @test _qgi_state(c -> c.error === nothing, server)
                @test _qgi_state(c -> c.key_updates, server) >= 1
                wait(proc)
                @test success(proc)
                @test strip(read(out_log, String)) == "OK"
            finally
                server === nothing || close(server)
                close(listener)
            end
            log = read(err_log, String)
            isempty(log) || @info "quic-go client log" log
        end

        @testset "quic-go client resumes against a Reseau server" begin
            config = TLGI.Config(verify_peer = false, cert_file = _QGI_CERT, key_file = _QGI_KEY, alpn_protocols = [_QGI_ALPN])
            listener = QGI.listen(UDGI.loopback_addr(0), config)
            out_log = joinpath(dir, "resume.out")
            err_log = joinpath(dir, "resume.log")
            try
                port = QGI.local_addr(listener).port
                proc = run(pipeline(_qgi_cmd(`$bin resume -addr 127.0.0.1:$port`); stdout = out_log, stderr = err_log); wait = false)
                deadline = Int64(time_ns()) + 60_000_000_000
                # The client echoes once on each connection, then closes it.
                for resumed in (false, true)
                    server = QGI.accept(listener; deadline_ns = deadline)
                    @test _qgi_state(c -> TLGI.connection_state(c.tls).did_resume, server) == resumed
                    s = QGI.accept_stream(server; deadline_ns = deadline)
                    @test String(read(s)) == "ping"
                    write(s, "ping")
                    closewrite(s)
                    err = try
                        QGI.accept_stream(server; deadline_ns = deadline)
                        nothing
                    catch ex
                        ex
                    end
                    @test err isa QGI.ConnectionError && err.remote && err.app && err.code == 0
                end
                wait(proc)
                @test success(proc)
                @test strip(read(out_log, String)) == "OK"
            finally
                close(listener)
            end
            log = read(err_log, String)
            isempty(log) || @info "quic-go client log" log
        end

        @testset "Reseau client follows a quic-go server's Retry" begin
            proc, stdin_pipe, port, stderr_log = _qgi_start_server(bin, dir, "retry", ["-retry"])
            client = nothing
            try
                deadline = Int64(time_ns()) + 60_000_000_000
                config = TLGI.Config(verify_peer = false, server_name = "localhost", alpn_protocols = [_QGI_ALPN])
                client = QGI.connect(UDGI.loopback_addr(port), config; deadline_ns = deadline)
                @test _qgi_state(c -> c.retry_scid !== nothing, client)
                @test _qgi_state(c -> c.peer_params.retry_source_connection_id == c.retry_scid, client)
                @test _qgi_echo(client, deadline) == "ping"
                close(client; code = 0, reason = "done")
                QGI._wait_endpoint_done(client.ep, Int64(time_ns()) + 5_000_000_000)
            finally
                client === nothing || close(client)
                close(stdin_pipe)
                wait(proc)
            end
            log = read(stderr_log, String)
            isempty(log) || @info "quic-go server log" log
        end

        @testset "quic-go client follows a Reseau server's Retry" begin
            config = TLGI.Config(verify_peer = false, cert_file = _QGI_CERT, key_file = _QGI_KEY, alpn_protocols = [_QGI_ALPN])
            listener = QGI.listen(UDGI.loopback_addr(0), config; verify_source_address = true)
            out_log = joinpath(dir, "retry-client.out")
            err_log = joinpath(dir, "retry-client.log")
            server = nothing
            try
                port = QGI.local_addr(listener).port
                proc = run(pipeline(_qgi_cmd(`$bin client -addr 127.0.0.1:$port -size 4096 -streams 2`);
                    stdout = out_log, stderr = err_log); wait = false)
                server = QGI.accept(listener; deadline_ns = Int64(time_ns()) + 60_000_000_000)
                @test _qgi_state(c -> c.retry_scid !== nothing, server)
                echoed, err = _qgi_serve(server)
                @test echoed == 3
                @test err.remote && err.app && err.code == 0
                wait(proc)
                @test success(proc)
                @test strip(read(out_log, String)) == "OK"
            finally
                server === nothing || close(server)
                close(listener)
            end
            log = read(err_log, String)
            isempty(log) || @info "quic-go client log" log
        end

        @testset "a restarted quic-go server's stateless reset ends a Reseau client's connection" begin
            key = bytes2hex(rand(UInt8, 32))
            proc, stdin_pipe, port, stderr_log = _qgi_start_server(bin, dir, "reset1", ["-reset-key", key])
            client = nothing
            proc2 = nothing
            stdin2 = nothing
            try
                deadline = Int64(time_ns()) + 60_000_000_000
                config = TLGI.Config(verify_peer = false, server_name = "localhost", alpn_protocols = [_QGI_ALPN])
                client = QGI.connect(UDGI.loopback_addr(port), config; deadline_ns = deadline)
                @test _qgi_echo(client, deadline) == "ping"
                # The server dies without a word, and another starts on its port
                # with the same key.
                kill(proc, Base.SIGKILL)
                wait(proc)
                proc2, stdin2, _, _ = _qgi_start_server(bin, dir, "reset2", ["-reset-key", key, "-addr", "127.0.0.1:$port"])
                started = time_ns()
                # quic-go answers only packets over 42 bytes with a reset.
                err = try
                    _qgi_echo(client, deadline; msg = "x"^100)
                    nothing
                catch ex
                    ex
                end
                @test err isa QGI.ConnectionError && err.remote && err.reason == "stateless reset"
                @test (time_ns() - started) / 1e9 < 5
            finally
                client === nothing || close(client)
                close(stdin_pipe)
                stdin2 === nothing || close(stdin2)
                proc2 === nothing || wait(proc2)
            end
        end

        @testset "a restarted Reseau server's stateless reset ends a quic-go client's connection" begin
            key = rand(UInt8, 32)
            config = TLGI.Config(verify_peer = false, cert_file = _QGI_CERT, key_file = _QGI_KEY, alpn_protocols = [_QGI_ALPN])
            listener = QGI.listen(UDGI.loopback_addr(0), config; stateless_reset_key = key)
            port = QGI.local_addr(listener).port
            listener2 = nothing
            stdin_pipe = Pipe()
            stdout_pipe = Pipe()
            err_log = joinpath(dir, "reset-client.log")
            proc = run(pipeline(_qgi_cmd(`$bin reset -addr 127.0.0.1:$port`);
                stdin = stdin_pipe, stdout = stdout_pipe, stderr = err_log); wait = false)
            close(stdout_pipe.in)
            try
                deadline = Int64(time_ns()) + 60_000_000_000
                server = QGI.accept(listener; deadline_ns = deadline)
                s = QGI.accept_stream(server; deadline_ns = deadline)
                @test String(read(s)) == "ping"
                write(s, "ping")
                closewrite(s)
                @test readline(stdout_pipe) == "READY"
                # The listener's endpoint dies without a word to the client,
                # and a new listener takes its port with the same key.
                ep = listener.ep
                lock(ep.lock) do
                    ep.accepting = false
                    for slot in ep.slots
                        slot.conn.state = QGI._ConnState.Closed
                        slot.dirty = true
                    end
                    QGI._set_socket_deadline!(ep, Int64(1))
                end
                @test QGI._wait_endpoint_done(ep, Int64(time_ns()) + 10_000_000_000)
                listener2 = QGI.listen(UDGI.loopback_addr(port), config; stateless_reset_key = key)
                println(stdin_pipe, "go")
                @test readline(stdout_pipe) == "OK"
                wait(proc)
                @test success(proc)
            finally
                close(stdin_pipe)
                close(listener)
                listener2 === nothing || close(listener2)
            end
            log = read(err_log, String)
            isempty(log) || @info "quic-go client log" log
        end
    end
end
