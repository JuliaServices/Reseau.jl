using Reseau

const NC = Reseau.TCP
const IP = Reseau.IOPoll

function _read_exact!(conn::NC.Conn, buf::Vector{UInt8})::Nothing
    read!(conn, buf)
    return nothing
end

function _close_quiet!(x)
    x === nothing && return nothing
    try
        close(x)
    catch
    end
    return nothing
end

function run_tcp_trim_sample(updates::Int)::Nothing
    listener::Union{Nothing, NC.Listener} = nothing
    client::Union{Nothing, NC.Conn} = nothing
    server::Union{Nothing, NC.Conn} = nothing
    try
        listener = NC.listen(NC.loopback_addr(0); backlog = 16)
        laddr = NC.addr(listener)::NC.SocketAddrV4
        client = NC.connect(NC.loopback_addr(Int(laddr.port)))
        server = NC.accept(listener)
        client_local = NC.local_addr(client)::NC.SocketAddrV4
        client_remote = NC.remote_addr(client)::NC.SocketAddrV4
        server_local = NC.local_addr(server)::NC.SocketAddrV4
        server_remote = NC.remote_addr(server)::NC.SocketAddrV4
        client_remote.port == laddr.port || error("client remote port mismatch")
        server_local.port == laddr.port || error("server local port mismatch")
        server_remote.port == client_local.port || error("server remote port mismatch")
        deadline = Int64(time_ns()) + Int64(60_000_000_000)
        NC.set_write_deadline!(client, deadline)
        for i in 1:updates
            NC.set_read_deadline!(client, deadline + i)
        end
        NC.set_deadline!(client, 0)
        NC.set_deadline!(server, deadline)
        NC.set_write_deadline!(server, deadline + 1)
        NC.set_deadline!(server, 0)
        NC.tryread!(server, Vector{UInt8}(undef, 1)) === nothing || error("expected no pending input on an idle connection")
        payload = UInt8[0x61, 0x62, 0x63]
        write(client, payload) == length(payload) || error("expected TCP payload write")
        recv_buf = Vector{UInt8}(undef, length(payload))
        _read_exact!(server, recv_buf)
        recv_buf == payload || error("TCP payload mismatch")
        NC.tryread!(server, Vector{UInt8}(undef, 1)) === nothing || error("expected no pending input after draining")
        close(client)
        eof(server) || error("expected EOF after peer close")
        NC.tryread!(server, Vector{UInt8}(undef, 1)) === 0 || error("expected tryread! to report EOF")
        close(listener)
        try
            NC.accept(listener)
            error("expected local listener closure")
        catch err
            err isa NC.NetClosingError || rethrow()
        end
    finally
        _close_quiet!(server)
        _close_quiet!(client)
        _close_quiet!(listener)
    end
    return nothing
end

# Connect and queue input before entering blocking accept. A working trimmed
# server needs the scheduler's runner methods as well as the accept method.
function run_tcp_callback_sample(tasks::Bool)::Nothing
    listener = NC.listen(NC.loopback_addr(0))
    client = nothing
    try
        client = NC.connect(NC.addr(listener)::NC.SocketAddrV4)
        write(client, 0x61)
        callback = function (conn, buf)
            n = NC.tryread!(conn, buf)
            n === nothing && return
            n > 0 && write(conn, buf[1])
            close(listener)
        end
        # Leave the connection open for the drain timer to close.
        if tasks
            Reseau.EventLoops._accept(callback, listener; use_loops=false, drain_timeout=0.01)
        else
            NC.accept(callback, listener; loops=1, drain_timeout=0.01)
        end
        read(client, UInt8) == 0x61 || error("callback payload mismatch")
        eof(client) || error("expected the drain deadline to close the connection")
    finally
        _close_quiet!(client)
        _close_quiet!(listener)
    end
    return nothing
end

function @main(args::Vector{String})::Cint
    updates = isempty(args) ? 32 : parse(Int, only(args))
    1 <= updates <= 100_000 || throw(ArgumentError("deadline updates must be between 1 and 100000"))
    run_tcp_trim_sample(updates)
    run_tcp_callback_sample(false)
    IP.LOOPS_SUPPORTED && run_tcp_callback_sample(true)
    return 0
end

Base.Experimental.entrypoint(main, (Vector{String},))
