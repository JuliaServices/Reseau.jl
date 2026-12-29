using Test
using Reseau
using Reseau: IOPoll

const _EL_CERT = joinpath(@__DIR__, "resources", "unittests.crt")
const _EL_KEY = joinpath(@__DIR__, "resources", "unittests.key")

# Every promise of `accept(f, listener)` holds for both engines and both transports.
const _EL_ENGINES = IOPoll.LOOPS_SUPPORTED ? (true, false) : (false,)

_el_listen(tls::Bool) = tls ?
    TLS.listen("tcp", "127.0.0.1:0", TLS.Config(cert_file = _EL_CERT, key_file = _EL_KEY); backlog = 1024) :
    TCP.listen("tcp", "127.0.0.1:0"; backlog = 1024)

_el_addr(listener::TCP.Listener) = TCP.addr(listener)
_el_addr(listener::TLS.Listener) = TLS.addr(listener)
_el_tryread!(conn::TCP.Conn, buf) = TCP.tryread!(conn, buf)
_el_tryread!(conn::TLS.Conn, buf) = TLS.tryread!(conn, buf)
_el_set_read_deadline!(conn::TCP.Conn, ns) = TCP.set_read_deadline!(conn, ns)
_el_set_read_deadline!(conn::TLS.Conn, ns) = TLS.set_read_deadline!(conn, ns)

function _el_connect(listener)
    addr = _el_addr(listener)
    tcp = TCP.connect(addr)
    listener isa TLS.Listener || return tcp
    conn = TLS.client(tcp, TLS.Config(verify_peer = false, verify_hostname = false))
    TLS.handshake!(conn)
    return conn
end

# Starts `TCP._accept` in the background, waits until listening, runs `check(listener)`,
# and closes `listener`. A hang fails the test.
function _el_serve(
        check,
        callback,
        tls,
        use_loops;
        setup = nothing,
        loops = 2,
        threadpool = :default,
        drain_timeout = 1,
        onjob = nothing,
        job_type = Nothing,
    )
    listener = _el_listen(tls)
    ready = Threads.Event(true)
    task = Threads.@spawn TCP._accept(
        callback,
        listener;
        setup = setup,
        loops = loops,
        threadpool = threadpool,
        drain_timeout = drain_timeout,
        use_loops = use_loops,
        ready = ready,
        onjob = onjob,
        job_type = Val(job_type),
    )
    @test timedwait(() -> istaskdone(task) || ready.set, 10.0; pollint = 0.002) === :ok
    try
        check(listener)
    finally
        close(listener)
        @test timedwait(() -> istaskdone(task), 20.0; pollint = 0.002) === :ok
        istaskdone(task) && wait(task)
    end
end

_el_soon(f) = @test timedwait(f, 10.0; pollint = 0.002) === :ok

function _el_echo(conn, buf)
    n = _el_tryread!(conn, buf)
    n === nothing && return
    n == 0 && return close(conn)
    write(conn, view(buf, 1:n))
    return
end

# Reads fixed 8-byte messages regardless of framing boundaries.
mutable struct _ELMessages
    buf::Vector{UInt8}
    log::Vector{Any}
end
_ELMessages(_ = nothing) = _ELMessages(UInt8[], Any[])
function _el_messages!(f, conn, state::_ELMessages, buf::Vector{UInt8})
    n = _el_tryread!(conn, buf)
    n === nothing && return
    append!(state.buf, view(buf, 1:n))
    while length(state.buf) >= 8
        f(String(splice!(state.buf, 1:8)))
    end
    return
end
_el_send(conn, text) = write(conn, rpad(text, 8))
_el_recv(conn) = rstrip(String(read!(conn, Vector{UInt8}(undef, 8))))

struct _ELTestJob
    conn::Union{TCP.Conn, TLS.Conn}
    text::String
    gate::Union{Nothing, Base.Event}
    big::Union{Nothing, Vector{UInt8}}
    delay_s::Float64
end

function _el_run_test_job(job::_ELTestJob)
    job.gate === nothing || wait(job.gate)
    job.delay_s > 0 && sleep(job.delay_s)
    if job.big !== nothing
        write(job.conn, job.big)
    else
        _el_send(job.conn, job.text)
    end
    return nothing
end

@testset "event loops: tls=$tls loops=$use_loops" for tls in (false, true), use_loops in _EL_ENGINES
    @testset "echo on many connections (stateless callback)" begin
        _el_serve(_el_echo, tls, use_loops) do listener
            @test isopen(listener)
            @sync for i in 1:20
                Threads.@spawn begin
                    conn = _el_connect(listener)
                    for j in 1:20
                        text = codeunits("message $i $j " * "x"^(97 * j))
                        write(conn, text)
                        @test read!(conn, Vector{UInt8}(undef, length(text))) == text
                    end
                    close(conn)
                end
            end
        end
    end

    @testset "transfers larger than any buffer" begin
        _el_serve(_el_echo, tls, use_loops) do listener
            conn = _el_connect(listener)
            data = rand(UInt8, 3_000_000)
            writer = Threads.@spawn write(conn, data)
            @test read!(conn, similar(data)) == data
            wait(writer)
            close(conn)
        end
    end

    @testset "setup makes per-connection state and server may speak first" begin
        greet = conn -> (_el_send(conn, "hello"); _ELMessages())
        callback = (conn, state, buf) -> _el_messages!(conn, state, buf) do text
            push!(state.log, text)
            _el_send(conn, string(length(state.log)))
        end
        _el_serve(callback, tls, use_loops; setup = greet) do listener
            a, b = _el_connect(listener), _el_connect(listener)
            @test _el_recv(a) == _el_recv(b) == "hello"
            for i in 1:3
                _el_send(a, "a")
                @test _el_recv(a) == string(i)
            end
            _el_send(b, "b")
            @test _el_recv(b) == "1"
            close(a); close(b)
        end
    end

    @testset "input left unread brings the callback back" begin
        callback = (conn, _) -> begin
            one = Vector{UInt8}(undef, 1)
            n = _el_tryread!(conn, one)
            n === nothing || n == 0 || write(conn, one)
        end
        _el_serve(callback, tls, use_loops) do listener
            conn = _el_connect(listener)
            data = rand(UInt8, 500)
            write(conn, data)
            @test read!(conn, similar(data)) == data
            close(conn)
        end
    end

    @testset "a waiting callback holds up only its own connection" begin
        gate = Base.Event()
        callback = (conn, state, buf) -> _el_messages!(conn, state, buf) do text
            startswith(text, "wait") && wait(gate)
            _el_send(conn, text)
        end
        _el_serve(callback, tls, use_loops; setup = _ELMessages, loops = 1) do listener
            slow = [_el_connect(listener) for _ in 1:5]
            quick = _el_connect(listener)
            for conn in slow
                _el_send(conn, "wait")
                _el_send(conn, "after")
            end
            for i in 1:50
                _el_send(quick, "q$i")
                @test _el_recv(quick) == "q$i"
            end
            notify(gate)
            for conn in slow
                @test _el_recv(conn) == "wait"
                @test _el_recv(conn) == "after"
                for i in 1:20
                    _el_send(conn, "s$i")
                    @test _el_recv(conn) == "s$i"
                end
                close(conn)
            end
            close(quick)
        end
    end

    @testset "a callback may read with waiting" begin
        callback = (conn, _) -> begin
            head = Vector{UInt8}(undef, 1)
            n = _el_tryread!(conn, head)
            (n === nothing || n == 0) && return
            rest = read!(conn, Vector{UInt8}(undef, 3))
            body = read!(conn, Vector{UInt8}(undef, 1024 * parse(Int, String([head; rest]))))
            _el_send(conn, string(sum(Int, body)))
        end
        _el_serve(callback, tls, use_loops; loops = 1) do listener
            conn = _el_connect(listener)
            for kb in (1, 300, 2, 700)
                body = rand(UInt8, 1024 * kb)
                write(conn, lpad(kb, 4, '0'))
                sleep(0.01)
                write(conn, view(body, 1:500))
                sleep(0.01)
                write(conn, body[501:end])
                @test _el_recv(conn) == string(sum(Int, body))[1:min(end, 8)]
            end
            close(conn)
        end
    end

    @testset "input wakes a callback however it was waiting" begin
        registered = Ref(false)
        callback = function (conn, _)
            text = UInt8[]
            for _ in 1:8
                rand() < 0.1 && sleep(rand((0, 0.001, 0.003)))
                append!(text, read(conn, 1))
            end
            registered[] = registered[] || IOPoll.current_registration(TCP._pfd(conn).pd) !== nothing
            write(conn, text)
            return
        end
        _el_serve(callback, tls, use_loops) do listener
            @sync for i in 1:12
                Threads.@spawn begin
                    conn = _el_connect(listener)
                    for j in 1:40
                        text = codeunits(lpad(1000i + j, 8))
                        at = rand(0:8)
                        write(conn, view(text, 1:at))
                        rand() < 0.3 && sleep(rand((0, 0.001, 0.003)))
                        write(conn, view(text, at+1:8))
                        @test read!(conn, zeros(UInt8, 8)) == text
                    end
                    close(conn)
                end
            end
        end
        use_loops && @test !registered[]
    end

    @testset "internal _defer! lets the connection go on" begin
        gate = Base.Event()
        callback = (conn, state, buf) -> _el_messages!(conn, state, buf) do text
            job = _ELTestJob(conn, text, startswith(text, "wait") ? gate : nothing, nothing, 0.0)
            TCP._defer!(_el_run_test_job, conn, job)
        end
        _el_serve(callback, tls, use_loops; setup = _ELMessages, loops = 1, onjob = _el_run_test_job, job_type = _ELTestJob) do listener
            conn = _el_connect(listener)
            _el_send(conn, "wait")
            for i in 1:20
                _el_send(conn, "q$i")
                @test _el_recv(conn) == "q$i"
            end
            notify(gate)
            @test _el_recv(conn) == "wait"
            close(conn)
        end
    end

    @testset "replies from other tasks" begin
        conns = Channel{Any}(10)
        _el_serve(
            (conn, _, buf) -> _el_echo(conn, buf),
            tls,
            use_loops;
            setup = conn -> (put!(conns, conn); nothing),
        ) do listener
            clients = [_el_connect(listener) for _ in 1:4]
            tls && foreach(c -> _el_send(c, "hi"), clients)
            tls && foreach(c -> @test(_el_recv(c) == "hi"), clients)
            pushed = [take!(conns) for _ in 1:4]
            @sync for conn in pushed, _ in 1:5
                Threads.@spawn for _ in 1:20; _el_send(conn, "push"); end
            end
            for client in clients
                @test all(_el_recv(client) == "push" for _ in 1:100)
                _el_send(client, "echo")
                @test _el_recv(client) == "echo"
            end
            foreach(close, pushed)
            @test all(eof, clients)
            foreach(close, clients)
        end
    end

    @testset "replies wait for a client that reads slowly" begin
        big = rand(UInt8, 4_000_000)
        callback = (conn, state, buf) -> _el_messages!(conn, state, buf) do text
            if startswith(text, "big")
                TCP._defer!(_el_run_test_job, conn, _ELTestJob(conn, text, nothing, big, 0.0))
            else
                _el_send(conn, text)
            end
        end
        _el_serve(callback, tls, use_loops; setup = _ELMessages, loops = 1, onjob = _el_run_test_job, job_type = _ELTestJob) do listener
            slow, quick = _el_connect(listener), _el_connect(listener)
            _el_send(slow, "big")
            sleep(0.05)
            for i in 1:20
                _el_send(quick, "q$i")
                @test _el_recv(quick) == "q$i"
            end
            @test read!(slow, similar(big)) == big
            close(slow); close(quick)
        end
    end

    @testset "read deadlines" begin
        setup = conn -> (_el_set_read_deadline!(conn, time_ns() + 50_000_000); _ELMessages())
        callback = (conn, state, buf) -> begin
            try
                _el_messages!(conn, state, buf) do text
                    startswith(text, "keep") && _el_set_read_deadline!(conn, time_ns() + 60_000_000_000)
                    _el_send(conn, text)
                end
            catch err
                err isa Union{TCP.DeadlineExceededError, TLS.TLSError} || rethrow()
                _el_send(conn, "late")
            end
        end
        _el_serve(callback, tls, use_loops; setup = setup) do listener
            late, kept = _el_connect(listener), _el_connect(listener)
            _el_send(kept, "keep")
            @test _el_recv(kept) == "keep"
            @test _el_recv(late) == "late"
            @test eof(late)
            _el_send(kept, "still")
            @test _el_recv(kept) == "still"
            close(late); close(kept)
        end
    end

    @testset "a deadline that has passed when it is set" begin
        callback = (conn, state, buf) -> begin
            try
                _el_messages!(conn, state, buf) do text
                    push!(state.log, text)
                    _el_set_read_deadline!(conn, 1)
                end
            catch err
                err isa Union{TCP.DeadlineExceededError, TLS.TLSError} || rethrow()
                _el_set_read_deadline!(conn, 0)
                _el_send(conn, pop!(state.log))
            end
        end
        _el_serve(callback, tls, use_loops; setup = _ELMessages) do listener
            conn = _el_connect(listener)
            for i in 1:20
                _el_send(conn, "$i")
                @test _el_recv(conn) == "$i"
            end
            close(conn)
        end
    end

    @testset "a client that is done still gets its deferred replies" begin
        callback = (conn, state, buf) -> _el_messages!(conn, state, buf) do text
            TCP._defer!(_el_run_test_job, conn, _ELTestJob(conn, text, nothing, nothing, 0.02))
        end
        _el_serve(callback, tls, use_loops; setup = _ELMessages, onjob = _el_run_test_job, job_type = _ELTestJob) do listener
            conn = _el_connect(listener)
            _el_send(conn, "one"); _el_send(conn, "two")
            closewrite(conn)
            @test sort([_el_recv(conn), _el_recv(conn)]) == ["one", "two"]
            @test eof(conn)
            close(conn)
        end
    end

    @testset "a failing callback closes only its connection" begin
        callback = (conn, state, buf) -> _el_messages!(conn, state, buf) do text
            startswith(text, "bad") && error("expected by the test")
            _el_send(conn, text)
        end
        @test_logs (:error, "connection callback failed") match_mode = :any _el_serve(callback, tls, use_loops; setup = _ELMessages) do listener
            bad, good = _el_connect(listener), _el_connect(listener)
            _el_send(bad, "bad")
            @test eof(bad)
            _el_send(good, "good")
            @test _el_recv(good) == "good"
            close(bad); close(good)
        end
    end

    @testset "drain_timeout lets connections finish on close(listener)" begin
        gate = Base.Event()
        listener = _el_listen(tls)
        ready = Threads.Event(true)
        callback = (conn, state, buf) -> begin
            _el_messages!(conn, state, buf) do text
                startswith(text, "wait") && wait(gate)
                _el_send(conn, text)
            end
            isopen(listener) || close(conn)
        end
        task = Threads.@spawn TCP._accept(callback, listener; setup = _ELMessages, loops = 2, drain_timeout = 30, use_loops = use_loops, ready = ready)
        wait(ready)
        idle, busy = _el_connect(listener), _el_connect(listener)
        _el_send(idle, "x")
        @test _el_recv(idle) == "x"
        _el_send(busy, "wait")
        sleep(0.05)
        close(listener)
        @test eof(idle)
        @test !istaskdone(task)
        notify(gate)
        @test _el_recv(busy) == "wait"
        @test eof(busy)
        _el_soon(() -> istaskdone(task))
        wait(task)
        @test !isopen(listener)
        @test_throws Exception _el_connect(listener)
        close(idle); close(busy)
    end

    @testset "drain_timeout gives up when deadline elapses" begin
        gate = Base.Event()
        listener = _el_listen(tls)
        ready = Threads.Event(true)
        callback = (conn, state, buf) -> _el_messages!(conn, state, buf) do text
            startswith(text, "wait") && wait(gate)
            _el_send(conn, text)
        end
        task = Threads.@spawn TCP._accept(callback, listener; setup = _ELMessages, loops = 2, drain_timeout = 0.2, use_loops = use_loops, ready = ready)
        wait(ready)
        idle, busy = _el_connect(listener), _el_connect(listener)
        _el_send(idle, "x"); _el_recv(idle)
        _el_send(busy, "wait")
        sleep(0.05)
        seconds = @elapsed begin
            close(listener)
            wait(task)
        end
        @test 0.15 < seconds < 5
        @test (try eof(idle) catch; true end)
        @test (try eof(busy) catch; true end)
        notify(gate)
        close(idle); close(busy)
    end

    @testset "default drain_timeout=0 closes immediately on close(listener)" begin
        gate = Base.Event()
        listener = _el_listen(tls)
        ready = Threads.Event(true)
        callback = (conn, state, buf) -> _el_messages!(conn, state, buf) do text
            startswith(text, "wait") && wait(gate)
            _el_send(conn, text)
        end
        task = Threads.@spawn TCP._accept(callback, listener; setup = _ELMessages, loops = 2, drain_timeout = 0, use_loops = use_loops, ready = ready)
        wait(ready)
        busy = _el_connect(listener)
        _el_send(busy, "wait")
        sleep(0.05)
        seconds = @elapsed begin
            close(listener)
            wait(task)
        end
        @test seconds < 5
        @test (try eof(busy) catch; true end)
        notify(gate)
        close(busy)
    end

    @testset "threadpool placement" begin
        for req_pool in (:default, :interactive)
            seen = Channel{Symbol}(4)
            expected = req_pool === :interactive && Threads.nthreads(:interactive) > 0 ? :interactive : :default
            callback = (conn, buf) -> begin
                n = _el_tryread!(conn, buf)
                (n === nothing || n == 0) && return
                put!(seen, Threads.threadpool())
                write(conn, view(buf, 1:n))
            end
            _el_serve(callback, tls, use_loops; loops = 1, threadpool = req_pool) do listener
                conn = _el_connect(listener)
                _el_send(conn, "ping")
                @test _el_recv(conn) == "ping"
                @test take!(seen) == expected
                close(conn)
            end
        end
    end
end

@testset "event loops: a callback that computes" begin
    if IOPoll.LOOPS_SUPPORTED && Threads.nthreads(:default) > 1
        callback = (conn, state, buf) -> _el_messages!(conn, state, buf) do text
            if startswith(text, "busy")
                stop = time_ns() + 300_000_000
                while time_ns() < stop; end
            end
            _el_send(conn, text)
        end
        _el_serve(callback, false, true; setup = _ELMessages, loops = 1) do listener
            busy, quick = _el_connect(listener), _el_connect(listener)
            _el_send(quick, "warm"); _el_recv(quick)
            _el_send(busy, "warm"); _el_recv(busy)
            _el_send(busy, "busy")
            sleep(0.02)
            seconds = @elapsed (_el_send(quick, "quick"); @test _el_recv(quick) == "quick")
            @test seconds < 0.2
            @test _el_recv(busy) == "busy"
            _el_send(busy, "again")
            @test _el_recv(busy) == "again"
            close(busy); close(quick)
        end
    end
end

@testset "event loops: public API and arguments" begin
    listener = _el_listen(false)
    @test_throws MethodError TCP.accept(_el_echo, listener; loops = 1)
    @test_throws ArgumentError TCP._accept(_el_echo, listener; loops = 0)
    @test_throws ArgumentError TCP.accept(_el_echo, listener; threadpool = :bogus)
    @test_throws ArgumentError TCP.accept(_el_echo, listener; drain_timeout = -1)
    @test_throws ArgumentError TCP.accept(_el_echo, listener; drain_timeout = NaN)
    # Public blocking TCP.accept(f, listener) smoke test.
    serving = Threads.@spawn TCP.accept(_el_echo, listener)
    c = TCP.connect(TCP.addr(listener))
    write(c, "hello")
    @test String(read!(c, Vector{UInt8}(undef, 5))) == "hello"
    close(c)
    close(listener)
    @test timedwait(() -> istaskdone(serving), 10.0) === :ok
    wait(serving)
    @test_throws TCP.NetClosingError TCP.accept(_el_echo, listener)

    # Public blocking TLS.accept(f, listener; setup = ...) smoke test.
    tls_listener = _el_listen(true)
    @test_throws MethodError TLS.accept(_el_echo, tls_listener; loops = 1)
    tls_serving = Threads.@spawn TLS.accept((conn, prefix, buf) -> begin
        n = TLS.tryread!(conn, buf)
        (n === nothing || n == 0) && return
        write(conn, prefix, view(buf, 1:n))
    end, tls_listener; setup = _ -> "tls:")
    tc = _el_connect(tls_listener)
    write(tc, "hello")
    @test String(read!(tc, Vector{UInt8}(undef, 9))) == "tls:hello"
    close(tc)
    close(tls_listener)
    @test timedwait(() -> istaskdone(tls_serving), 10.0) === :ok
    wait(tls_serving)
    @test_throws TCP.NetClosingError TLS.accept(_el_echo, tls_listener)
end

struct _ELRetirement
    closed::Channel{Nothing}
end
TCP._retire!(state::_ELRetirement) = put!(state.closed, nothing)

@testset "drain and handoff regressions: loops=$use_loops" for use_loops in _EL_ENGINES
    @testset "external close retires a blocked callback before listener shutdown" begin
        entered = Channel{TCP.Conn}(1)
        closed = Channel{Nothing}(2)
        resume = Base.Event()
        callback = function (conn, state, buf)
            put!(entered, conn)
            wait(resume)
        end
        _el_serve(callback, false, use_loops; loops=1, setup=_ -> _ELRetirement(closed)) do listener
            client = _el_connect(listener)
            try
                write(client, 0x01)
                close(take!(entered))
                _el_soon(() -> isready(closed))
                @test isopen(listener)
            finally
                notify(resume)
                close(client)
            end
        end
        @test isready(closed)
        isready(closed) && take!(closed)
        @test !isready(closed)
    end

    @testset "only a real read marks EOF" begin
        observed = Channel{Tuple{Int,Bool,Bool}}(3)
        callback = function (conn, buf)
            before = TCP._saw_eof(conn)
            n = TCP.tryread!(conn, buf)
            n === nothing || put!(observed, (n, before, TCP._saw_eof(conn)))
        end
        _el_serve(callback, false, use_loops; loops=1) do listener
            client = _el_connect(listener)
            try
                for byte in (0x01, 0x02)
                    write(client, byte)
                    @test take!(observed) == (1, false, false)
                end
                closewrite(client)
                @test take!(observed) == (0, false, true)
                @test eof(client)
            finally
                close(client)
            end
        end
    end

    @testset "a new deadline can release a waiting deferred job" begin
        gate = Base.Event()
        callback = function (conn, buf)
            try
                n = TCP.tryread!(conn, buf)
                (n === nothing || n == 0) && return
                TCP._defer!(_el_run_test_job, conn, _ELTestJob(conn, "done", gate, nothing, 0.0))
                TCP.set_read_deadline!(conn, 1)
            catch err
                err isa TCP.DeadlineExceededError || rethrow()
                TCP.set_read_deadline!(conn, 0)
                notify(gate)
            end
        end
        _el_serve(callback, false, use_loops; loops=1, onjob=_el_run_test_job, job_type=_ELTestJob) do listener
            client = _el_connect(listener)
            try
                write(client, 0x01)
                _el_soon(() -> gate.set)
                gate.set && @test _el_recv(client) == "done"
            finally
                notify(gate)
                close(client)
            end
        end
    end

    @testset "an incomplete TLS record cannot hold an infinite drain" begin
        listener = _el_listen(true)
        ready = Base.Event()
        control = TCP._Control(listener, IOPoll.NEVER)
        serving = Threads.@spawn TCP._accept(_el_echo, listener; use_loops, loops=1, ready, control)
        wait(ready)
        partial = TCP.connect(TLS.addr(listener))
        try
            write(partial, UInt8[0x16, 0x03])
            # Serving the next connection establishes that the first one was accepted.
            other = _el_connect(listener)
            _el_send(other, "ok")
            @test _el_recv(other) == "ok"
            close(other)
            close(listener)
            _el_soon(() -> istaskdone(serving))
        finally
            close(partial)
            close(listener)
            wait(serving)
        end
    end

    @testset "a held drain callback receives one shutdown notification" begin
        listener = _el_listen(false)
        ready, entered, resume = Base.Event(), Base.Event(), Base.Event()
        control = TCP._Control(listener, IOPoll.NEVER)
        calls = Channel{Nothing}(8)
        callback = function (conn, buf)
            if !isopen(listener)
                put!(calls, nothing)
                notify(entered)
                wait(resume)
            else
                _el_echo(conn, buf)
            end
        end
        serving = Threads.@spawn TCP._accept(callback, listener; use_loops, loops=1, ready, control)
        wait(ready)
        client = _el_connect(listener)
        try
            _el_send(client, "hello")
            @test _el_recv(client) == "hello"
            close(listener)
            wait(entered)
            notify(resume)
            take!(calls)
            # A shorter stop must wake a parked supervisor, even after Inf.
            TCP._stop!(control, Int64(time_ns()) + 25_000_000)
            TCP._stop!(control, IOPoll.NEVER)
            _el_soon(() -> istaskdone(serving))
            @test !isready(calls)
            @test eof(client)
        finally
            notify(resume)
            close(listener)
            close(client)
            wait(serving)
        end
    end

    @testset "waiting callbacks keep their pool and isolate task storage" begin
        expected = Threads.nthreads(:interactive) == 0 ? :default : :interactive
        seen = Channel{Tuple{Symbol,Bool}}(4)
        started = Base.Event()
        callback = function (conn, buf)
            n = TCP.tryread!(conn, buf)
            (n === nothing || n == 0) && return
            clean = !haskey(task_local_storage(), :test_connection)
            task_local_storage(:test_connection, conn)
            if buf[1] == 0x01
                notify(started)
                read(conn, UInt8)
            end
            put!(seen, (Threads.threadpool(), clean && task_local_storage(:test_connection) === conn))
            write(conn, buf[1])
        end
        _el_serve(callback, false, use_loops; loops=1, threadpool=:interactive) do listener
            a, b = _el_connect(listener), _el_connect(listener)
            try
                write(a, 0x01)
                wait(started)
                write(b, 0x02)
                @test read(b, UInt8) == 0x02
                write(a, 0x00)
                @test read(a, UInt8) == 0x01
                write(a, 0x03)
                @test read(a, UInt8) == 0x03
                @test all(==((expected, true)), [take!(seen) for _ in 1:3])
            finally
                close(a)
                close(b)
            end
        end
    end
end

if IOPoll.LOOPS_SUPPORTED
    @testset "TLS handshake reads and writes share the original deadline" begin
        config = TLS.Config(cert_file=_EL_CERT, key_file=_EL_KEY, handshake_timeout_ns=10_000_000_000)
        listener = TLS.listen(TCP.loopback_addr(0), config)
        client = TCP.connect(TLS.addr(listener))
        conn = TLS.accept(listener)
        try
            handle = IOPoll.LoopHandle(Cint(-1), Cint(-1))
            slot = TCP._Slot{TLS.Conn, Nothing}(conn, IOPoll.Watch(handle, UInt64(2)))
            TCP._limit_handshake!(slot)
            pd = slot.pfd.pd
            @test (@atomic pd.rd_ns) == (@atomic pd.wd_ns) > 0
        finally
            close(conn)
            close(client)
            close(listener)
        end
    end

    @testset "one pending turn covers protocol, deadline and shutdown notifications" begin
        listener = _el_listen(false)
        control = TCP._Control(listener, IOPoll.NEVER)
        loop = TCP._Loop(_el_echo, nothing, nothing, Nothing, listener, control, :default, TCP.Conn, Nothing)
        client = _el_connect(listener)
        try
            TCP._accept_ready!(loop)
            slot = only(values(loop.slots))
            conn = slot.conn
            @test (@atomic slot.ready)
            @test TCP._watch(conn) === slot.watch
            @test IOPoll.current_registration(slot.pfd.pd) === nothing
            @test (@atomic slot.pfd.fdlock.state) == 0
            for _ in 1:32
                TCP._request_turn!(conn)
            end
            TCP._take_messages!(loop)
            TCP.set_read_deadline!(conn, 1)
            TCP._sweep!(loop, Int64(time_ns()))
            TCP._start_draining!(loop)
            @test only(loop.again) === slot
        finally
            TCP._close_loop!(loop)
            close(client)
            close(listener)
        end
    end

    @testset "deadline between the read check and waiter publication" begin
        ready = Channel{TCP.Conn}(1)
        gate = Base.Event()
        _el_serve((conn, _, buf) -> _el_echo(conn, buf), false, true; setup=conn -> (put!(ready, conn); wait(gate))) do listener
            client = _el_connect(listener)
            try
                conn = take!(ready)
                pd = TCP._pfd(conn).pd
                TCP.set_read_deadline!(conn, 1)
                @test_throws TCP.DeadlineExceededError IOPoll._loop_reader(pd)
                TCP.set_read_deadline!(conn, 0)
                @test TCP.local_addr(conn) == TCP.addr(listener)
                @test_throws ArgumentError IOPoll._watch!(TCP._pfd(conn), TCP._watch(conn))
                close(conn)
                @test (@atomic pd.watch) === nothing
            finally
                notify(gate)
                close(client)
            end
        end
    end
end
