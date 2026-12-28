# Event-loop engine behind `TCP.accept(callback, listener)` and
# `TLS.accept(callback, listener)`.
#
# Each loop runs on one task, polls its own epoll or kqueue descriptor, and calls
# `callback` for connections with input. A callback that waits or computes does
# not stall other connections: a standby task on the same thread (or a monitor
# task for CPU-bound calls) takes over the loop while the original task finishes.
module EventLoops

using ..Reseau.IOPoll
using ..Reseau.IOPoll: LoopHandle, Watch, WatchStatus, SetEvent, NEVER, WAKE_TOKEN, LISTEN_TOKEN
using ..Reseau.SocketOps
using ..Reseau.TCP
using ..Reseau.TLS

const POLLING = 0
const MAX_SPARES = 16
const SCRATCH_BYTES = 16 * 1024
const ACCEPT_BATCH = 16
const POLL_BATCH = 128
# Bounds queued turns and deferred jobs processed between two polls.
const QUEUE_BATCH = 256

const AnyConn = Union{TCP.Conn, TLS.Conn}
const AnyListener = Union{TCP.Listener, TLS.Listener}

@inline _tcp(x::Union{TCP.Conn, TCP.Listener}) = x
@inline _tcp(x::TLS.Conn) = x.tcp
@inline _tcp(x::TLS.Listener) = x.listener
@inline _pfd(x) = _tcp(x).fd.pfd
@inline _watch(conn::AnyConn) = @atomic :acquire _pfd(conn).pd.watch
@inline _set_read_deadline!(conn::TCP.Conn, ns::Integer) = TCP.set_read_deadline!(conn, ns)
@inline _set_read_deadline!(conn::TLS.Conn, ns::Integer) = TLS.set_read_deadline!(conn, ns)
@inline _accept_one(listener::TCP.Listener) = TCP.accept(listener)
@inline _accept_one(listener::TLS.Listener) = TLS.accept(listener)

_conn_type(::TCP.Listener) = TCP.Conn
_conn_type(::TLS.Listener) = TLS.Conn
_wrap(::TCP.Listener, conn::TCP.Conn) = conn
_wrap(listener::TLS.Listener, conn::TCP.Conn) = TLS.server(conn, listener.config)

# Per-connection work required before `setup` or the first callback.
_prepare!(::TCP.Conn) = nothing
_prepare!(conn::TLS.Conn) = TLS.handshake!(conn)
# In TLS the client speaks first, so wait for ClientHello before handshaking.
_client_starts(::TCP.Conn) = false
_client_starts(conn::TLS.Conn) = !TLS._handshake_complete(conn)

# Input already buffered in memory that an OS socket poll cannot observe.
_has_input(::TCP.Conn) = false
_has_input(conn::TLS.Conn) = !_saw_eof(conn) && TLS._has_buffered_input(conn)
_saw_eof(conn)::Bool = @atomic :acquire _pfd(conn).pd.saw_eof
_expired(conn)::Bool = (@atomic :acquire _pfd(conn).pd.rd_ns) < 0

function _resolve_threadpool(threadpool::Symbol)::Symbol
    threadpool === :default && return :default
    threadpool === :interactive && return Threads.nthreads(:interactive) > 0 ? :interactive : :default
    throw(ArgumentError("threadpool must be :default or :interactive, got :$threadpool"))
end

function _spawn_on_pool(f::F, pool::Symbol)::Task where {F}
    t = Task(f)
    t.sticky = false
    Base.Threads._spawn_set_thrpool(t, pool)
    schedule(t)
    return t
end

function _drain_timeout_ns(drain_timeout::Real)::Int64
    (isnan(drain_timeout) || drain_timeout < 0) && throw(ArgumentError("drain_timeout must be >= 0"))
    isinf(drain_timeout) && return NEVER
    ns = Float64(drain_timeout) * 1.0e9
    return ns >= Float64(NEVER) ? NEVER : round(Int64, ns)
end

function _deadline_from_timeout_ns(timeout_ns::Int64)::Int64
    timeout_ns == NEVER && return NEVER
    now = Int64(time_ns())
    return timeout_ns >= NEVER - now ? NEVER : now + timeout_ns
end

# One connection owned by a loop, with its optional `setup` state. Only the
# task currently running this connection's turn touches `ready` and `state`.
mutable struct Slot{C, S}
    const conn::C
    const pfd::IOPoll.FD
    const watch::Watch
    ready::Bool
    # True while the read deadline holds the TLS handshake timeout rather than
    # an application deadline.
    handshake_deadline::Bool
    state::S
    Slot{C, S}(conn, watch) where {C, S} = new{C, S}(conn, _pfd(conn), watch, false, false)
end

# Closed or no longer owned by this loop.
_gone(slot::Slot) = (@atomic :acquire slot.pfd.pd.watch) !== slot.watch || !isopen(slot.conn)

# Internal typed work item for multiplexed protocols (such as HTTP/2) that need
# to run per-stream work on the loop without holding the connection slot.
struct _PendingJob{JT}
    job::JT
    conn::AnyConn
    watch::Watch
end

# Run one turn for a connection on either engine. When `setup !== nothing`,
# the first turn runs `_prepare!` + `setup` and subsequent turns call `f(conn, state, buf)`.
# When `setup === nothing`, plain TCP starts ready and TLS runs `_prepare!` first,
# then subsequent turns call `f(conn, buf)`.
function _turn!(f::F, setup::G, slot::Slot, buf::Vector{UInt8}) where {F, G}
    conn = slot.conn
    # Snapshot whether the deadline was already expired when the turn began. A
    # deadline that expires mid-turn triggers a fresh turn.
    expired = _expired(conn)
    try
        if slot.ready
            if setup === nothing
                f(conn, buf)
            else
                f(conn, slot.state, buf)
            end
        else
            _prepare!(conn)
            slot.handshake_deadline && _set_read_deadline!(conn, 0)
            if setup !== nothing
                slot.state = setup(conn)
            end
            slot.ready = true
        end
        # Wait for deferred jobs before closing on EOF or expired deadline.
        done = _saw_eof(conn) || (expired && _expired(conn))
        done && (@atomic slot.watch.jobs) == 0 && !_gone(slot) && close(conn)
    catch err
        _failed(conn, err)
    end
    return nothing
end

# Peer disconnects and transport timeouts are normal network outcomes.
_connection_error(err)::Bool =
    err isa EOFError || err isa SystemError || err isa IOPoll.DeadlineExceededError ||
    err isa IOPoll.NetClosingError || err isa TLS.TLSError || err isa TLS.TLSHandshakeTimeoutError

function _failed(conn, @nospecialize(err))
    _connection_error(err) || @error "connection callback failed" exception = (err, catch_backtrace())
    try
        close(conn)
    catch
    end
    return nothing
end

function _run_job(onjob::J, item::_PendingJob{JT}) where {J, JT}
    try
        onjob(item.job)
    catch err
        _failed(item.conn, err)
    finally
        left = @atomic item.watch.jobs -= 1
        # The connection may have waited for deferred work before closing.
        left == 0 && _look_again(item.conn, item.watch)
    end
    return nothing
end

function _look_again(conn, watch::Watch)
    _saw_eof(conn) || _expired(conn) || (@atomic watch.handle.draining) || return nothing
    if watch.handle.fd == -1
        IOPoll._wake_waiters!(_pfd(conn).pd, IOPoll.PollMode.READ)
    else
        IOPoll._notify_loop!(watch.handle, watch.token)
    end
    return nothing
end

# Isolate task-local storage across callbacks sharing a runner task.
@inline function _with_clean_storage(work::F) where {F}
    task = current_task()
    storage = task.storage
    task.storage = nothing
    try
        return work()
    finally
        task.storage = storage
    end
end

# Internal lifecycle coordinator for one `accept(callback, listener)` call.
mutable struct _Control
    const listener::AnyListener
    const lock::ReentrantLock
    const handles::Vector{LoopHandle}
    const drain_timeout_ns::Int64
    # Zero while accepting; once the listener closes, the monotonic deadline at
    # which remaining connections are forcibly closed.
    @atomic stop::Int64
    # Number of loops not currently parked in `_park!`. The monitor sleeps when 0.
    @atomic awake::Int
    const wake::Base.Event
    _Control(listener, drain_timeout_ns) =
        new(listener, ReentrantLock(), LoopHandle[], drain_timeout_ns, 0, 0, Base.Event(true))
end

# Outlives its loop when a callback waits. `detached` tells teardown not to wait
# on a runner that is still running user code after the loop ended.
mutable struct Runner
    const scratch::Vector{UInt8}
    const wake::Base.Event
    @atomic detached::Bool
    tid::Int
    task::Task
    Runner() = new(Vector{UInt8}(undef, SCRATCH_BYTES), Base.Event(true), false, 0)
end

# One runner polls and executes turns and deferred jobs. Ownership can only
# transfer while `_unit!` runs: a standby on the same thread takes over if the
# unit waits, and the monitor takes over if it computes for more than ~2-4 ms.
mutable struct Loop{F, G, J, JT, L, C, S}
    const f::F
    const setup::G
    const onjob::J
    const listener::L
    const ctrl::_Control
    const handle::LoopHandle
    const doorbell::IOPoll.FD
    const slots::Dict{UInt64, Slot{C, S}}
    const events::Vector{SetEvent}
    next::Int
    ready::Int
    const again::Vector{Slot{C, S}}
    const jobs::Vector{_PendingJob{JT}}
    const tokens::Vector{UInt64}
    next_token::UInt64
    # Nonzero while accepting backs off after an OS error (such as EMFILE).
    accept_at::Int64
    accept_delay_ns::Int64
    draining::Bool
    # Positive number publishes `current` and `owner`. Exactly one of the owner,
    # standby, or monitor can swap it back to POLLING.
    @atomic unit::Int
    units::Int
    current::Union{Nothing, Slot{C, S}}
    owner::Union{Nothing, Runner}
    # Only the runner named here may claim the loop on a yield.
    @atomic standby::Union{Nothing, Runner}
    const runners::Vector{Runner}
    # Per-thread standby pools, accessed only on the owning thread without yielding.
    const spares::Vector{Vector{Runner}}
    @atomic done::Bool
end

function Loop(f::F, setup::G, onjob::J, ::Type{JT}, listener::L, ctrl::_Control, pool::Symbol, ::Type{C}, ::Type{S}) where {F, G, J, JT, L, C, S}
    set = IOPoll._set_open()
    handle = nothing
    doorbell = nothing
    try
        wakefd = IOPoll._set_open_wake!(set)
        handle = LoopHandle(set, wakefd, pool)
        # The shared poller watches this doorbell set only while the loop sleeps,
        # so active loops never wake the shared poller thread.
        doorbell = IOPoll._open_doorbell()
        return Loop{F, G, J, JT, L, C, S}(
            f, setup, onjob, listener, ctrl, handle, doorbell,
            Dict{UInt64, Slot{C, S}}(), Vector{SetEvent}(undef, POLL_BATCH), 0, 0,
            Slot{C, S}[], _PendingJob{JT}[], UInt64[], LISTEN_TOKEN, 0, 0, false,
            POLLING, 0, nothing, nothing, nothing, Runner[],
            [Runner[] for _ in 1:Threads.maxthreadid()], false,
        )
    catch
        doorbell === nothing || close(doorbell)
        handle === nothing || handle.wakefd < 0 || SocketOps.close_socket_nothrow(handle.wakefd)
        SocketOps.close_socket_nothrow(set)
        rethrow()
    end
end

# Run `work` so it may safely wait or compute. Returns false if another runner
# took ownership of the loop in the meantime.
@inline function _unit!(work::F, loop::Loop, me::Runner, slot) where {F}
    standby = @atomic :acquire loop.standby
    (standby === nothing || standby.tid != Threads.threadid()) && _queue_standby!(loop)
    number = loop.units += 1
    loop.current = slot
    @atomic :release loop.unit = number
    _with_clean_storage(work)
    _, mine = @atomicreplace loop.unit number => POLLING
    if !mine
        # Wait until the new owner finishes marking `slot` as HELD.
        wait(me.wake)
        @atomic me.detached = false
    end
    return mine
end

function _take_loop!(loop::Loop, number::Int)::Bool
    _, won = @atomicreplace loop.unit number => POLLING
    won || return false
    old = loop.owner::Runner
    slot = loop.current
    @atomic old.detached = true
    @atomic loop.standby = nothing
    slot === nothing || (@atomic slot.watch.status = WatchStatus.HELD)
    notify(old.wake)
    return true
end

function _serve_slot!(loop::Loop, me::Runner, slot::Slot)::Bool
    if _gone(slot)
        delete!(loop.slots, slot.watch.token)
        return true
    end
    if (@atomic slot.watch.status) != WatchStatus.WATCHED
        IOPoll._input_while_held!(slot.pfd, slot.watch)
        return true
    end
    if _unit!(() -> _turn!(loop.f, loop.setup, slot, me.scratch), loop, me, slot)
        _settle!(loop, slot)
        return true
    end
    _rejoin!(slot)
    return false
end

function _settle!(loop::Loop, slot::Slot)
    if _gone(slot)
        delete!(loop.slots, slot.watch.token)
    elseif _saw_eof(slot.conn)
        # Only unfinished deferred jobs keep the connection open; stop polling
        # so EOF does not spin the loop.
        IOPoll._with_watched(fd -> IOPoll._leave_set!(slot.watch, fd), slot.pfd, slot.watch)
    else
        IOPoll._stop_waiting_to_read!(slot.pfd.pd)
        _has_input(slot.conn) && push!(loop.again, slot)
    end
    return nothing
end

# A callback that waited has returned; hand its connection back to the loop.
function _rejoin!(slot::Slot)
    watch = slot.watch
    handle = watch.handle
    pd = slot.pfd.pd
    if _gone(slot)
        IOPoll._notify_loop!(handle, watch.token)
        return nothing
    end
    IOPoll._stop_waiting_to_read!(pd)
    look = _has_input(slot.conn) || _saw_eof(slot.conn)
    deadline = @atomic pd.rd_ns
    IOPoll._unhold!(slot.pfd, watch)
    deadline == 0 || IOPoll._note_deadline!(handle, deadline)
    (look || (@atomic handle.draining)) && IOPoll._notify_loop!(handle, watch.token)
    return nothing
end

function _add_slot!(loop::Loop{F, G, J, JT, L, C, S}, conn::C) where {F, G, J, JT, L, C, S}
    watch = Watch(loop.handle, loop.next_token += 1)
    slot = Slot{C, S}(conn, watch)
    IOPoll._watch!(slot.pfd, watch)
    loop.slots[watch.token] = slot
    return slot
end

_limit_handshake!(::Slot{TCP.Conn}) = nothing
function _limit_handshake!(slot::Slot{TLS.Conn})
    timeout_ns = slot.conn.config.handshake_timeout_ns
    timeout_ns > 0 || return nothing
    slot.handshake_deadline = true
    _set_read_deadline!(slot.conn, TLS._deadline_after_ns(timeout_ns))
    return nothing
end

function _accept_ready!(loop::Loop)
    listener = _tcp(loop.listener)
    try
        IOPoll._with_fd_ref(listener.fd.pfd) do listening
            for _ in 1:ACCEPT_BATCH
                (@atomic :acquire loop.ctrl.stop) == 0 || break
                sysfd, peer, errno = SocketOps.try_accept_socket(listening)
                if !IOPoll._is_valid_fd(sysfd)
                    errno == Int32(Base.Libc.EAGAIN) && break
                    TCP._is_accept_retry_errno(errno) && continue
                    throw(SystemError("accept", Int(errno)))
                end
                parent = listener.fd
                fd = TCP._new_netfd(sysfd; family = parent.family, sotype = parent.sotype, net = parent.net, is_connected = true)
                try
                    TCP._apply_default_tcp_opts!(fd)
                    TCP._set_remote_addr_from_accept!(fd, peer)
                    slot = _add_slot!(loop, _wrap(loop.listener, TCP.Conn(fd)))
                    if _client_starts(slot.conn)
                        _limit_handshake!(slot)
                    elseif loop.setup === nothing
                        slot.ready = true
                    else
                        push!(loop.again, slot)
                    end
                catch
                    close(fd)
                    rethrow()
                end
                loop.accept_delay_ns = 0
            end
        end
    catch err
        err isa IOPoll.NetClosingError && return nothing
        err isa SystemError || rethrow()
        delay = loop.accept_delay_ns = clamp(2 * loop.accept_delay_ns, 5_000_000, 1_000_000_000)
        @error "accept failed; trying again" exception = err retry_in_s = delay / 1.0e9
        _watch_listener!(loop, false)
        loop.accept_at = Int64(time_ns()) + delay
        IOPoll._note_deadline!(loop.handle, loop.accept_at)
    end
    return nothing
end

function _watch_listener!(loop::Loop, on::Bool)
    set = loop.handle.fd
    try
        IOPoll._with_fd_ref(_pfd(loop.listener)) do fd
            on ? IOPoll._set_add!(set, fd, LISTEN_TOKEN) : IOPoll._set_remove!(set, fd)
        end
    catch err
        err isa IOPoll.NetClosingError || rethrow()
    end
    return nothing
end

function _take_messages!(loop::Loop{F, G, J, JT}) where {F, G, J, JT}
    handle = loop.handle
    tokens = loop.tokens
    @lock handle.lock begin
        @atomic handle.pending = false
        append!(tokens, handle.tokens)
        empty!(handle.tokens)
        if loop.onjob !== nothing && !isempty(handle.jobs)
            for item in handle.jobs
                push!(loop.jobs, item::_PendingJob{JT})
            end
            empty!(handle.jobs)
        end
    end
    for token in tokens
        if token == LISTEN_TOKEN
            isopen(loop.listener) || _stop!(loop.ctrl)
            continue
        end
        slot = get(loop.slots, token, nothing)
        slot === nothing && continue
        _gone(slot) ? delete!(loop.slots, token) : push!(loop.again, slot)
    end
    empty!(tokens)
    return nothing
end

function _serve_queues!(loop::Loop, me::Runner)::Bool
    for _ in 1:QUEUE_BATCH
        (@atomic loop.handle.pending) && _take_messages!(loop)
        if !isempty(loop.again)
            _serve_slot!(loop, me, popfirst!(loop.again)) || return false
        elseif loop.onjob !== nothing && !isempty(loop.jobs)
            item = popfirst!(loop.jobs)
            _unit!(() -> _run_job(loop.onjob, item), loop, me, nothing) || return false
        else
            return true
        end
    end
    return true
end

function _sweep!(loop::Loop, now::Int64)
    alarm = loop.handle
    @atomic alarm.alarm = NEVER
    if loop.accept_at != 0
        if now >= loop.accept_at
            loop.accept_at = 0
            loop.draining || _watch_listener!(loop, true)
        else
            @atomic alarm.alarm min loop.accept_at
        end
    end
    for slot in values(loop.slots)
        held = (@atomic slot.watch.status) != WatchStatus.WATCHED
        held && (@atomic slot.watch.reader) === nothing && continue
        pd = slot.pfd.pd
        deadline = @atomic pd.rd_ns
        deadline == 0 && continue
        if deadline > now
            @atomic alarm.alarm min deadline
        elseif IOPoll._expire_read!(pd, now)
            held ? IOPoll._wake_loop_reader!(slot.watch, IOPoll.PollWakeReason.CANCELED) : push!(loop.again, slot)
        end
    end
    return nothing
end

function _start_draining!(loop::Loop)
    loop.draining = true
    @atomic loop.handle.draining = true
    _watch_listener!(loop, false)
    for slot in values(loop.slots)
        # Held connections observe draining when their callback returns.
        (@atomic slot.watch.status) == WatchStatus.WATCHED || continue
        if !slot.ready
            close(_tcp(slot.conn))
            delete!(loop.slots, slot.watch.token)
        else
            push!(loop.again, slot)
        end
    end
    return nothing
end

function _park!(loop::Loop)
    handle = loop.handle
    doorbell = loop.doorbell
    @atomic handle.parked = true
    if (@atomic handle.pending)
        @atomic handle.parked = false
        return nothing
    end
    alarm = @atomic handle.alarm
    stop = @atomic loop.ctrl.stop
    stop == 0 || (alarm = min(alarm, stop))
    IOPoll._set_add!(doorbell.sysfd, handle.fd, LISTEN_TOKEN)
    @atomic loop.ctrl.awake -= 1
    try
        IOPoll.set_read_deadline!(doorbell, alarm == NEVER ? Int64(0) : max(alarm, Int64(1)))
        IOPoll.waitread(doorbell.pd)
    catch err
        err isa IOPoll.DeadlineExceededError || rethrow()
    finally
        (@atomic loop.ctrl.awake += 1) == 1 && notify(loop.ctrl.wake)
        IOPoll._set_remove!(doorbell.sysfd, handle.fd)
        @atomic handle.parked = false
    end
    return nothing
end

function _run_loop!(loop::Loop, me::Runner)::Bool
    current_task().sticky = false
    loop.owner = me
    handle = loop.handle
    rounds = 0
    while true
        while loop.next < loop.ready
            loop.next += 1
            token = IOPoll._set_token(loop.events[loop.next])
            if token == WAKE_TOKEN
                IOPoll._set_drain_wake!(handle)
            elseif token == LISTEN_TOKEN
                _accept_ready!(loop)
            else
                slot = get(loop.slots, token, nothing)
                slot === nothing && continue
                _serve_slot!(loop, me, slot) || return false
            end
        end
        _serve_queues!(loop, me) || return false
        rounds += 1
        (rounds & 15 == 0 || !Base.Partr.multiq_check_empty()) && yield()
        now = Int64(time_ns())
        stop = @atomic :acquire loop.ctrl.stop
        if stop != 0
            now >= stop && return true
            loop.draining || _start_draining!(loop)
        end
        now >= (@atomic handle.alarm) && _sweep!(loop, now)
        queued = !isempty(loop.again) || (loop.onjob !== nothing && !isempty(loop.jobs))
        loop.draining && isempty(loop.slots) && !queued && !(@atomic handle.pending) && return true
        loop.next = 0
        loop.ready = IOPoll._set_poll!(handle.fd, loop.events)
        loop.ready == 0 && !queued && _park!(loop)
    end
end

function _run_runner(loop::Loop, me::Runner)
    finished = true
    try
        finished = _run_loop!(loop, me)
    catch
        _stop!(loop.ctrl, Int64(time_ns()))
        rethrow()
    finally
        if finished
            @atomic :release loop.done = true
            notify(loop.ctrl.wake)
        end
    end
    return nothing
end

function _track!(loop::Loop, me::Runner)
    runners = loop.runners
    length(runners) >= MAX_SPARES && filter!(r -> !istaskdone(r.task), runners)
    push!(runners, me)
    return nothing
end

function _start_runner!(loop::Loop)
    me = Runner()
    me.task = @task _run_runner(loop, me)
    me.task.sticky = false
    Base.Threads._spawn_set_thrpool(me.task, loop.handle.threadpool)
    _track!(loop, me)
    schedule(me.task)
    return nothing
end

function _stand_by(loop::Loop, me::Runner)
    while !(@atomic :acquire loop.done)
        number = @atomic loop.unit
        _, chosen = @atomicreplace loop.standby me => nothing
        if chosen && number > 0 && _take_loop!(loop, number)
            _run_runner(loop, me)
            (@atomic :acquire loop.done) && return nothing
            current_task().sticky = true
            me.tid = Threads.threadid()
        end
        spares = loop.spares[me.tid]
        length(spares) < MAX_SPARES || return nothing
        push!(spares, me)
        wait(me.wake)
    end
    return nothing
end

@noinline function _queue_standby!(loop::Loop)
    tid = Threads.threadid()
    spares = loop.spares[tid]
    if isempty(spares)
        runner = Runner()
        runner.tid = tid
        runner.task = let runner = runner
            @task _stand_by(loop, runner)
        end
        Base.Threads._spawn_set_thrpool(runner.task, loop.handle.threadpool)
        ccall(:jl_set_task_tid, Cint, (Any, Cint), runner.task, tid - 1)
        _track!(loop, runner)
    else
        runner = pop!(spares)
    end
    @atomic :release loop.standby = runner
    istaskstarted(runner.task) ? notify(runner.wake) : schedule(runner.task)
    return nothing
end

# Takes ownership of any loop whose current unit spans two consecutive ticks.
function _monitor(loops::Vector, ctrl::_Control)
    last = zeros(Int, length(loops))
    while true
        (@atomic ctrl.awake) == 0 && wait(ctrl.wake)
        IOPoll.sleep(0.002)
        active = false
        for (i, loop) in enumerate(loops)
            (@atomic :acquire loop.done) && continue
            active = true
            number = @atomic loop.unit
            if number > 0 && number == last[i] && _take_loop!(loop, number)
                _start_runner!(loop)
                number = 0
            end
            last[i] = number
        end
        active || return nothing
    end
end

function _close_loop!(loop::Loop{F, G, J, JT}) where {F, G, J, JT}
    foreach(runner -> notify(runner.wake), loop.runners)
    handle = loop.handle
    @lock handle.lock begin
        handle.closed = true
        if loop.onjob !== nothing && !isempty(handle.jobs)
            for item in handle.jobs
                push!(loop.jobs, item::_PendingJob{JT})
            end
            empty!(handle.jobs)
        end
    end
    # Close the underlying transport directly so teardown skips blocking TLS close_notify.
    foreach(slot -> _gone(slot) || close(_tcp(slot.conn)), values(loop.slots))
    empty!(loop.slots)
    if loop.onjob !== nothing
        for item in loop.jobs
            _spawn_on_pool(() -> _run_job(loop.onjob, item), handle.threadpool)
        end
        empty!(loop.jobs)
    end
    close(loop.doorbell)
    handle.wakefd < 0 || SocketOps.close_socket_nothrow(handle.wakefd)
    SocketOps.close_socket_nothrow(handle.fd)
    return nothing
end

function _serve_with_loops(
        f::F,
        setup::G,
        onjob::J,
        ::Type{JT},
        listener::L,
        nloops::Int,
        pool::Symbol,
        drain_timeout_ns::Int64,
        ready,
        ::Type{C},
        ::Type{S},
    ) where {F, G, J, JT, L, C, S}
    ctrl = _Control(listener, drain_timeout_ns)
    @atomic ctrl.awake = nloops
    loops = Loop{F, G, J, JT, L, C, S}[]
    try
        for _ in 1:nloops
            loop = Loop(f, setup, onjob, JT, listener, ctrl, pool, C, S)
            push!(loops, loop)
            push!(ctrl.handles, loop.handle)
        end
        # Take the listener off the shared poller; loop 1 watches for listener close.
        IOPoll._watch!(_pfd(listener), Watch(loops[1].handle, LISTEN_TOKEN))
        foreach(loop -> _watch_listener!(loop, true), loops[2:end])
    catch
        foreach(_close_loop!, loops)
        rethrow()
    end
    foreach(_start_runner!, loops)
    ready === nothing || notify(ready)
    try
        _monitor(loops, ctrl)
    finally
        close(listener)
        foreach(_close_loop!, loops)
        for loop in loops, runner in loop.runners
            (@atomic runner.detached) || wait(runner.task)
        end
    end
    return nothing
end

# Fallback engine for platforms without readiness poll sets (Windows): each
# connection runs on its own task with the same callback contract.
mutable struct Tasks{F, G, L, C, S}
    const f::F
    const setup::G
    const listener::L
    const ctrl::_Control
    const handle::LoopHandle
    const pool::Symbol
    # Protected by `ctrl.lock`.
    const slots::Set{Slot{C, S}}
    @atomic accepting::Bool
end

function _serve_with_tasks(
        f::F,
        setup::G,
        listener::L,
        pool::Symbol,
        drain_timeout_ns::Int64,
        ready,
        ::Type{C},
        ::Type{S},
    ) where {F, G, L, C, S}
    ctrl = _Control(listener, drain_timeout_ns)
    handle = LoopHandle(Cint(-1), Cint(-1), pool, ctrl.wake)
    tasks = Tasks{F, G, L, C, S}(f, setup, listener, ctrl, handle, pool, Set{Slot{C, S}}(), true)
    push!(ctrl.handles, handle)
    accepting = _spawn_on_pool(() -> _accept_with_tasks(tasks), pool)
    ready === nothing || notify(ready)
    try
        _supervise(tasks)
    finally
        close(listener)
        wait(accepting)
    end
    return nothing
end

function _accept_with_tasks(tasks::Tasks)
    delay_s = 0.005
    try
        while true
            conn = try
                _accept_one(tasks.listener)
            catch err
                err isa IOPoll.NetClosingError && return nothing
                err isa SystemError || rethrow()
                @error "accept failed; trying again" exception = err retry_in_s = delay_s
                IOPoll.sleep(delay_s)
                delay_s = min(2 * delay_s, 1.0)
                continue
            end
            delay_s = 0.005
            _start_connection_task!(tasks, conn)
        end
    finally
        _stop!(tasks.ctrl)
        @atomic tasks.accepting = false
        notify(tasks.ctrl.wake)
    end
end

function _supervise(tasks::Tasks)
    ctrl = tasks.ctrl
    handle = tasks.handle
    timer = nothing
    stop = Int64(0)
    while true
        wait(ctrl.wake)
        deadline = @atomic :acquire ctrl.stop
        deadline == 0 && continue
        if stop == 0
            @atomic handle.draining = true
            for slot in (@lock ctrl.lock collect(tasks.slots))
                if !_gone(slot)
                    if !slot.ready
                        close(_tcp(slot.conn))
                    else
                        IOPoll._wake_waiters!(slot.pfd.pd, IOPoll.PollMode.READ)
                    end
                end
            end
        end
        if deadline != stop
            stop = deadline
            timer === nothing || close(timer)
            timer = nothing
            left_s = max(0.0, (deadline - Int64(time_ns())) / 1.0e9)
            deadline == NEVER || (timer = Timer(_ -> notify(ctrl.wake), left_s))
        end
        open = @lock ctrl.lock collect(tasks.slots)
        any_live = any(slot -> !_gone(slot), open)
        !any_live && !(@atomic tasks.accepting) && break
        if Int64(time_ns()) >= stop
            # A callback may never return, so close sockets without waiting for it.
            foreach(slot -> _gone(slot) || close(_tcp(slot.conn)), open)
            break
        end
    end
    timer === nothing || close(timer)
    return nothing
end

function _start_connection_task!(tasks::Tasks{F, G, L, C, S}, conn::C) where {F, G, L, C, S}
    slot = Slot{C, S}(conn, Watch(tasks.handle, UInt64(0)))
    if tasks.setup === nothing && !_client_starts(conn)
        slot.ready = true
    end
    IOPoll._watch!(slot.pfd, slot.watch)
    @lock tasks.ctrl.lock push!(tasks.slots, slot)
    _spawn_on_pool(() -> _run_connection(tasks, slot), tasks.pool)
    return nothing
end

function _run_connection(tasks::Tasks, slot::Slot)
    conn = slot.conn
    told = false
    buf = Vector{UInt8}(undef, SCRATCH_BYTES)
    try
        while !_gone(slot)
            if slot.ready && !_has_input(conn)
                draining = @atomic tasks.handle.draining
                draining && !told ? (told = true) : _wait_for_input(slot)
            end
            _gone(slot) || _with_clean_storage(() -> _turn!(tasks.f, tasks.setup, slot, buf))
        end
    finally
        notify_supervisor = @lock tasks.ctrl.lock begin
            delete!(tasks.slots, slot)
            isempty(tasks.slots) || (@atomic tasks.handle.draining)
        end
        notify_supervisor && notify(tasks.ctrl.wake)
    end
    return nothing
end

function _wait_for_input(slot::Slot)
    pfd = slot.pfd
    pd = pfd.pd
    (_expired(slot.conn) || _saw_eof(slot.conn)) && (@atomic slot.watch.jobs) == 0 && return nothing
    registration = IOPoll.current_registration(pd)
    registration === nothing && return nothing
    if !_saw_eof(slot.conn)
        byte = Ref{UInt8}(0)
        waiting = try
            IOPoll._with_fd_ref(pfd) do fd
                GC.@preserve byte SocketOps.recv_from!(fd, Base.unsafe_convert(Ptr{UInt8}, byte), Csize_t(1), SocketOps.MSG_PEEK) < 0 &&
                    SocketOps.last_error() == Int32(Base.Libc.EAGAIN)
            end
        catch err
            err isa IOPoll.NetClosingError || rethrow()
            false
        end
        waiting || return nothing
        IOPoll.arm_waiter!(registration, IOPoll.PollMode.READ)
    end
    IOPoll.pollwait!(registration.read_waiter)
    return nothing
end

function _stop!(ctrl::_Control, deadline_ns::Int64 = _deadline_from_timeout_ns(ctrl.drain_timeout_ns))
    @lock ctrl.lock begin
        old = @atomic ctrl.stop
        @atomic :release ctrl.stop = old == 0 ? deadline_ns : min(old, deadline_ns)
    end
    foreach(IOPoll._notify_loop!, ctrl.handles)
    notify(ctrl.wake)
    return nothing
end

# Internal helper for multiplexed protocols (such as HTTP/2) to defer typed
# work onto the connection's event loop without holding the connection slot.
function _defer!(onjob::J, conn::AnyConn, job::JT) where {J, JT}
    watch = _watch(conn)
    if watch === nothing
        _spawn_on_pool(() -> onjob(job), :default)
        return nothing
    end
    @atomic watch.jobs += 1
    item = _PendingJob{JT}(job, conn, watch)
    handle = watch.handle
    if handle.fd != -1
        queued = @lock handle.lock begin
            handle.closed || push!(handle.jobs, item)
            !handle.closed
        end
        queued && return IOPoll._notify_loop!(handle)
    end
    _spawn_on_pool(() -> _run_job(onjob, item), handle.threadpool)
    return nothing
end

function _accept(
        f::F,
        listener::AnyListener;
        setup::G = nothing,
        loops::Union{Nothing, Integer} = nothing,
        threadpool::Symbol = :default,
        drain_timeout::Real = 0,
        use_loops::Bool = IOPoll.LOOPS_SUPPORTED,
        ready::Union{Nothing, Base.Event, Threads.Event} = nothing,
        onjob::J = nothing,
        job_type::Type{JT} = Nothing,
    ) where {F, G, J, JT}
    pool = _resolve_threadpool(threadpool)
    nloops = if loops === nothing
        max(1, Threads.nthreads(pool))
    else
        loops > 0 || throw(ArgumentError("loops must be > 0"))
        Int(loops)
    end
    drain_ns = _drain_timeout_ns(drain_timeout)
    isopen(listener) || throw(IOPoll.NetClosingError())
    C = _conn_type(listener)
    S = setup === nothing ? Nothing : Base.promote_op(setup, C)
    S === Union{} && (S = Any)
    if use_loops
        return _serve_with_loops(f, setup, onjob, JT, listener, nloops, pool, drain_ns, ready, C, S)
    end
    return _serve_with_tasks(f, setup, listener, pool, drain_ns, ready, C, S)
end

"""
    accept(callback, listener; setup = nothing, loops = nothing, threadpool = :default, drain_timeout = 0)

Accept connections from a `TCP` or `TLS` listener on event loops and call
`callback` whenever a connection has input, blocking until `close(listener)` is
called and active connections finish (or `drain_timeout` seconds elapse).

When `setup` is `nothing` (the default), `callback(conn, buf)` receives each
connection and a reusable 16 KiB `Vector{UInt8}` buffer whose contents are
valid until `callback` returns. When `setup` is provided, `state = setup(conn)`
runs once per connection (after the TLS handshake for a `TLS.Listener`), and
`callback(conn, state, buf)` receives that state on each turn:

```julia
TCP.accept(listener) do conn, buf
    n = TCP.tryread!(conn, buf)
    n === nothing && return          # no bytes ready right now
    n == 0 && return close(conn)     # peer closed write side
    write(conn, view(buf, 1:n))
end
```

Rules for callbacks:

- One callback runs at a time per connection; different connections run in
  parallel across threads.
- A callback may run without new input (for example on a read deadline or
  during shutdown), so handle `nothing` from `tryread!`. Unread input triggers
  another callback immediately.
- A callback is ordinary Julia code and may wait (`read`, `write`, `sleep`, or
  other I/O) or compute; another task takes over the loop so other connections
  continue unobstructed.
- A connection is closed automatically after `callback` returns if the peer has
  reached EOF, its read deadline was already expired and not cleared or moved,
  or `callback` threw an error.

Keywords:

- `setup = nothing`: optional `setup(conn) -> state` initializer for
  per-connection state.
- `loops = nothing`: number of event-loop tasks (defaults to the number of
  threads in `threadpool`).
- `threadpool = :default`: Julia thread pool (`:default` or `:interactive`;
  falls back to `:default` if no interactive threads exist).
- `drain_timeout = 0`: seconds to wait after `close(listener)` before forcibly
  closing remaining connections. With `drain_timeout > 0` (including `Inf`),
  each open connection receives a turn with `!isopen(listener)` so it can
  finish and call `close(conn)`.

On Windows every connection uses its own task with the same callback rules.
"""
function TCP.accept(
        f::F,
        listener::TCP.Listener;
        setup::G = nothing,
        loops::Union{Nothing, Integer} = nothing,
        threadpool::Symbol = :default,
        drain_timeout::Real = 0,
    )::Nothing where {F, G}
    return _accept(f, listener; setup = setup, loops = loops, threadpool = threadpool, drain_timeout = drain_timeout)
end

"""
    accept(callback, listener::TLS.Listener; setup = nothing, loops = nothing, threadpool = :default, drain_timeout = 0)

Event-loop accept overload for [`TLS.Listener`](@ref), mirroring
[`TCP.accept(callback, listener)`](@ref Reseau.TCP.accept). Completes each
connection's TLS handshake (bounded by `Config.handshake_timeout_ns`) before
calling `setup` or `callback`.
"""
function TLS.accept(
        f::F,
        listener::TLS.Listener;
        setup::G = nothing,
        loops::Union{Nothing, Integer} = nothing,
        threadpool::Symbol = :default,
        drain_timeout::Real = 0,
    )::Nothing where {F, G}
    return _accept(f, listener; setup = setup, loops = loops, threadpool = threadpool, drain_timeout = drain_timeout)
end

end
