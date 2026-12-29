# Sockets served by an event loop.
#
# A loop polls its sockets with a private epoll or kqueue descriptor, so the
# shared poller thread takes no part in reading from them, not even when a
# callback waits for more input. The sockets stay ordinary `FD`s: when a write has
# to wait, it registers the socket with the shared poller and parks its task as
# usual.

const NEVER = typemax(Int64)
# Tokens in a loop's own set. Connections have higher ones.
const WAKE_TOKEN = UInt64(0)
const LISTEN_TOKEN = UInt64(1)

# Private sets report every socket that has input on every poll, so a callback
# may leave input unread and is called again.
@static if Sys.islinux()

const LOOPS_SUPPORTED = true
const SetEvent = EpollEvent

@inline _set_check(n, op) = n == -1 ? throw(SystemError(op, Int(Base.Libc.errno()))) : n

_set_open()::Cint = _set_check(@ccall(epoll_create1(EPOLL_CLOEXEC::Cint)::Cint), "epoll_create1")

function _set_add!(set::Cint, fd::Cint, token::UInt64)
    event = Ref(_make_epoll_event(EPOLLIN, token))
    _set_check(@ccall(epoll_ctl(set::Cint, EPOLL_CTL_ADD::Cint, fd::Cint, event::Ref{EpollEvent})::Cint), "epoll_ctl")
    return nothing
end

# Returns false if `fd` was not in the set.
function _set_remove!(set::Cint, fd::Cint)::Bool
    event = Ref(_make_epoll_event(UInt32(0), UInt64(0)))
    n = @ccall epoll_ctl(set::Cint, EPOLL_CTL_DEL::Cint, fd::Cint, event::Ref{EpollEvent})::Cint
    n == -1 && Base.Libc.errno() == Base.Libc.ENOENT && return false
    _set_check(n, "epoll_ctl")
    return true
end

function _set_open_wake!(set::Cint)::Cint
    fd = _set_check(@ccall(eventfd(0::Cuint, (EFD_NONBLOCK | EFD_CLOEXEC)::Cint)::Cint), "eventfd")
    try
        _set_add!(set, fd, WAKE_TOKEN)
        return fd
    catch
        SocketOps.close_socket_nothrow(fd)
        rethrow()
    end
end

function _set_wake!(handle::LoopHandle)
    counter = Ref{UInt64}(1)
    while (@ccall write(handle.wakefd::Cint, counter::Ref{UInt64}, 8::Csize_t)::Cssize_t) < 0
        # EAGAIN means an earlier wake is already pending.
        Base.Libc.errno() == Base.Libc.EINTR || break
    end
    return nothing
end

function _set_drain_wake!(handle::LoopHandle)
    counter = Ref{UInt64}(0)
    @ccall read(handle.wakefd::Cint, counter::Ref{UInt64}, 8::Csize_t)::Cssize_t
    return nothing
end

# Never waits. The kernel writes to the Julia heap here, which is safe because
# the call returns at once and the thread stays visible to the GC throughout.
function _set_poll!(set::Cint, events::Vector{SetEvent})::Int
    while true
        n = @ccall epoll_wait(set::Cint, events::Ptr{EpollEvent}, length(events)::Cint, 0::Cint)::Cint
        n == -1 && Base.Libc.errno() == Base.Libc.EINTR && continue
        return Int(_set_check(n, "epoll_wait"))
    end
end

@inline _set_token(event::SetEvent)::UInt64 = _epoll_event_data(event)

elseif Sys.isbsd()

const LOOPS_SUPPORTED = true
const SetEvent = Kevent

@inline _set_check(n, op) = n == -1 ? throw(SystemError(op, Int(Base.Libc.errno()))) : n

function _set_change(set::Cint, change::Kevent)::Cint
    ref = Ref(change)
    while true
        n = @ccall kevent(set::Cint, ref::Ref{Kevent}, 1::Cint, C_NULL::Ptr{Kevent}, 0::Cint, C_NULL::Ptr{Timespec})::Cint
        n == -1 && Base.Libc.errno() == Base.Libc.EINTR && continue
        return n
    end
end

function _set_open()::Cint
    set = _set_check(@ccall(kqueue()::Cint), "kqueue")
    errno = _set_close_on_exec!(set)
    if errno != 0
        @ccall close(set::Cint)::Cint
        _throw_errno("fcntl", errno)
    end
    return set
end

function _set_add!(set::Cint, fd::Cint, token::UInt64)
    _set_check(_set_change(set, _make_kevent(UInt(fd), EVFILT_READ, EV_ADD, UInt32(0), 0, Ptr{Cvoid}(UInt(token)))), "kevent")
    return nothing
end

function _set_remove!(set::Cint, fd::Cint)::Bool
    n = _set_change(set, _make_kevent(UInt(fd), EVFILT_READ, EV_DELETE, UInt32(0), 0, C_NULL))
    n == -1 && Base.Libc.errno() == Base.Libc.ENOENT && return false
    _set_check(n, "kevent")
    return true
end

function _set_open_wake!(set::Cint)::Cint
    _set_check(_set_change(set, _make_kevent(WAKE_IDENT, EVFILT_USER, EV_ADD | EV_CLEAR | EV_ENABLE, UInt32(0), 0, C_NULL)), "kevent")
    return Cint(-1)
end

function _set_wake!(handle::LoopHandle)
    _set_change(handle.fd, _make_kevent(WAKE_IDENT, EVFILT_USER, UInt16(0), NOTE_TRIGGER, 0, C_NULL))
    return nothing
end

_set_drain_wake!(::LoopHandle) = nothing

function _set_poll!(set::Cint, events::Vector{SetEvent})::Int
    now = Ref(Timespec(0, 0))
    while true
        n = @ccall kevent(set::Cint, C_NULL::Ptr{Kevent}, 0::Cint, events::Ptr{Kevent}, length(events)::Cint, now::Ref{Timespec})::Cint
        n == -1 && Base.Libc.errno() == Base.Libc.EINTR && continue
        return Int(_set_check(n, "kevent"))
    end
end

@inline _set_token(event::SetEvent)::UInt64 = UInt64(UInt(event.udata))

else

# IOCP reports finished operations, not sockets with input. Every connection
# gets a task instead; see `TCP._serve_with_tasks`.
const LOOPS_SUPPORTED = false
const SetEvent = UInt8
_set_open()::Cint = Cint(-1)
_set_open_wake!(::Cint)::Cint = Cint(-1)
_set_wake!(::LoopHandle) = nothing
_set_drain_wake!(::LoopHandle) = nothing
_set_add!(::Cint, ::SysFD, ::UInt64) = nothing
_set_remove!(::Cint, ::SysFD)::Bool = false
_set_poll!(::Cint, ::Vector{SetEvent})::Int = 0
_set_token(::SetEvent)::UInt64 = UInt64(0)

end

function _wake_loop!(handle::LoopHandle)
    if handle.fd == -1
        wake = handle.wake
        wake === nothing || pollnotify!(wake)
        return nothing
    end
    (@atomic handle.parked) || return nothing
    # A loop that woke meanwhile may be gone, and its descriptors reused.
    @lock handle.lock handle.closed || _set_wake!(handle)
    return nothing
end

"""
A set that the shared poller watches for input. A loop puts its own set in it
to sleep.
"""
function _open_doorbell()::FD
    doorbell = FD(_set_open(); is_stream = false, zero_read_is_eof = false)
    try
        # Unlike a socket, a set has no blocking mode and is never writable.
        register!(doorbell.sysfd; mode = PollMode.READ, pollstate = doorbell.pd)
        @atomic :release doorbell.pd.pollable = true
    catch
        close(doorbell)
        rethrow()
    end
    return doorbell
end

"""
Make a loop look at its messages, waking it if it sleeps.
"""
function _notify_loop!(handle::LoopHandle)
    @atomic handle.pending = true
    _wake_loop!(handle)
    return nothing
end

"""
Ask a loop to look at one connection: it was closed, or it has input that the
loop's poll cannot report.
"""
function _notify_loop!(handle::LoopHandle, token::UInt64)
    @lock handle.lock begin
        handle.closed && return nothing
        push!(handle.tokens, token)
    end
    return _notify_loop!(handle)
end

# A deadline already in the past is stored as -1, which moves the alarm too.
function _note_deadline!(handle::LoopHandle, deadline_ns::Int64)
    old, _ = @atomic handle.alarm min deadline_ns
    deadline_ns < old && _wake_loop!(handle)
    return nothing
end

# Only blocked writes on private sets need the shared poller. Task-backed
# sockets keep their original READWRITE registration throughout.
function _register_writer!(pd::PollState)::Registration
    @lock pd.lock begin
        _convert_poll_error!(_check_error(pd, PollMode.WRITE), false)
        registration = current_registration(pd)
        registration === nothing || return registration
        registration = register!(pd.sysfd; mode = PollMode.WRITE, pollstate = pd)
        schedule_deadlines!(pd, Int64(0), (@atomic pd.wd_ns), (@atomic pd.rseq), (@atomic pd.wseq))
        return registration
    end
end

# `deregister!` leaves kqueue's filters to the close that normally follows it.
# Here the socket stays open, so they have to go now.
function _forget_registration!(pd::PollState)
    registration = current_registration(pd)
    registration === nothing && return nothing
    deregister!(pd)
    @static if Sys.isbsd()
        kqueue = POLLER[].backend_state
        if kqueue isa KqueueBackendState
            _mode_has_read(registration.mode) &&
                _set_change(kqueue.kq, _make_kevent(UInt(pd.sysfd), EVFILT_READ, EV_DELETE, UInt32(0), 0, C_NULL))
            _mode_has_write(registration.mode) &&
                _set_change(kqueue.kq, _make_kevent(UInt(pd.sysfd), EVFILT_WRITE, EV_DELETE, UInt32(0), 0, C_NULL))
        end
    end
    return nothing
end

@inline function _publish_watch!(pd::PollState, sysfd::SysFD, watch::Watch)
    pd.sysfd = sysfd
    @atomic :release pd.watch = watch
    @atomic :release pd.pollable = true
    return nothing
end

# The poll owner alone holds this newly accepted socket. It has never been
# registered, and neither the socket nor the set can close until publication.
function _watch_accepted!(fd::FD, watch::Watch)
    _set_add!(watch.handle.fd, fd.sysfd, watch.token)
    return _publish_watch!(fd.pd, fd.sysfd, watch)
end

# Listeners and task-backed sockets already have a shared registration.
# A listener can be closed by its caller while the loop takes ownership.
function _watch!(fd::FD, watch::Watch)
    pd = fd.pd
    handle = watch.handle
    _with_fd_ref(fd) do sysfd
        lock(pd.lock)
        try
            (@atomic :acquire pd.closing) && throw(_closing_error(fd.is_file))
            (@atomic pd.watch) === nothing || throw(ArgumentError("socket already has an event loop"))
            # Install the private filter before dropping the listener's shared
            # registration. A failed add leaves the listener usable.
            _enter_set!(watch, sysfd) || throw(NetClosingError())
            handle.fd == -1 || _forget_registration!(pd)
            _publish_watch!(pd, sysfd, watch)
        finally
            unlock(pd.lock)
        end
    end
    return nothing
end

# After publication, changing a socket's membership requires its PollState lock
# and a matching watch. A late operation cannot undo a newer one.
function _enter_set!(watch::Watch, sysfd::SysFD)::Bool
    handle = watch.handle
    handle.fd == -1 && return true
    return @lock handle.lock begin
        handle.closed || _set_add!(handle.fd, sysfd, watch.token)
        !handle.closed
    end
end

function _leave_set!(watch::Watch, sysfd::SysFD)::Bool
    handle = watch.handle
    return @lock handle.lock !handle.closed && handle.fd != -1 && _set_remove!(handle.fd, sysfd)
end

# Runs `work` unless the socket was closed or has left its loop.
function _with_watched(work::F, fd::FD, watch::Watch) where {F}
    pd = fd.pd
    try
        _with_fd_ref(fd) do sysfd
            lock(pd.lock)
            try
                (@atomic :acquire pd.watch) === watch && work(sysfd)
            finally
                unlock(pd.lock)
            end
        end
    catch err
        err isa NetClosingError || rethrow()
    end
    return nothing
end

"""
Where a callback waits for more input on its own connection, or `nothing` if it
has to wait with the shared poller.

Its loop polls the socket anyway and wakes it, which takes no system call as
long as the callback keeps up with its input.
"""
function _loop_reader(pd::PollState)::Union{Nothing, PollWaiter}
    watch = @atomic :acquire pd.watch
    watch === nothing && return nothing
    handle = watch.handle
    handle.fd == -1 && return nothing
    lock(pd.lock)
    try
        (@atomic :acquire pd.closing) && throw(NetClosingError())
        (@atomic :acquire pd.watch) === watch || return nothing
        # A deadline can expire between waitread's check and publication of
        # the first waiter. Deadline setters and _expire_read! use this lock.
        (@atomic pd.rd_ns) < 0 && throw(DeadlineExceededError())
        waiter = @atomic watch.reader
        if waiter === nothing
            waiter = PollWaiter()
            @atomic watch.reader = waiter
            # The loop's alarm covers held connections only from now on.
            deadline = @atomic :acquire pd.rd_ns
            deadline > 0 && _note_deadline!(handle, deadline)
        end
        if (@atomic watch.status) == WatchStatus.MUTED
            @atomic watch.status = WatchStatus.HELD
            _enter_set!(watch, pd.sysfd) || throw(NetClosingError())
        end
        return waiter
    finally
        unlock(pd.lock)
    end
end

function _wake_loop_reader!(watch::Watch, reason::PollWakeReason.T)
    waiter = @atomic :acquire watch.reader
    waiter === nothing || pollnotify!(waiter, reason)
    return nothing
end

"""
Handle input for a connection whose callback is waiting. If the callback waits
for something else, polls would report the input over and over, so the second one
stops them.
"""
function _input_while_held!(fd::FD, watch::Watch)
    waiter = @atomic :acquire watch.reader
    if waiter === nothing || (@atomic :acquire waiter.state) === _POLLWAKE_READY
        _mute!(fd, watch)
    else
        pollnotify!(waiter)
    end
    return nothing
end

"""
Stop polling a socket whose callback is waiting. `_loop_reader` or `_unhold!`
starts polling it again.
"""
function _mute!(fd::FD, watch::Watch)
    _with_watched(fd, watch) do sysfd
        _leave_set!(watch, sysfd) || return nothing
        _, muted = @atomicreplace watch.status WatchStatus.HELD => WatchStatus.MUTED
        if muted
            # The callback may have begun to wait after the loop chose this. It
            # looks for input again and, if there is none, starts the polls.
            _wake_loop_reader!(watch, PollWakeReason.READY)
        else
            # The callback ended meanwhile and saw no reason to start polling.
            _enter_set!(watch, sysfd)
        end
        return nothing
    end
    return nothing
end

"""
Give a connection whose callback waited back to its loop, which may run the next
callback at once.
"""
function _unhold!(fd::FD, watch::Watch)
    # Publish WATCHED only after restoring a muted filter. A new turn can
    # start as soon as the loop sees WATCHED, even on an already queued token.
    _, released = @atomicreplace watch.status WatchStatus.HELD => WatchStatus.WATCHED
    released && return nothing
    _with_watched(fd, watch) do sysfd
        if (@atomic watch.status) == WatchStatus.MUTED
            _enter_set!(watch, sysfd)
            @atomic watch.status = WatchStatus.WATCHED
        end
    end
    return nothing
end

"""
Mark a passed read deadline as expired, so that reads throw. Returns whether the
read deadline has expired.
"""
function _expire_read!(pd::PollState, now_ns::Int64)::Bool
    lock(pd.lock)
    try
        rd_ns = @atomic :acquire pd.rd_ns
        rd_ns > 0 && now_ns >= rd_ns && (@atomic :release pd.rd_ns = Int64(-1))
        return (@atomic :acquire pd.rd_ns) < 0
    finally
        unlock(pd.lock)
    end
end
