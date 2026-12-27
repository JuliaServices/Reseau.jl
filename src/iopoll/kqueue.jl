@static if Sys.isbsd()

const EVFILT_READ = Int16(-1)
const EVFILT_WRITE = Int16(-2)
const EVFILT_USER = Sys.isfreebsd() ? Int16(-11) : Int16(-10)
const EV_ADD = UInt16(0x0001)
const EV_DELETE = UInt16(0x0002)
const EV_ENABLE = UInt16(0x0004)
const EV_CLEAR = UInt16(0x0020)
const EV_EOF = UInt16(0x8000)
const EV_ERROR = UInt16(0x4000)
const NOTE_TRIGGER = UInt32(0x01000000)
const F_GETFD = Cint(1)
const F_SETFD = Cint(2)
const FD_CLOEXEC = Cint(0x0001)
const WAKE_IDENT = UInt(1)
const MAX_KQUEUE_EVENTS = 64

"""
Mirror of `struct kevent`.
"""
struct Kevent
    ident::UInt
    filter::Int16
    flags::UInt16
    fflags::UInt32
    data::Int
    udata::Ptr{Cvoid}
    @static if Sys.isfreebsd()
        ext::NTuple{4,UInt64}
    end
end

"""
Mirror of `struct timespec`.
"""
struct Timespec
    tv_sec::Clong
    tv_nsec::Clong
end

"""
Typed kqueue backend state attached to the shared poller.
"""
mutable struct KqueueBackendState <: BackendState
    kq::Cint
    wake_ident::UInt
    events::Vector{Kevent}
    timeout_ref::Base.RefValue{Timespec}
    @atomic wake_sig::UInt32
end

@inline function _make_kevent(
        ident::UInt,
        filter::Int16,
        flags::UInt16,
        fflags::UInt32,
        data::Int,
        udata::Ptr{Cvoid},
    )
    @static if Sys.isfreebsd()
        return Kevent(ident, filter, flags, fflags, data, udata, ntuple(_ -> UInt64(0), 4))
    else
        return Kevent(ident, filter, flags, fflags, data, udata)
    end
end

function _fcntl(fd::Cint, cmd::Cint)::Cint
    return @ccall fcntl(fd::Cint, cmd::Cint)::Cint
end

function _fcntl(fd::Cint, cmd::Cint, arg::Cint)::Cint
    return @ccall fcntl(fd::Cint, cmd::Cint, arg::Cint)::Cint
end

function _set_close_on_exec!(fd::Cint)::Int32
    flags = _fcntl(fd, F_GETFD)
    flags == -1 && return Int32(Base.Libc.errno())
    _fcntl(fd, F_SETFD, Cint(flags | FD_CLOEXEC)) == -1 && return Int32(Base.Libc.errno())
    return Int32(0)
end

"""
Initialize the kqueue fd and wakeup event.
"""
function _backend_init!(state::Poller)::Int32
    kq = @ccall kqueue()::Cint
    kq == -1 && return Int32(Base.Libc.errno())
    errno = _set_close_on_exec!(kq)
    if errno != Int32(0)
        @ccall close(kq::Cint)::Cint
        return errno
    end
    wake_ident = WAKE_IDENT
    change = Ref(_make_kevent(wake_ident, EVFILT_USER, EV_ADD | EV_CLEAR | EV_ENABLE, UInt32(0), 0, C_NULL))
    while true
        n = @ccall kevent(
            kq::Cint,
            change::Ref{Kevent},
            1::Cint,
            C_NULL::Ptr{Kevent},
            0::Cint,
            C_NULL::Ptr{Timespec},
        )::Cint
        if n == -1
            errno = Int32(Base.Libc.errno())
            errno == Int32(Base.Libc.EINTR) && continue
            @ccall close(kq::Cint)::Cint
            return errno
        end
        break
    end
    state.backend_state = KqueueBackendState(
        kq,
        wake_ident,
        Vector{Kevent}(undef, MAX_KQUEUE_EVENTS),
        Ref(Timespec(0, 0)),
        UInt32(0),
    )
    return Int32(0)
end

"""
Close backend resources.
"""
function _backend_close!(state::Poller)
    backend = state.backend_state
    if backend isa KqueueBackendState
        kqueue = backend::KqueueBackendState
        if kqueue.kq != Cint(-1)
            @ccall close(kqueue.kq::Cint)::Cint
            kqueue.kq = Cint(-1)
        end
    end
    state.backend_state = nothing
    return nothing
end

"""
Register read/write readiness filters for `fd`.
"""
function _backend_open_fd!(
        state::Poller,
        fd::Cint,
        mode::PollMode.T,
        token::UInt64,
    )::Int32
    backend = state.backend_state
    backend isa KqueueBackendState || return Int32(Base.Libc.ENOSYS)
    kqueue = backend::KqueueBackendState
    fd < 0 && return Int32(Base.Libc.EBADF)
    changes = Kevent[]
    udata = Ptr{Cvoid}(UInt(token))
    if _mode_has_read(mode)
        push!(changes, _make_kevent(UInt(fd), EVFILT_READ, EV_ADD | EV_CLEAR, UInt32(0), 0, udata))
    end
    if _mode_has_write(mode)
        push!(changes, _make_kevent(UInt(fd), EVFILT_WRITE, EV_ADD | EV_CLEAR, UInt32(0), 0, udata))
    end
    isempty(changes) && return Int32(Base.Libc.EINVAL)
    n = GC.@preserve changes begin
        @ccall kevent(
            kqueue.kq::Cint,
            pointer(changes)::Ptr{Kevent},
            Cint(length(changes))::Cint,
            C_NULL::Ptr{Kevent},
            0::Cint,
            C_NULL::Ptr{Timespec},
        )::Cint
    end
    if n == -1
        err = Int32(Base.Libc.errno())
        # With no event list, kevent stops at the first error. If the write
        # filter failed, the preceding read filter can still be installed.
        if length(changes) == 2
            undo = Ref(_make_kevent(UInt(fd), EVFILT_READ, EV_DELETE, UInt32(0), 0, C_NULL))
            while true
                rc = @ccall kevent(kqueue.kq::Cint, undo::Ref{Kevent}, 1::Cint,
                    C_NULL::Ptr{Kevent}, 0::Cint, C_NULL::Ptr{Timespec})::Cint
                rc == -1 && Base.Libc.errno() == Base.Libc.EINTR || break
            end
        end
        return err
    end
    return Int32(0)
end

# kqueue keeps its filters armed from registration until deregistration, so
# there is nothing to submit before a wait. `arm_waiter!` skips its locked
# lifetime checks when this is `false`.
const _BACKEND_ARMS_WAITERS = false

# epoll and kqueue operations own no caller memory, so nothing must be retired
# before failing waiters after a poller failure.
_backend_retire_ops_after_failure!(::Poller)::Bool = true

function _backend_arm_waiter!(state::Poller, registration::Registration, mode::PollMode.T)::Int32
    _ = state
    _ = registration
    _ = mode
    return Int32(0)
end

"""
Unregister read/write filters for `fd`.
"""
function _backend_close_fd!(state::Poller, fd::Cint)::Int32
    _ = state
    _ = fd
    # On kqueue, close(fd) implicitly removes attached knotes. Explicit
    # EV_DELETE here adds syscall/load without correctness benefit.
    return Int32(0)
end

"""
Wake a blocking `kevent` call via EVFILT_USER + NOTE_TRIGGER.
"""
function _backend_wake!(state::Poller)::Int32
    backend = state.backend_state
    backend isa KqueueBackendState || return Int32(Base.Libc.ENOSYS)
    kqueue = backend::KqueueBackendState
    kqueue.kq == Cint(-1) && return Int32(0)
    _, ok = @atomicreplace(kqueue.wake_sig, UInt32(0) => UInt32(1))
    ok || return Int32(0)
    trigger = Ref(_make_kevent(kqueue.wake_ident, EVFILT_USER, UInt16(0), NOTE_TRIGGER, 0, C_NULL))
    while true
        n = @ccall kevent(
            kqueue.kq::Cint,
            trigger::Ref{Kevent},
            1::Cint,
            C_NULL::Ptr{Kevent},
            0::Cint,
            C_NULL::Ptr{Timespec},
        )::Cint
        if n == -1
            errno = Int32(Base.Libc.errno())
            errno == Int32(Base.Libc.EINTR) && continue
            @atomic kqueue.wake_sig = UInt32(0)
            return errno
        end
        break
    end
    return Int32(0)
end

"""
Poll kqueue once and dispatch decoded events through `_dispatch_ready_event!`.
"""
# TODO(phase-2): Revisit this `delay_ns` polling contract if we see scheduler or
# throughput issues; the current implementation drives polling from a dedicated
# foreign thread rather than an integrated runtime timer/scheduler loop.
function _backend_poll_once!(state::Poller, delay_ns::Int64)::Int32
    backend = state.backend_state
    backend isa KqueueBackendState || return Int32(Base.Libc.ENOSYS)
    kqueue = backend::KqueueBackendState
    events = kqueue.events
    timeout_ref = kqueue.timeout_ref
    timeout_ptr = Ptr{Timespec}(C_NULL)
    if delay_ns == 0
        timeout_ref[] = Timespec(0, 0)
        timeout_ptr = Base.unsafe_convert(Ptr{Timespec}, timeout_ref)
    elseif delay_ns > 0
        timeout_ref[] = _ns_to_timespec(delay_ns)
        timeout_ptr = Base.unsafe_convert(Ptr{Timespec}, timeout_ref)
    end
    n = GC.@preserve events timeout_ref begin
        @gcsafe_ccall kevent(
            kqueue.kq::Cint,
            C_NULL::Ptr{Kevent},
            0::Cint,
            pointer(events)::Ptr{Kevent},
            Cint(length(events))::Cint,
            timeout_ptr::Ptr{Timespec},
        )::Cint
    end
    if n == -1
        errno = Int32(Base.Libc.errno())
        errno == Int32(Base.Libc.EINTR) && return Int32(0)
        errno == Int32(Base.Libc.ETIMEDOUT) && return Int32(0)
        return errno
    end
    for i in 1:n
        ev = events[i]
        if ev.filter == EVFILT_USER && ev.ident == kqueue.wake_ident
            # Match the IOCP wake path: once the EVFILT_USER wake is consumed,
            # always clear the coalescing latch. Leaving it set after a
            # zero-timeout poll can suppress the next real wake and strand
            # later shutdown/deadline updates behind a blocking kevent wait.
            @atomic kqueue.wake_sig = UInt32(0)
            continue
        end
        mode = _decode_event_mode(ev.filter, ev.flags)
        mode === nothing && continue
        fd = Cint(ev.ident)
        token = UInt64(UInt(ev.udata))
        # Match Go semantics: treat exactly-EV_ERROR as a poller error event.
        errored = ev.flags == EV_ERROR
        _dispatch_ready_event!(state, PollEvent(fd, token, mode, errored))
    end
    return Int32(0)
end

function _decode_event_mode(filter::Int16, flags::UInt16)
    if filter == EVFILT_READ
        if (flags & EV_EOF) != 0
            return PollMode.READWRITE
        end
        return PollMode.READ
    end
    if filter == EVFILT_WRITE
        return PollMode.WRITE
    end
    return nothing
end

function _ns_to_timespec(delay_ns::Int64)::Timespec
    clamped_ns = min(delay_ns, Int64(1_000_000_000_000_000))
    sec = clamped_ns ÷ Int64(1_000_000_000)
    nsec = clamped_ns % Int64(1_000_000_000)
    return Timespec(Clong(sec), Clong(nsec))
end

else

function _backend_init!(state::Poller)::Int32
    _ = state
    return Int32(Base.Libc.ENOSYS)
end

function _backend_close!(state::Poller)
    _ = state
    return nothing
end

function _backend_open_fd!(state::Poller, fd::Cint, mode::PollMode.T, token::UInt64)::Int32
    _ = state
    _ = fd
    _ = mode
    _ = token
    return Int32(Base.Libc.ENOSYS)
end

const _BACKEND_ARMS_WAITERS = false

# epoll and kqueue operations own no caller memory, so nothing must be retired
# before failing waiters after a poller failure.
_backend_retire_ops_after_failure!(::Poller)::Bool = true

function _backend_arm_waiter!(state::Poller, registration::Registration, mode::PollMode.T)::Int32
    _ = state
    _ = registration
    _ = mode
    return Int32(Base.Libc.ENOSYS)
end

function _backend_close_fd!(state::Poller, fd::Cint)::Int32
    _ = state
    _ = fd
    return Int32(Base.Libc.ENOSYS)
end

function _backend_wake!(state::Poller)::Int32
    _ = state
    return Int32(Base.Libc.ENOSYS)
end

function _backend_poll_once!(state::Poller, delay_ns::Int64)::Int32
    _ = state
    _ = delay_ns
    return Int32(Base.Libc.ENOSYS)
end

end
