"""
Internal file descriptor wrapper used by the poll layer.

This coordinates descriptor lifetime, read/write serialization, and integration
with the shared runtime poller.

Fields:
- `fdlock`: reference and read/write lock state
- `pd`: descriptor-local deadline/readiness state shared with the runtime poller
- `csema`: close semaphore used to wait for non-blocking operations to drain
- `is_blocking`: whether the OS descriptor has been switched back to blocking
"""
mutable struct FD
    fdlock::FDLock
    sysfd::SysFD
    pd::PollState
    csema::Base.Semaphore
    @atomic is_blocking::Bool
    is_stream::Bool
    zero_read_is_eof::Bool
    is_file::Bool
    function FD(
            sysfd::SysFD;
            is_stream::Bool = true,
            zero_read_is_eof::Bool = true,
            is_file::Bool = false,
        )
        return new(
            FDLock(),
            sysfd,
            PollState(),
            _new_binary_semaphore0(),
            false,
            is_stream,
            zero_read_is_eof,
            is_file,
        )
    end
end

# Darwin and several other socket implementations reject very large individual
# read/write buffers. Go uses one GiB rather than the largest signed syscall size
# so successive chunks remain naturally aligned.
const _MAX_RW = 1 << 30

@inline _max_rw_chunk(nbytes::Int)::Int = min(nbytes, _MAX_RW)

# A raw pointer does not identify the Julia object that owns its memory. On
# Windows, copy pointer-only I/O through a bounded, op-rooted buffer so an
# exceptional cancellation/shutdown path can never leave the kernel accessing
# caller memory after the unsafe_read/unsafe_write call has unwound.
const _MAX_IOCP_RAW_BUFFER = 64 * 1024

@inline function _checked_write_advance(total::Int, wrote::Int, requested::Int)::Int
    wrote > requested && throw(ErrorException("invalid return from write: got $wrote from a write of $requested"))
    return total + wrote
end

"""
    _convert_poll_error!(res, is_file)

Map a compact internal poll status code to the public exception surface.

Returns `nothing` when `res` indicates success.

Throws one of `NetClosingError`, `FileClosingError`, `DeadlineExceededError`,
`NotPollableError`, or `ArgumentError` for an invalid status code.
"""
function _convert_poll_error!(res::Int32, is_file::Bool)
    res == _POLL_NO_ERROR && return nothing
    res == _POLL_ERR_CLOSING && throw(_closing_error(is_file))
    res == _POLL_ERR_TIMEOUT && throw(DeadlineExceededError())
    res == _POLL_ERR_NOT_POLLABLE && throw(NotPollableError())
    throw(ArgumentError("invalid poll status"))
end

"""
Map current `PollState` state into a compact poll error code.

Close and deadline state are consulted before and after parking so callers can
distinguish "ready" from "woken because the descriptor was closed or timed
out".
"""
function _check_error(pd::PollState, mode::PollMode.T, refresh_event_err::Bool = true)::Int32
    (@atomic :acquire pd.closing) && return _POLL_ERR_CLOSING
    if _mode_has_read(mode)
        (@atomic :acquire pd.rd_ns) < 0 && return _POLL_ERR_TIMEOUT
    end
    if _mode_has_write(mode)
        (@atomic :acquire pd.wd_ns) < 0 && return _POLL_ERR_TIMEOUT
    end
    if _mode_has_read(mode)
        refresh_event_err && _refresh_event_err!(pd)
        (@atomic :acquire pd.event_err) && return _POLL_ERR_NOT_POLLABLE
    end
    return _POLL_NO_ERROR
end

"""
    _refresh_event_err!(pd)

Synchronize the persistent backend error bit from the live registration into
`pd.event_err`.

Backends set `registration.event_err` when the OS reports an error/hangup event
that should permanently make the descriptor non-pollable. Higher layers cache
that on `PollState` because `PollState` outlives any single readiness wait.
"""
function _refresh_event_err!(pd::PollState)
    (@atomic :acquire pd.pollable) || return nothing
    registration = current_registration(pd)
    registration === nothing && return nothing
    has_event_error = @atomic :acquire registration.event_err
    @atomic :release pd.event_err = has_event_error
    return nothing
end

"""
    _wake_waiters!(pd, mode)

Notify the read and/or write waiters associated with `pd`.

Returns `nothing`.
"""
function _wake_waiters!(pd::PollState, mode::PollMode.T)
    (@atomic :acquire pd.pollable) || return nothing
    registration = current_registration(pd)
    registration === nothing && return nothing
    _notify_registration!(registration, mode, PollWakeReason.CANCELED)
    return nothing
end

"""
    deadline_fire!(pd, mode, rseq, wseq)

Consume one expired poller deadline entry.

The poller thread passes in the sequence numbers captured when the deadline was
scheduled. If they still match the current `PollState`, the deadline is live and
the corresponding read/write deadline slot is flipped to `-1`, which is the
local sentinel for "deadline exceeded". If the sequences no longer match, the
entry is stale and ignored.

Returns `nothing`.
"""
function deadline_fire!(
        pd::PollState,
        mode::PollMode.T,
        rseq::UInt64,
        wseq::UInt64,
    )
    wake_read = false
    wake_write = false
    lock(pd.lock)
    try
        (@atomic :acquire pd.closing) && return nothing
        current_registration(pd) === nothing && return nothing
        if (UInt8(mode) & UInt8(PollMode.READ)) != 0
            if (@atomic :acquire pd.rseq) == rseq && (@atomic :acquire pd.rd_ns) > 0
                @atomic :release pd.rd_ns = Int64(-1)
                wake_read = true
            end
        end
        if (UInt8(mode) & UInt8(PollMode.WRITE)) != 0
            if (@atomic :acquire pd.wseq) == wseq && (@atomic :acquire pd.wd_ns) > 0
                @atomic :release pd.wd_ns = Int64(-1)
                wake_write = true
            end
        end
    finally
        unlock(pd.lock)
    end
    if wake_read && wake_write
        _wake_waiters!(pd, PollMode.READWRITE)
    elseif wake_read
        _wake_waiters!(pd, PollMode.READ)
    elseif wake_write
        _wake_waiters!(pd, PollMode.WRITE)
    end
    return nothing
end

@inline function _monotonic_ns()::Int64
    return Int64(time_ns())
end

"""
Set read/write deadline state on an `FD`.

`deadline_ns == 0` disables deadlines for the selected mode.
`deadline_ns <= time_ns()` triggers immediate timeout.

Callers that derive an absolute deadline from a relative duration must
saturate that addition before calling this function. A negative value is an
already-expired absolute deadline, not an overflow sentinel.

Returns `nothing`.

Throws:
- `NetClosingError` / `FileClosingError` if close has already started
- `NoDeadlineError` if the descriptor is not managed by the poller
"""
function _set_deadline_impl!(fd::FD, deadline_ns::Integer, mode::PollMode.T)
    deadline = Int64(deadline_ns)
    _fdlock_incref!(fd.fdlock) || throw(_closing_error(fd.is_file))
    try
        pd = fd.pd
        (@atomic :acquire pd.pollable) || throw(NoDeadlineError())
        wake_read = false
        wake_write = false
        rd_ns = Int64(0)
        wd_ns = Int64(0)
        rseq = UInt64(0)
        wseq = UInt64(0)
        lock(pd.lock)
        try
            (@atomic :acquire pd.closing) && return nothing
            target = if deadline == 0
                Int64(0)
            elseif deadline <= _monotonic_ns()
                Int64(-1)
            else
                deadline
            end
            read_unchanged = !_mode_has_read(mode) ||
                (@atomic :acquire pd.rd_ns) == target
            write_unchanged = !_mode_has_write(mode) ||
                (@atomic :acquire pd.wd_ns) == target
            # Reapplying an identical deadline does not change observable
            # state. Avoid invalidating timer entries and taking the global
            # timer-heap lock for this common case.
            read_unchanged && write_unchanged && return nothing
            if _mode_has_read(mode)
                # The new sequence invalidates every previously scheduled read
                # deadline entry for this descriptor.
                @atomic pd.rseq += UInt64(1)
                @atomic :release pd.rd_ns = target
                wake_read = target < 0
            end
            if _mode_has_write(mode)
                @atomic pd.wseq += UInt64(1)
                @atomic :release pd.wd_ns = target
                wake_write = target < 0
            end
            rd_ns = @atomic :acquire pd.rd_ns
            wd_ns = @atomic :acquire pd.wd_ns
            rseq = @atomic :acquire pd.rseq
            wseq = @atomic :acquire pd.wseq
        finally
            unlock(pd.lock)
        end
        # Replace this descriptor's heap entries. If another setter published
        # a newer snapshot first, its sequence numbers reject this older one.
        schedule_deadlines!(pd, rd_ns, wd_ns, rseq, wseq)
        if wake_read && wake_write
            _wake_waiters!(pd, PollMode.READWRITE)
        elseif wake_read
            _wake_waiters!(pd, PollMode.READ)
        elseif wake_write
            _wake_waiters!(pd, PollMode.WRITE)
        end
    finally
        _fd_decref!(fd)
    end
    return nothing
end

"""
Register an `FD` with the runtime poller.

Returns `nothing`.

Throws `SystemError` if runtime poller registration fails.
"""
function register!(fd::FD)
    pd = fd.pd
    lock(pd.lock)
    try
        _set_nonblocking!(fd.sysfd)
        registration = register!(fd.sysfd; mode = PollMode.READWRITE, pollstate = pd)
        pd.sysfd = fd.sysfd
        pd.token = registration.token
        @atomic :release pd.pollable = true
        @atomic :release pd.closing = false
        @atomic :release pd.event_err = false
        @atomic :release pd.rd_ns = Int64(0)
        @atomic :release pd.wd_ns = Int64(0)
        @atomic :release pd.rseq = UInt64(1)
        @atomic :release pd.wseq = UInt64(1)
    finally
        unlock(pd.lock)
    end
    return nothing
end

"""
Tear down polling state for a descriptor and deregister from the runtime poller.

Returns `nothing`.
"""
function Base.close(pd::PollState)
    was_pollable = false
    lock(pd.lock)
    try
        was_pollable = @atomic :acquire pd.pollable
        @atomic :release pd.pollable = false
    finally
        unlock(pd.lock)
    end
    was_pollable && _is_valid_fd(pd.sysfd) && deregister!(pd)
    return nothing
end

"""
Mark descriptor as closing and wake all waiters.

This does not itself destroy the OS descriptor; it only forces all future poll
operations to observe closing and all parked waiters to wake up promptly.
"""
function evict!(pd::PollState)
    lock(pd.lock)
    try
        (@atomic :acquire pd.closing) && return nothing
        @atomic :release pd.closing = true
        @atomic pd.rseq += UInt64(1)
        @atomic pd.wseq += UInt64(1)
    finally
        unlock(pd.lock)
    end
    _wake_waiters!(pd, PollMode.READWRITE)
    return nothing
end

"""
Return whether the descriptor is currently managed by the runtime poller.
"""
function pollable(pd::PollState)::Bool
    return @atomic :acquire pd.pollable
end

@inline function _poll_registration(pd::PollState)::Registration
    registration = current_registration(pd)
    registration === nothing && throw(SystemError("iopoll wait", Int(Base.Libc.EBADF)))
    return registration
end

"""
Validate read path state before issuing a read syscall.

Set `refresh_event_err=false` on hot nonblocking read loops that will either
observe OS read errors directly or refresh backend event state before parking.

Returns `nothing`.

Throws the same exceptions as `_convert_poll_error!` if close, timeout, or
cached backend error state is already visible.
"""
function prepareread(pd::PollState, is_file::Bool = false, refresh_event_err::Bool = true)
    _convert_poll_error!(_check_error(pd, PollMode.READ, refresh_event_err), is_file)
    return nothing
end

"""
Validate write path state before issuing a write syscall.

Returns `nothing`.
"""
function preparewrite(pd::PollState, is_file::Bool = false)
    _convert_poll_error!(_check_error(pd, PollMode.WRITE), is_file)
    return nothing
end

"""
Block until read readiness, retrying internally if a canceled wake becomes
stale before the waiter task resumes.

Returns `nothing`.

Throws:
- `ArgumentError` if the descriptor is not pollable
- `NetClosingError` / `FileClosingError` if the descriptor closes while waiting
- `DeadlineExceededError` if the read deadline expires
- `NotPollableError` if the backend reports a permanent readiness error
"""
function waitread(pd::PollState, is_file::Bool = false)
    while true
        _convert_poll_error!(_check_error(pd, PollMode.READ), is_file)
        pollable(pd) || throw(ArgumentError("waiting for unsupported file type"))
        registration = _poll_registration(pd)
        arm_waiter!(registration, PollMode.READ)
        reason = pollwait!(registration.read_waiter)
        reason == PollWakeReason.READY && return nothing
        err = _check_error(pd, PollMode.READ)
        err == _POLL_NO_ERROR && continue
        _convert_poll_error!(err, is_file)
    end
end

"""
Block until write readiness, retrying internally if a canceled wake becomes
stale before the waiter task resumes.

Returns `nothing`.
"""
function waitwrite(pd::PollState, is_file::Bool = false)
    while true
        _convert_poll_error!(_check_error(pd, PollMode.WRITE), is_file)
        pollable(pd) || throw(ArgumentError("waiting for unsupported file type"))
        registration = _poll_registration(pd)
        arm_waiter!(registration, PollMode.WRITE)
        reason = pollwait!(registration.write_waiter)
        reason == PollWakeReason.READY && return nothing
        err = _check_error(pd, PollMode.WRITE)
        err == _POLL_NO_ERROR && continue
        _convert_poll_error!(err, is_file)
    end
end

"""
Wait for readiness in a cancellation context (used by close/deadline wake paths).

Returns `nothing`.

Unlike `waitread`/`waitwrite`, this helper intentionally does not translate
the wakeup into exceptions; callers use it when they need a best-effort park
that can be interrupted by close/cancel machinery.
"""
function waitcancelled(pd::PollState, mode::PollMode.T)
    pollable(pd) || return nothing
    registration = current_registration(pd)
    registration === nothing && return nothing
    if mode == PollMode.WRITE
        arm_waiter!(registration, PollMode.WRITE)
        pollwait!(registration.write_waiter)
        return nothing
    end
    arm_waiter!(registration, PollMode.READ)
    pollwait!(registration.read_waiter)
    return nothing
end

"""
Wait for an in-flight Windows overlapped operation to complete.

Unlike generic readiness waits, overlapped operations are already submitted
before this helper runs. A stale canceled wake from an earlier deadline update
must therefore be ignored until the current poll state reports a real error or
the actual completion notification arrives.
"""
function _wait_iocp_completion!(registration::Registration, pd::PollState, mode::PollMode.T, is_file::Bool = false)
    waiter = mode == PollMode.WRITE ? registration.write_waiter : registration.read_waiter
    while true
        reason = pollwait!(waiter)
        err = _check_error(pd, mode)
        # READY dominates a latched CANCELED token in PollWaiter. Honor a
        # concurrently published deadline/close error before consulting the
        # operation fence, otherwise that only error wake can be consumed as
        # stale readiness and the task may park forever.
        err == _POLL_NO_ERROR || _convert_poll_error!(err, is_file)
        if reason == PollWakeReason.READY
            _iocp_mode_active(registration, mode) && continue
            return nothing
        end
        continue
    end
end

"""
Retire a deadline/close-interrupted Windows overlapped operation.

After `CancelIoEx` the operation remains in flight until its completion packet
is consumed. Mirroring Go's `fd_windows.go` `execIO`, this waits while the
runtime is available, looping until finish reports anything other than
`EAGAIN`. If global shutdown has already made lookup unavailable, the op-rooted
buffer and OVERLAPPED remain owned by the backend until its synchronous drain.

Wake reasons are ignored on purpose: a concurrent close's `evict!` fires
CANCELED wakes at every waiter before the completion is delivered, and the
drain must keep waiting through those. The caller holds the fd read/write lock,
so `_destroy!` (and therefore `deregister!`) cannot tear down the registration
until the drain returns.

Every READ/WRITE operation independently roots its submitted buffer. For
pointer-only APIs that buffer is a bounded copy, so an unavailable runtime may
return `EBADF` here while global shutdown finishes draining without exposing
caller-owned memory to the kernel.

Returns the operation's final `(bytes, errno)`. `errno == 0` means it completed
successfully before the cancel took effect; see `_completed_before_cancel`.
"""
function _drain_canceled_iocp_op!(registration::Registration, mode::PollMode.T)::Tuple{UInt32, Int32}
    canceled = _iocp_cancel_mode!(registration, mode)
    waiter = mode == PollMode.WRITE ? registration.write_waiter : registration.read_waiter
    while true
        canceled && pollwait!(waiter)
        bytes, errno = mode == PollMode.WRITE ? _iocp_finish_write!(registration) : _iocp_finish_read!(registration)
        errno == Int32(Base.Libc.EAGAIN) || return bytes, errno
        # The completion packet has not been consumed yet. Keep waiting through
        # stale deadline/close wakes until the poller dispatches it.
        canceled = true
    end
end

# A deadline or close can interrupt the wait just as the operation completes.
# A successful completion already moved its bytes (or accepted or connected
# its socket), so callers return it instead of the interruption, as Go's
# `execIO` does. Other interruptions, such as `InterruptException`, propagate.
@inline function _completed_before_cancel(errno::Int32, err)::Bool
    errno == Int32(0) || return false
    return err isa DeadlineExceededError || err isa NetClosingError || err isa FileClosingError
end

"""
Set both read and write deadlines for `fd`.

`deadline_ns` is interpreted as an absolute `time_ns()`-style monotonic
timestamp. Use `0` to clear both deadlines.
"""
function set_deadline!(fd::FD, deadline_ns::Integer)
    _set_deadline_impl!(fd, deadline_ns, PollMode.READWRITE)
    return nothing
end

"""
Set the read deadline for `fd`.
"""
function set_read_deadline!(fd::FD, deadline_ns::Integer)
    _set_deadline_impl!(fd, deadline_ns, PollMode.READ)
    return nothing
end

"""
Set the write deadline for `fd`.
"""
function set_write_deadline!(fd::FD, deadline_ns::Integer)
    _set_deadline_impl!(fd, deadline_ns, PollMode.WRITE)
    return nothing
end

function _set_nonblocking!(fd::SysFD)
    SocketOps.set_nonblocking!(fd, true)
    return nothing
end

function _fd_incref!(fd::FD)
    _fdlock_incref!(fd.fdlock) || throw(_closing_error(fd.is_file))
    return nothing
end

function _fd_decref!(fd::FD)
    _fdlock_decref!(fd.fdlock) || return nothing
    _destroy!(fd)
    return nothing
end

"""
    _with_fd_ref(f, fd)

Run a non-I/O descriptor control operation while holding a shared lifetime
reference. The callback receives the raw descriptor only after the reference is
acquired, so concurrent close cannot destroy and recycle that descriptor until
the callback returns.
"""
function _with_fd_ref(f::F, fd::FD) where {F}
    _fd_incref!(fd)
    try
        return f(fd.sysfd)
    finally
        _fd_decref!(fd)
    end
end

"""
    shutdown_socket!(fd, how)

Shut down directions on a socket while preventing concurrent descriptor
destruction and reuse.
"""
function shutdown_socket!(fd::FD, how::Integer)
    _with_fd_ref(fd) do sysfd
        SocketOps.shutdown_socket(sysfd, how)
    end
    return nothing
end

"""
    set_sockopt_int!(fd, level, optname, value)

Set an integer socket option while preventing concurrent descriptor destruction
and reuse.
"""
function set_sockopt_int!(
        fd::FD,
        level::Cint,
        optname::Cint,
        value::Integer,
    )
    _with_fd_ref(fd) do sysfd
        SocketOps.set_sockopt_int(sysfd, level, optname, value)
    end
    return nothing
end

"""
    set_sockopt_bytes!(fd, level, optname, ref)

Set a socket option wider than a `Cint` (e.g. `SO_LINGER`) from `ref` while
preventing concurrent descriptor destruction and reuse.
"""
function set_sockopt_bytes!(
        fd::FD,
        level::Cint,
        optname::Cint,
        ref::Base.RefValue{T},
    ) where {T}
    _with_fd_ref(fd) do sysfd
        GC.@preserve ref begin
            SocketOps.set_sockopt_bytes(
                sysfd,
                level,
                optname,
                Ptr{Cvoid}(Base.unsafe_convert(Ptr{T}, ref)),
                sizeof(T),
            )
        end
    end
    return nothing
end

function _fd_read_lock!(fd::FD)
    _fdlock_rwlock!(fd.fdlock, true, true) || throw(_closing_error(fd.is_file))
    return nothing
end

function _fd_read_unlock!(fd::FD)
    _fdlock_rwunlock!(fd.fdlock, true) || return nothing
    _destroy!(fd)
    return nothing
end

function _fd_write_lock!(fd::FD)
    _fdlock_rwlock!(fd.fdlock, false, true) || throw(_closing_error(fd.is_file))
    return nothing
end

function _fd_write_unlock!(fd::FD)
    _fdlock_rwunlock!(fd.fdlock, false) || return nothing
    _destroy!(fd)
    return nothing
end

function _destroy!(fd::FD)
    close(fd.pd)
    if _is_valid_fd(fd.sysfd)
        SocketOps.close_socket_nothrow(fd.sysfd)
        fd.sysfd = INVALID_FD
    end
    Base.release(fd.csema)
    return nothing
end

"""
Close the descriptor and wait for outstanding non-blocking operations to drain.

Returns `nothing`.

Throws `NetClosingError` or `FileClosingError` if close had already started.
"""
function Base.close(fd::FD)
    _fdlock_incref_and_close!(fd.fdlock) || throw(_closing_error(fd.is_file))
    evict!(fd.pd)
    _fd_decref!(fd)
    if !(@atomic :acquire fd.is_blocking)
        Base.acquire(fd.csema)
    end
    return nothing
end

"""
Switch an `FD` into blocking mode via `ioctl(FIONBIO, 0)`.

Returns `nothing`.
"""
function set_blocking!(fd::FD)
    _fd_incref!(fd)
    try
        @atomic :release fd.is_blocking = true
        SocketOps.set_nonblocking!(fd.sysfd, false)
    finally
        _fd_decref!(fd)
    end
    return nothing
end

"""
Submit a Windows `ConnectEx` operation and wait for completion through IOCP.

The fd must already be initialized as pollable and have any required local bind
applied before calling this helper.
"""
function connect!(fd::FD, addrbuf::Vector{UInt8}, addrlen::Int32)
    _fd_write_lock!(fd)
    try
        preparewrite(fd.pd, fd.is_file)
        registration = _poll_registration(fd.pd)
        while true
            errno = _iocp_submit_connect!(registration, addrbuf, addrlen)
            errno == Int32(0) && break
            if errno == Int32(Base.Libc.EALREADY)
                waitwrite(fd.pd, fd.is_file)
                continue
            end
            throw(SystemError("connectex", Int(errno)))
        end
        errno = try
            _wait_iocp_completion!(registration, fd.pd, PollMode.WRITE, fd.is_file)
            _iocp_finish_connect!(registration)
        catch err
            _, drained_errno = _drain_canceled_iocp_op!(registration, PollMode.WRITE)
            _completed_before_cancel(drained_errno, err) || rethrow(err)
            drained_errno
        end
        errno == Int32(0) || throw(SystemError("connectex", Int(errno)))
        SocketOps.update_connect_context!(fd.sysfd)
    finally
        _fd_write_unlock!(fd)
    end
    return nothing
end

"""
Accept one non-blocking child fd from `fd`.

This mirrors Go `internal/poll` accept semantics: read-lock + prepare + retry
on `EINTR`/`ECONNABORTED`, wait on `EAGAIN`.
"""
function accept!(fd::FD, family::Cint, sotype::Cint)::Tuple{SysFD, SocketOps.AcceptPeer}
    _fd_read_lock!(fd)
    try
        prepareread(fd.pd, fd.is_file)
        while true
            @static if Sys.iswindows()
                registration = _poll_registration(fd.pd)
                child_sysfd = SocketOps.open_socket(family, sotype)
                addrbuf = Vector{UInt8}(undef, Int(2 * SocketOps._ACCEPT_ADDRBUF_LEN))
                errno = _iocp_submit_accept!(registration, child_sysfd, addrbuf)
                if errno != Int32(0)
                    SocketOps.close_socket_nothrow(child_sysfd)
                    if errno == Int32(Base.Libc.EALREADY)
                        waitread(fd.pd, fd.is_file)
                        continue
                    end
                    throw(SystemError("acceptex", Int(errno)))
                end
                accepted_sysfd, accepted_addrbuf, errno = try
                    _wait_iocp_completion!(registration, fd.pd, PollMode.READ, fd.is_file)
                    _iocp_finish_accept!(registration)
                catch err
                    _, drained_errno = _drain_canceled_iocp_op!(registration, PollMode.READ)
                    if !_completed_before_cancel(drained_errno, err)
                        SocketOps.close_socket_nothrow(child_sysfd)
                        rethrow(err)
                    end
                    child_sysfd, addrbuf, drained_errno
                end
                if errno == Int32(0)
                    peer_addr = SocketOps.finish_accept_ex!(fd.sysfd, accepted_sysfd, accepted_addrbuf)
                    return accepted_sysfd, peer_addr
                end
                SocketOps.close_socket_nothrow(accepted_sysfd)
                if errno == Int32(Base.Libc.ECONNRESET) || _is_accept_retry_errno(errno)
                    continue
                end
                throw(SystemError("acceptex", Int(errno)))
            end
            child_sysfd, peer_addr, errno = SocketOps.try_accept_socket(fd.sysfd)
            if _is_valid_fd(child_sysfd)
                return child_sysfd, peer_addr
            end
            if errno == Int32(Base.Libc.EAGAIN) && pollable(fd.pd)
                waitread(fd.pd, fd.is_file)
                continue
            end
            _is_accept_retry_errno(errno) && continue
            throw(SystemError("accept", Int(errno)))
        end
    finally
        _fd_read_unlock!(fd)
    end
    return nothing
end

"""
Read up to `length(p)` bytes into `p` and return the number of bytes read.

Important behavior notes:
- the return value may be smaller than `length(p)` whenever fewer bytes are
  currently available than the caller requested; this is normal for stream
  sockets and does not imply EOF
- once at least one byte has been read, the call returns immediately instead of
  waiting to fill the rest of `p`
- stream reads submit at most one GiB to an individual OS operation
- if no bytes are currently available and the descriptor is pollable, the call
  waits for read readiness and then retries
- a zero-length `p` returns `0` immediately without touching the descriptor

Throws `EOFError` when the peer cleanly closes a stream whose
`zero_read_is_eof` flag is set, `DeadlineExceededError` when the read deadline
expires while waiting, and `SystemError` for OS-level read failures.

`p` may be a `Vector{UInt8}` or any other mutable contiguous byte view accepted
by `pointer`, such as `@view bytes[2:5]`.
"""
function read!(fd::FD, p::MutableByteBuffer)::Int
    GC.@preserve p begin
        return _read_ptr_some!(fd, pointer(p), length(p), p)
    end
end

# `root` (when given) is the object backing `p`; on Windows it is rooted in the
# overlapped op so the kernel-owned WSARecv buffer stays reachable for the op's
# full lifetime. Pointer-only callers are copied through an op-rooted bounce
# buffer because a pointer alone cannot keep its Julia owner alive.
function _read_ptr_some!(fd::FD, p::Ptr{UInt8}, nbytes::Int, root=nothing)::Int
    _fd_read_lock!(fd)
    try
        nbytes == 0 && return 0
        @static if Sys.iswindows()
            prepareread(fd.pd, fd.is_file)
            registration = _poll_registration(fd.pd)
            raw_pointer = root === nothing
            n = raw_pointer ?
                UInt32(min(_max_rw_chunk(nbytes), _MAX_IOCP_RAW_BUFFER)) :
                UInt32(_max_rw_chunk(nbytes))
            io_root = raw_pointer ? Vector{UInt8}(undef, Int(n)) : root
            io_ptr = raw_pointer ? pointer(io_root::Vector{UInt8}) : p
            return GC.@preserve io_root begin
                while true
                    errno = _iocp_submit_read!(registration, io_ptr, n, io_root)
                    errno == Int32(0) && break
                    if errno == Int32(Base.Libc.EALREADY)
                        waitread(fd.pd, fd.is_file)
                        continue
                    end
                    throw(SystemError("read", Int(errno)))
                end
                bytes, result = try
                    _wait_iocp_completion!(registration, fd.pd, PollMode.READ, fd.is_file)
                    _iocp_finish_read!(registration)
                catch err
                    drained = _drain_canceled_iocp_op!(registration, PollMode.READ)
                    _completed_before_cancel(drained[2], err) || rethrow(err)
                    drained
                end
                result == Int32(0) || throw(SystemError("read", Int(result)))
                if bytes == UInt32(0) && fd.zero_read_is_eof
                    throw(EOFError())
                end
                raw_pointer && unsafe_copyto!(p, io_ptr, Int(bytes))
                return Int(bytes)
            end
        end
        # Avoid taking the global poller lock before every successful read.
        # If the read would block, `waitread` refreshes backend event state
        # before parking.
        prepareread(fd.pd, fd.is_file, false)
        read_size = fd.is_stream ? _max_rw_chunk(nbytes) : nbytes
        while true
            n = SocketOps.read_once!(fd.sysfd, p, Csize_t(read_size))
            if n >= 0
                if n == 0 && fd.zero_read_is_eof
                    throw(EOFError())
                end
                return Int(n)
            end
            errno = SocketOps.last_error()
            if errno == Int32(Base.Libc.EAGAIN) && pollable(fd.pd)
                waitread(fd.pd, fd.is_file)
                continue
            end
            throw(SystemError("read", Int(errno)))
        end
    finally
        _fd_read_unlock!(fd)
    end
    return nothing
end

"""
Write all bytes from `p` and return the number of bytes written.

Unlike `read!`, a successful return means the full buffer was written. In
non-blocking mode this loops on `EAGAIN` by waiting for write readiness and
then resuming from the first unwritten byte. Each stream syscall is capped at
one GiB; larger buffers are written in successive chunks.
"""
function write!(fd::FD, p::AbstractVector{UInt8})::Int
    data = if p isa StridedVector{UInt8} && stride(p, 1) == 1
        p
    else
        Vector{UInt8}(p)
    end
    GC.@preserve data begin
        return _write_ptr!(fd, pointer(data), length(data), data)
    end
end

"""
Write exactly `nbytes` from a contiguous byte buffer and return the byte count.

This follows the same blocking/retry behavior as `write!(fd, ::Vector{UInt8})`
and only returns successfully once all requested bytes have been accepted.
"""
function write!(fd::FD, p::ByteMemory, nbytes::Integer)::Int
    n = Int(nbytes)
    n < 0 && throw(ArgumentError("nbytes must be >= 0"))
    n <= length(p) || throw(ArgumentError("nbytes exceeds buffer length"))
    GC.@preserve p begin
        return _write_ptr!(fd, pointer(p), n, p)
    end
end

# See `_read_ptr_some!`: `root`, when supplied, keeps the WSASend source buffer
# reachable for the overlapped op's full lifetime on Windows. Pointer-only
# callers use the same bounded bounce-buffer fallback.
function _write_ptr!(fd::FD, p::Ptr{UInt8}, nbytes::Int, root=nothing)::Int
    _fd_write_lock!(fd)
    nn = 0
    try
        @static if Sys.iswindows()
            raw_pointer = root === nothing
            bounce = raw_pointer ?
                Vector{UInt8}(undef, min(nbytes, _MAX_IOCP_RAW_BUFFER)) :
                nothing
            while nn < nbytes
                preparewrite(fd.pd, fd.is_file)
                registration = _poll_registration(fd.pd)
                chunk_int = raw_pointer ?
                    min(nbytes - nn, _MAX_IOCP_RAW_BUFFER) :
                    _max_rw_chunk(nbytes - nn)
                chunk = UInt32(chunk_int)
                io_root = raw_pointer ? bounce::Vector{UInt8} : root
                io_ptr = p + nn
                if raw_pointer
                    GC.@preserve io_root unsafe_copyto!(pointer(io_root), io_ptr, chunk_int)
                    io_ptr = pointer(io_root)
                end
                bytes = UInt32(0)
                result = Int32(0)
                GC.@preserve io_root begin
                    while true
                        errno = _iocp_submit_write!(registration, io_ptr, chunk, io_root)
                        errno == Int32(0) && break
                        if errno == Int32(Base.Libc.EALREADY)
                            waitwrite(fd.pd, fd.is_file)
                            continue
                        end
                        throw(SystemError("write", Int(errno)))
                    end
                    bytes, result = try
                        _wait_iocp_completion!(registration, fd.pd, PollMode.WRITE, fd.is_file)
                        _iocp_finish_write!(registration)
                    catch err
                        drained = _drain_canceled_iocp_op!(registration, PollMode.WRITE)
                        _completed_before_cancel(drained[2], err) || rethrow(err)
                        drained
                    end
                end
                result == Int32(0) || throw(SystemError("write", Int(result)))
                bytes == UInt32(0) && throw(EOFError())
                nn = _checked_write_advance(nn, Int(bytes), Int(chunk))
            end
            return nn
        end
        preparewrite(fd.pd, fd.is_file)
        while true
            nn == nbytes && return nn
            remaining = nbytes - nn
            chunk = fd.is_stream ? _max_rw_chunk(remaining) : remaining
            n = SocketOps.write_once!(fd.sysfd, p + nn, Csize_t(chunk))
            if n > 0
                nn = _checked_write_advance(nn, Int(n), chunk)
                continue
            end
            n == 0 && throw(EOFError())
            errno = SocketOps.last_error()
            if errno == Int32(Base.Libc.EAGAIN) && pollable(fd.pd)
                waitwrite(fd.pd, fd.is_file)
                continue
            end
            throw(SystemError("write", Int(errno)))
        end
    finally
        _fd_write_unlock!(fd)
    end
end

############
# Datagram (UDP) I/O
############

# Max UDP payload is 65,507 bytes, so a 64 KiB scratch always holds a whole
# datagram. The Windows receive path relies on this to detect truncation by
# size comparison instead of WSAEMSGSIZE handling.
const _UDP_MAX_DATAGRAM = 64 * 1024

const _DatagramDest = Union{
    Nothing,
    Base.RefValue{SocketOps.SockAddrIn},
    Base.RefValue{SocketOps.SockAddrIn6},
}

"""
    sendto_ptr!(fd, p, nbytes, root, dest, destlen) -> Int

Send one datagram of `nbytes` starting at `p`. `dest === nothing` sends on the
socket's connected peer; otherwise `dest` is a `Ref` to a platform sockaddr of
`destlen` bytes. Unlike the stream write path there is no partial-write loop:
the kernel transmits a datagram whole or not at all, and a zero-byte send is a
valid empty datagram rather than EOF.

`root`, when supplied, keeps the WSASend/WSASendTo source buffer reachable for
the overlapped op's full lifetime on Windows; pointer-only callers fall back to
a private copy.
"""
function sendto_ptr!(
        fd::FD,
        p::Ptr{UInt8},
        nbytes::Int,
        root,
        dest::_DatagramDest,
        destlen::Int,
    )::Int
    nbytes <= _UDP_MAX_DATAGRAM || throw(ArgumentError("datagram payload exceeds 64 KiB"))
    _fd_write_lock!(fd)
    try
        @static if Sys.iswindows()
            preparewrite(fd.pd, fd.is_file)
            registration = _poll_registration(fd.pd)
            raw_pointer = root === nothing
            io_root = raw_pointer ? Vector{UInt8}(undef, nbytes) : root
            io_ptr = p
            if raw_pointer
                GC.@preserve io_root unsafe_copyto!(pointer(io_root::Vector{UInt8}), p, nbytes)
                io_ptr = pointer(io_root::Vector{UInt8})
            end
            bytes = UInt32(0)
            result = Int32(0)
            GC.@preserve io_root begin
                if dest === nothing
                    while true
                        errno = _iocp_submit_write!(registration, io_ptr, UInt32(nbytes), io_root)
                        errno == Int32(0) && break
                        if errno == Int32(Base.Libc.EALREADY)
                            waitwrite(fd.pd, fd.is_file)
                            continue
                        end
                        throw(SystemError("send", Int(errno)))
                    end
                else
                    addrbytes = Vector{UInt8}(undef, destlen)
                    GC.@preserve dest unsafe_copyto!(
                        pointer(addrbytes),
                        Ptr{UInt8}(Base.unsafe_convert(Ptr{Cvoid}, dest)),
                        destlen,
                    )
                    request = IocpSendToRequest(addrbytes)
                    while true
                        errno = _iocp_submit_sendto!(registration, io_ptr, UInt32(nbytes), io_root, request)
                        errno == Int32(0) && break
                        if errno == Int32(Base.Libc.EALREADY)
                            waitwrite(fd.pd, fd.is_file)
                            continue
                        end
                        throw(SystemError("sendto", Int(errno)))
                    end
                end
                bytes, result = try
                    _wait_iocp_completion!(registration, fd.pd, PollMode.WRITE, fd.is_file)
                    _iocp_finish_write!(registration)
                catch err
                    drained = _drain_canceled_iocp_op!(registration, PollMode.WRITE)
                    _completed_before_cancel(drained[2], err) || rethrow(err)
                    drained
                end
            end
            result == Int32(0) || throw(SystemError(dest === nothing ? "send" : "sendto", Int(result)))
            return Int(bytes)
        end
        preparewrite(fd.pd, fd.is_file)
        while true
            n = if dest === nothing
                SocketOps.send_to!(fd.sysfd, p, Csize_t(nbytes))
            else
                GC.@preserve dest SocketOps.send_to!(
                    fd.sysfd,
                    p,
                    Csize_t(nbytes),
                    Cint(0),
                    Base.unsafe_convert(Ptr{Cvoid}, dest),
                    SocketOps.SockLen(destlen),
                )
            end
            n >= 0 && return Int(n)
            errno = SocketOps.last_error()
            if errno == Int32(Base.Libc.EAGAIN) && pollable(fd.pd)
                waitwrite(fd.pd, fd.is_file)
                continue
            end
            throw(SystemError(dest === nothing ? "send" : "sendto", Int(errno)))
        end
    finally
        _fd_write_unlock!(fd)
    end
end

# UDP segmentation and receive offload (UDP_SEGMENT, UDP_GRO) are Linux's.
const _UDP_OFFLOAD = Sys.islinux()

# Control messages: `struct cmsghdr { size_t cmsg_len; int cmsg_level; int
# cmsg_type; }` followed by the data, each aligned to a size_t, as glibc's
# CMSG_ALIGN, CMSG_LEN and CMSG_SPACE compute them.
@inline _cmsg_align(n::Int)::Int = (n + sizeof(Csize_t) - 1) & ~(sizeof(Csize_t) - 1)
const _CMSG_HDR = _cmsg_align(sizeof(Csize_t) + 2 * sizeof(Cint))
@inline _cmsg_len(n::Int)::Int = _CMSG_HDR + n
@inline _cmsg_space(n::Int)::Int = _CMSG_HDR + _cmsg_align(n)

# The segment size in a UDP_GRO control message among `controllen` bytes of
# control data at `control`, or 0 when there is none. The kernel sends it as
# an int; a 2-byte one is accepted too.
function _gro_segment_size(control::Ptr{UInt8}, controllen::Int)::Int
    off = 0
    while off + _CMSG_HDR <= controllen
        len = Int(unsafe_load(Ptr{Csize_t}(control + off)))
        len < _CMSG_HDR && return 0
        level = unsafe_load(Ptr{Cint}(control + off + sizeof(Csize_t)))
        type = unsafe_load(Ptr{Cint}(control + off + sizeof(Csize_t) + sizeof(Cint)))
        if level == SocketOps.SOL_UDP && type == SocketOps.UDP_GRO
            data = control + off + _CMSG_HDR
            len >= _cmsg_len(sizeof(Cint)) && return Int(unsafe_load(Ptr{Cint}(data)))
            len >= _cmsg_len(sizeof(UInt16)) && return Int(unsafe_load(Ptr{UInt16}(data)))
            return 0
        end
        off += _cmsg_align(len)
    end
    return 0
end

"""
    recvmsg_segments_ptr!(fd, p, nbytes, root, wait) -> (nread, peer, segment_size, truncated)

Receive into `p` as [`recvfrom_ptr!`](@ref) does, and on Linux also report
the size of the datagrams the kernel coalesced into this buffer (UDP generic
receive offload), or 0 when it holds one datagram. With `wait = false` it
returns `nread = -1` instead of waiting, as [`try_recvfrom_ptr!`](@ref).
"""
@inline function recvmsg_segments_ptr!(
        fd::FD,
        p::Ptr{UInt8},
        nbytes::Int,
        root,
        wait::Bool,
    )::Tuple{Int, SocketOps.AcceptPeer, Int, Bool}
    @static if !_UDP_OFFLOAD
        n, peer, truncated = wait ? recvfrom_ptr!(fd, p, nbytes, root) : try_recvfrom_ptr!(fd, p, nbytes, root)
        return n, peer, 0, truncated
    else
        _fd_read_lock!(fd)
        try
            wait && prepareread(fd.pd, fd.is_file, false)
            namebuf = Ref{NTuple{128, UInt8}}()
            control = Ref{NTuple{8, UInt64}}()
            iov = Ref(SocketOps.IOVec(Ptr{Cvoid}(p), Csize_t(nbytes)))
            GC.@preserve namebuf control iov root begin
                name_ptr = Base.unsafe_convert(Ptr{Cvoid}, namebuf)
                control_ptr = Base.unsafe_convert(Ptr{Cvoid}, control)
                iov_ptr = Base.unsafe_convert(Ptr{SocketOps.IOVec}, iov)
                while true
                    msg = Ref(SocketOps.MsgHdr(name_ptr, SocketOps.SockLen(128), iov_ptr, Csize_t(1), control_ptr, Csize_t(64), Cint(0)))
                    n = SocketOps.recv_msg!(fd.sysfd, msg)
                    if n >= 0
                        hdr = msg[]
                        peer = SocketOps.decode_sockaddr(Ptr{UInt8}(name_ptr), Int(hdr.msg_namelen))
                        truncated = (hdr.msg_flags & SocketOps.MSG_TRUNC) != Cint(0)
                        segment = _gro_segment_size(Ptr{UInt8}(control_ptr), Int(hdr.msg_controllen))
                        return Int(n), peer, segment, truncated
                    end
                    errno = SocketOps.last_error()
                    if errno == Int32(Base.Libc.EAGAIN) || errno == Int32(Base.Libc.EINTR)
                        wait || return -1, nothing, 0, false
                        if pollable(fd.pd)
                            waitread(fd.pd, fd.is_file)
                            continue
                        end
                    end
                    throw(SystemError("recvmsg", Int(errno)))
                end
            end
        finally
            _fd_read_unlock!(fd)
        end
    end
end

"""
    sendmsg_segments_ptr!(fd, p, nbytes, root, dest, destlen, segment_size) -> Int

Linux only: send `nbytes` from `p` as datagrams of `segment_size` bytes, the
last perhaps shorter, with one `sendmsg` through UDP generic segmentation
offload (a UDP_SEGMENT control message). `dest` is as for
[`sendto_ptr!`](@ref). Throws `SystemError` when the kernel or the device
cannot segment the buffer, in which case nothing was sent.
"""
function sendmsg_segments_ptr!(
        fd::FD,
        p::Ptr{UInt8},
        nbytes::Int,
        root,
        dest::_DatagramDest,
        destlen::Int,
        segment_size::Int,
    )::Int
    @static if !_UDP_OFFLOAD
        throw(SystemError("sendmsg", Int(Base.Libc.ENOSYS)))
    else
        _fd_write_lock!(fd)
        try
            preparewrite(fd.pd, fd.is_file)
            # One control message: the uint16 segment size.
            control = Ref(ntuple(_ -> UInt64(0), Val(4)))
            control_ptr = Ptr{UInt8}(Base.unsafe_convert(Ptr{Cvoid}, control))
            GC.@preserve control begin
                unsafe_store!(Ptr{Csize_t}(control_ptr), Csize_t(_cmsg_len(sizeof(UInt16))))
                unsafe_store!(Ptr{Cint}(control_ptr + sizeof(Csize_t)), SocketOps.SOL_UDP)
                unsafe_store!(Ptr{Cint}(control_ptr + sizeof(Csize_t) + sizeof(Cint)), SocketOps.UDP_SEGMENT)
                unsafe_store!(Ptr{UInt16}(control_ptr + _CMSG_HDR), UInt16(segment_size))
            end
            iov = Ref(SocketOps.IOVec(Ptr{Cvoid}(p), Csize_t(nbytes)))
            GC.@preserve control iov root dest begin
                name_ptr = dest === nothing ? C_NULL : Base.unsafe_convert(Ptr{Cvoid}, dest)
                msg = Ref(SocketOps.MsgHdr(
                    name_ptr,
                    SocketOps.SockLen(dest === nothing ? 0 : destlen),
                    Base.unsafe_convert(Ptr{SocketOps.IOVec}, iov),
                    Csize_t(1),
                    Ptr{Cvoid}(control_ptr),
                    Csize_t(_cmsg_space(sizeof(UInt16))),
                    Cint(0),
                ))
                while true
                    n = SocketOps.send_msg!(fd.sysfd, msg)
                    n >= 0 && return Int(n)
                    errno = SocketOps.last_error()
                    if errno == Int32(Base.Libc.EAGAIN) && pollable(fd.pd)
                        waitwrite(fd.pd, fd.is_file)
                        continue
                    end
                    throw(SystemError("sendmsg", Int(errno)))
                end
            end
        finally
            _fd_write_unlock!(fd)
        end
    end
end

"""
    recvfrom_ptr!(fd, p, nbytes, root) -> (nread, peer, truncated)

Receive one datagram into `p`, returning the number of bytes delivered to the
caller, the peer address (`nothing` when the kernel reports none), and whether
the datagram was longer than `nbytes` and therefore truncated. A zero-byte
return is a valid empty datagram, never EOF.

On POSIX platforms this is a `recvmsg` loop so truncation can be read from
`MSG_TRUNC`; on Windows the datagram lands in a whole-datagram scratch first
and truncation is detected by size comparison. `root`, when supplied, keeps
the destination reachable while a blocking wait is parked.
"""
function recvfrom_ptr!(
        fd::FD,
        p::Ptr{UInt8},
        nbytes::Int,
        root,
    )::Tuple{Int, SocketOps.AcceptPeer, Bool}
    _fd_read_lock!(fd)
    try
        @static if Sys.iswindows()
            prepareread(fd.pd, fd.is_file, false)
            registration = _poll_registration(fd.pd)
            bounce = Vector{UInt8}(undef, _UDP_MAX_DATAGRAM)
            request = IocpRecvFromRequest(Vector{UInt8}(undef, 128), Ref(Cint(128)))
            bytes = UInt32(0)
            result = Int32(0)
            GC.@preserve bounce begin
                while true
                    errno = _iocp_submit_recvfrom!(
                        registration,
                        pointer(bounce),
                        UInt32(length(bounce)),
                        bounce,
                        request,
                    )
                    errno == Int32(0) && break
                    if errno == Int32(Base.Libc.EALREADY)
                        waitread(fd.pd, fd.is_file)
                        continue
                    end
                    throw(SystemError("recvfrom", Int(errno)))
                end
                bytes, result = try
                    _wait_iocp_completion!(registration, fd.pd, PollMode.READ, fd.is_file)
                    _iocp_finish_read!(registration)
                catch err
                    drained = _drain_canceled_iocp_op!(registration, PollMode.READ)
                    _completed_before_cancel(drained[2], err) || rethrow(err)
                    drained
                end
            end
            result == Int32(0) || throw(SystemError("recvfrom", Int(result)))
            n = Int(bytes)
            ncopy = min(n, nbytes)
            if ncopy > 0
                GC.@preserve bounce unsafe_copyto!(p, pointer(bounce), ncopy)
            end
            addrbuf = request.addrbuf
            peer = GC.@preserve addrbuf SocketOps.decode_sockaddr(
                pointer(addrbuf),
                Int(request.addrlen[]),
            )
            return ncopy, peer, n > nbytes
        end
        prepareread(fd.pd, fd.is_file, false)
        namebuf = Ref{NTuple{128, UInt8}}()
        iov = Ref(SocketOps.IOVec(Ptr{Cvoid}(p), Csize_t(nbytes)))
        GC.@preserve namebuf iov root begin
            name_ptr = Base.unsafe_convert(Ptr{Cvoid}, namebuf)
            iov_ptr = Base.unsafe_convert(Ptr{SocketOps.IOVec}, iov)
            while true
                msg = Ref(SocketOps.MsgHdr(name_ptr, SocketOps.SockLen(128), iov_ptr, 1, C_NULL, 0, Cint(0)))
                n = SocketOps.recv_msg!(fd.sysfd, msg)
                if n >= 0
                    hdr = msg[]
                    peer = SocketOps.decode_sockaddr(Ptr{UInt8}(name_ptr), Int(hdr.msg_namelen))
                    truncated = (hdr.msg_flags & SocketOps.MSG_TRUNC) != Cint(0)
                    return Int(n), peer, truncated
                end
                errno = SocketOps.last_error()
                if errno == Int32(Base.Libc.EAGAIN) && pollable(fd.pd)
                    waitread(fd.pd, fd.is_file)
                    continue
                end
                throw(SystemError("recvmsg", Int(errno)))
            end
        end
    finally
        _fd_read_unlock!(fd)
    end
end

"""
    try_recvfrom_ptr!(fd, p, nbytes, root) -> (nread, peer, truncated)

Like [`recvfrom_ptr!`](@ref), but never waits for a datagram: `nread` is `-1`
when none is queued. (It does wait for the read lock while another task holds
it.) On Windows, where receives complete through IOCP, it always returns `-1`,
so callers fall back to blocking receives. Deadlines and most errors are left
for the next blocking receive to report, but a closed `fd` throws on every
platform, and off Windows a failing `recvmsg` other than EAGAIN or EINTR
throws `SystemError`.
"""
function try_recvfrom_ptr!(
        fd::FD,
        p::Ptr{UInt8},
        nbytes::Int,
        root,
    )::Tuple{Int, SocketOps.AcceptPeer, Bool}
    @static if Sys.iswindows()
        _fd_read_lock!(fd)
        _fd_read_unlock!(fd)
        return -1, nothing, false
    else
        _fd_read_lock!(fd)
        try
            namebuf = Ref{NTuple{128, UInt8}}()
            iov = Ref(SocketOps.IOVec(Ptr{Cvoid}(p), Csize_t(nbytes)))
            GC.@preserve namebuf iov root begin
                name_ptr = Base.unsafe_convert(Ptr{Cvoid}, namebuf)
                iov_ptr = Base.unsafe_convert(Ptr{SocketOps.IOVec}, iov)
                msg = Ref(SocketOps.MsgHdr(name_ptr, SocketOps.SockLen(128), iov_ptr, 1, C_NULL, 0, Cint(0)))
                n = SocketOps.recv_msg!(fd.sysfd, msg)
                if n >= 0
                    hdr = msg[]
                    peer = SocketOps.decode_sockaddr(Ptr{UInt8}(name_ptr), Int(hdr.msg_namelen))
                    truncated = (hdr.msg_flags & SocketOps.MSG_TRUNC) != Cint(0)
                    return Int(n), peer, truncated
                end
                errno = SocketOps.last_error()
                (errno == Int32(Base.Libc.EAGAIN) || errno == Int32(Base.Libc.EINTR)) && return -1, nothing, false
                throw(SystemError("recvmsg", Int(errno)))
            end
        finally
            _fd_read_unlock!(fd)
        end
    end
end
