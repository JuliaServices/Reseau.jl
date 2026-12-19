"""
Global singleton state for the runtime poller.
"""
const POLLER = Ref{Poller}()
const POLLER_LOCK = ReentrantLock()
const _POLLER_THREAD_ENTRY_C = Ref{Ptr{Cvoid}}(C_NULL)
const _pthread_t = UInt

@inline function _is_generating_output()::Bool
    return ccall(:jl_generating_output, Cint, ()) == 1
end

function _throw_errno(op::AbstractString, errno::Int32)
    throw(SystemError(op, Int(errno)))
end

@inline function _next_token!(state::Poller)::UInt64
    return @atomic state.next_token += UInt64(1)
end

@inline function _runtime_supported()::Bool
    return Sys.isapple() || Sys.islinux() || Sys.iswindows() || Sys.isfreebsd()
end

function _new_registration(fd::SysFD, token::UInt64, mode::PollMode.T)::Registration
    return Registration(fd, token, mode, PollWaiter(), PollWaiter(), false)
end

"""
    current_registration(pd)

Return the active `Registration` corresponding to `pd`, or `nothing` if `pd`
has been deregistered or its poller shut down.

The poller publishes and clears `pd.registration` under its lock together with
its registration maps, so this read takes no lock. A `PollState` belongs to at
most one registration, so it never aliases one registered for a reused fd.
"""
function current_registration(pd::PollState)::Union{Nothing, Registration}
    registration = @atomic :acquire pd.registration
    registration === nothing && return nothing
    return registration::Registration
end

function _notify_registration!(
        registration::Registration,
        mode::PollMode.T,
        reason::PollWakeReason.T = PollWakeReason.READY,
    )
    if _mode_has_read(mode) && _mode_has_read(registration.mode)
        pollnotify!(registration.read_waiter, reason)
    end
    if _mode_has_write(mode) && _mode_has_write(registration.mode)
        pollnotify!(registration.write_waiter, reason)
    end
    return nothing
end

"""
    _spawn_detached_thread(name, thread_fn, arg=nothing)

Start a detached native OS thread that runs `thread_fn(::Ptr{Cvoid})`.
This intentionally does not keep a join handle; shutdown is coordinated via
poller state (`running`) and backend wakeups.

Throws only if no thread was started. The thread receives `arg` as a raw
pointer, so the caller must keep `arg` rooted until the thread no longer uses it.
"""
function _spawn_detached_thread(
        name::AbstractString,
        thread_fn::Ref{Ptr{Cvoid}},
        arg = nothing,
    )
    _ = name
    thread_arg = arg === nothing ? C_NULL : pointer_from_objref(arg)
    @static if Sys.iswindows()
        # NOTE (32-bit Windows): `LPTHREAD_START_ROUTINE` is `__stdcall`, while
        # `@cfunction` emits a cdecl callback and cannot be asked for anything
        # else -- codegen builds the thunk with `CallingConv::C` and discards
        # the convention slot of `Expr(:cfunction, ...)`.
        #
        # This is an ABI nonconformance with no known observable effect. Both
        # conventions pass arguments the same way on i686, so `thread_arg`
        # arrives intact; they differ only in who pops, and the entry point
        # returns straight into the thread-exit thunk, which never relies on the
        # restored stack pointer. It is invoked once per thread, so nothing
        # accumulates. Fixing it properly means not needing a stdcall callback
        # at all -- `uv_thread_create` takes a cdecl `uv_thread_cb` and would
        # also collapse this branch and the pthread one into a single path.
        handle = @win32_cconv ccall(
            (:CreateThread, "kernel32"), Ptr{Cvoid},
            (Ptr{Cvoid}, Csize_t, Ptr{Cvoid}, Ptr{Cvoid}, UInt32, Ptr{UInt32}),
            C_NULL, Csize_t(0), thread_fn[], thread_arg, UInt32(0), C_NULL,
        )
        handle == C_NULL && throw(ArgumentError("error creating poller thread"))
        _ = @win32_cconv ccall((:CloseHandle, "kernel32"), Int32, (Ptr{Cvoid},), handle)
    else
        pthread_ref = Ref{_pthread_t}(0)
        create_ret = ccall(
            :pthread_create, Cint,
            (Ref{_pthread_t}, Ptr{Cvoid}, Ptr{Cvoid}, Ptr{Cvoid}),
            pthread_ref, C_NULL, thread_fn[], thread_arg,
        )
        create_ret != 0 && throw(SystemError("pthread_create", Int(create_ret)))
        # A detach failure does not undo thread creation, and a
        # throw here would tell callers no thread started while it is running.
        _ = ccall(:pthread_detach, Cint, (_pthread_t,), pthread_ref[])
    end
    return nothing
end

"""
    init!()

Initialize the runtime poller state and start the dedicated poller thread.

Returns the live `Poller` singleton.

Throws `ArgumentError` if the current platform is unsupported and `SystemError`
if backend initialization or thread creation fails.
"""
function init!()::Poller
    lock(POLLER_LOCK)
    try
        if isassigned(POLLER)
            state = POLLER[]
            (@atomic state.running) && return state
            # A stopped poller may still own a live backend (for example after
            # its thread exited on an error). Fully retire that generation
            # before replacing the only references to its registrations,
            # OVERLAPPED storage, and data-buffer roots. POLLER_LOCK is
            # reentrant, so shutdown! safely shares the canonical teardown path.
            shutdown!()
        end
        _runtime_supported() || throw(ArgumentError("iopoll backend is currently supported on macOS, Linux, and Windows"))
        new_state = Poller()
        errno = _backend_init!(new_state)
        errno == Int32(0) || _throw_errno("iopoll backend init", errno)
        @atomic new_state.running = true
        POLLER[] = new_state
        try
            _spawn_detached_thread(
                "reseau-iopoll-poller",
                _POLLER_THREAD_ENTRY_C,
                new_state,
            )
        catch
            @atomic :release new_state.running = false
            _backend_close!(new_state)
            POLLER[] = Poller()
            rethrow()
        end
        return new_state
    finally
        unlock(POLLER_LOCK)
    end
end

"""
    shutdown!()

Stop the dedicated poller thread and tear down backend resources.

Returns `nothing`.

Waiting registrations are notified so blocked Julia tasks can observe close or
shutdown on their next state check instead of remaining parked forever.

The backend wake is the only thing that gets a parked poller thread out of its
(possibly indefinite) backend wait, so `_backend_close!` must stay strictly
ordered after `wait(state.shutdown_event)`: tearing down backend resources
while the poller thread can still touch them would race the poll loop.

Registrations remain parked until backend teardown is complete. On Windows,
each outstanding operation independently roots its submitted buffer, while the
synchronous IOCP drain keeps both that buffer and its OVERLAPPED alive until the
terminal completion packet has been consumed.
"""
function shutdown!()
    lock(POLLER_LOCK)
    try
        isassigned(POLLER) || return nothing
        state = POLLER[]
        registrations = Registration[]
        timers = TimerState[]
        stop_requested = false
        lock(state.lock)
        try
            append!(registrations, values(state.registrations))
            for registration in registrations
                _set_fd_slot_locked!(state, registration.fd, nothing)
                @atomic :release registration.pollstate.registration = nothing
            end
            empty!(state.registrations)
            empty!(state.registrations_by_token)
            # Deadline and timer setters wake the backend under `time_lock`
            # after checking the registration or `running`, so clearing both
            # before releasing it keeps every such wake ahead of
            # `_backend_close!`.
            lock(state.time_lock)
            try
                _discard_stale_time_entries_locked!(state)
                for entry in state.time_heap
                    _time_set_index!(entry, 0)
                    entry.kind == TimeEntryKind.TIMER || continue
                    push!(timers, entry.timer::TimerState)
                end
                empty!(state.time_heap)
                _publish_time_min_locked!(state)
                if @atomic :acquire state.running
                    @atomic state.running = false
                    stop_requested = true
                end
            finally
                unlock(state.time_lock)
            end
        finally
            unlock(state.lock)
        end
        for timer in timers
            _close_timer!(timer)
        end
        if stop_requested
            # If the wake fails the poller thread may stay parked indefinitely;
            # throwing here, before `_backend_close!`, intentionally leaks the
            # backend rather than freeing memory the kernel may still write.
            wake_errno = _backend_wake!(state)
            wake_errno == Int32(0) || _throw_errno("iopoll wake", wake_errno)
        end
        if state.backend_state !== nothing
            # `running=false` only requests/announces termination; the poller
            # may still be unwinding an error path and touching backend state.
            # Every published state with a live backend has successfully
            # started its poller thread, so wait for its definitive exit even
            # when this shutdown call did not perform the true→false change.
            wait(state.shutdown_event)
        end
        _backend_close!(state)
        # Backend teardown has relinquished all kernel ownership; blocked
        # descriptor tasks can now observe the final closing state.
        for registration in registrations
            _fail_registration!(registration)
        end
    finally
        unlock(POLLER_LOCK)
    end
    return nothing
end

"""
    register!(fd; mode=PollMode.READWRITE, pollstate=nothing)

Register an fd with the runtime poller and return its `Registration`.

Keyword arguments:
- `mode`: readiness directions to subscribe to
- `pollstate`: optional pre-existing `PollState` to attach to the registration;
  fd wrappers use this so the poller and descriptor wrapper share one state
  object

Returns the created `Registration`.

Throws `ArgumentError` if `mode` is empty, or `SystemError` if the descriptor is
already registered or the backend registration syscall fails.
"""
const _FD_SLOT_LIMIT = 1_048_576
const _USE_FD_SLOTS = Sys.islinux() || (!Sys.iswindows() && Sys.WORD_SIZE == 64)

@inline function _pack_fd_token(fd::SysFD, seq::UInt64)::UInt64
    @static if _USE_FD_SLOTS
        return (seq << 24) | (UInt64(UInt32(fd)) & UInt64(0x00ff_ffff))
    else
        return seq
    end
end

function _set_fd_slot_locked!(state::Poller, fd::SysFD, reg::Union{Nothing, Registration})
    @static if _USE_FD_SLOTS
        idx = Int(fd) + 1
        if 1 <= idx <= _FD_SLOT_LIMIT
            slots = @atomic :acquire state.fd_slots
            if idx > length(slots)
                reg === nothing && return nothing
                newlen = max(idx, max(64, length(slots) * 2))
                newslots = Vector{_FDSlot}(undef, newlen)
                @inbounds for i in 1:length(slots)
                    newslots[i] = slots[i]
                end
                @inbounds for i in (length(slots) + 1):newlen
                    newslots[i] = _FDSlot(i == idx ? reg : nothing)
                end
                @atomic :release state.fd_slots = newslots
                return nothing
            end
            @atomic :release (@inbounds slots[idx]).reg = reg
        end
    end
    return nothing
end

function register!(fd::SysFD; mode::PollMode.T = PollMode.READWRITE, pollstate::Union{Nothing, PollState} = nothing)::Registration
    _mode_is_empty(mode) && throw(ArgumentError("register! requires READ and/or WRITE mode"))
    state = init!()
    sysfd = fd
    token = UInt64(0)
    registration = nothing
    errno = Int32(0)
    lock(state.lock)
    try
        (@atomic :acquire state.running) || throw(SystemError("iopoll register", Int(Base.Libc.EBADF)))
        existing = get(state.registrations, sysfd, nothing)
        existing === nothing || throw(SystemError("iopoll register", Int(Base.Libc.EEXIST)))
        token = _pack_fd_token(sysfd, _next_token!(state))
        reg = _new_registration(sysfd, token, mode)
        if pollstate !== nothing
            reg.pollstate = pollstate::PollState
        end
        # Publish `fd_slots` before registering with the kernel so `epoll_ctl` /
        # `kevent` establishes a happens-before edge before any readiness event
        # carrying `token` can be dispatched lock-free on the poller thread.
        _set_fd_slot_locked!(state, sysfd, reg)
        errno = _backend_open_fd!(state, sysfd, mode, token)
        if errno == Int32(0)
            registration = reg
            reg.pollstate.sysfd = sysfd
            reg.pollstate.token = token
            state.registrations[sysfd] = reg
            state.registrations_by_token[token] = reg
            @atomic :release reg.pollstate.registration = reg
        else
            _set_fd_slot_locked!(state, sysfd, nothing)
        end
    finally
        unlock(state.lock)
    end
    errno == Int32(0) || _throw_errno("iopoll register", errno)
    return registration::Registration
end

"""
    deregister!(fd)

Unregister an fd from the runtime poller.

Returns `nothing`.

Any parked waiters are notified so they can re-check descriptor state and see
the close/eviction condition promptly.
"""
function deregister!(fd::SysFD)
    isassigned(POLLER) || return nothing
    state = POLLER[]
    (@atomic :acquire state.running) || return nothing
    sysfd = fd
    registration = nothing
    errno = Int32(0)
    lock(state.lock)
    try
        (@atomic :acquire state.running) || return nothing
        registration = pop!(state.registrations, sysfd, nothing)
        if registration !== nothing
            delete!(state.registrations_by_token, registration.token)
            _set_fd_slot_locked!(state, sysfd, nothing)
            @atomic :release registration.pollstate.registration = nothing
            _remove_deadlines!(state, registration.pollstate)
        end
        errno = _backend_close_fd!(state, sysfd)
    finally
        unlock(state.lock)
    end
    registration === nothing || _notify_registration!(registration::Registration, PollMode.READWRITE, PollWakeReason.CANCELED)
    errno == Int32(0) || _throw_errno("iopoll deregister", errno)
    return nothing
end

"""
    deregister!(pd)

Unregister the active runtime-poller registration that matches `pd`'s full
descriptor identity.

Unlike `deregister!(fd)`, this overload validates the current registration by
token and `PollState` object identity before removing it. That prevents a stale
`PollState` close from tearing down a newer registration that happens to reuse
the same raw fd value after a shutdown/re-register cycle.
"""
function deregister!(pd::PollState)
    isassigned(POLLER) || return nothing
    state = POLLER[]
    (@atomic :acquire state.running) || return nothing
    registration = nothing
    errno = Int32(0)
    lock(state.lock)
    try
        (@atomic :acquire state.running) || return nothing
        registration = get(state.registrations_by_token, pd.token, nothing)
        if registration === nothing
            return nothing
        end
        current = registration::Registration
        current.fd == pd.sysfd || return nothing
        current.pollstate === pd || return nothing
        registered = get(state.registrations, pd.sysfd, nothing)
        registered === current || return nothing
        delete!(state.registrations, pd.sysfd)
        delete!(state.registrations_by_token, current.token)
        _set_fd_slot_locked!(state, pd.sysfd, nothing)
        @atomic :release pd.registration = nothing
        _remove_deadlines!(state, pd)
        errno = _backend_close_fd!(state, pd.sysfd)
    finally
        unlock(state.lock)
    end
    registration === nothing || _notify_registration!(registration::Registration, PollMode.READWRITE, PollWakeReason.CANCELED)
    errno == Int32(0) || _throw_errno("iopoll deregister", errno)
    return nothing
end

"""
    arm_waiter!(registration, mode)

Backend hook invoked immediately before waiting so platforms that need explicit
arming (such as IOCP readiness probes) can submit a wait operation.

Backends that keep readiness interest armed for the life of a registration
(epoll, kqueue) declare `_BACKEND_ARMS_WAITERS = false`, and this returns
without touching the poller: every wait would otherwise take the shared poller
lock and look the registration up again only to call a no-op hook.
"""
function arm_waiter!(registration::Registration, mode::PollMode.T)
    _BACKEND_ARMS_WAITERS || return nothing
    _mode_is_empty(mode) && return nothing
    isassigned(POLLER) || return nothing
    state = POLLER[]
    (@atomic :acquire state.running) || return nothing
    errno = Int32(0)
    lock(state.lock)
    try
        (@atomic :acquire state.running) || return nothing
        current = get(state.registrations, registration.fd, nothing)
        current === registration || return nothing
        errno = _backend_arm_waiter!(state, registration, mode)
    finally
        unlock(state.lock)
    end
    errno == Int32(0) || _throw_errno("iopoll arm", errno)
    return nothing
end

"""
    _dispatch_ready_event!(state, event)

Route decoded backend events to registered waiter(s).
"""
function _dispatch_ready_event!(state::Poller, event::PollEvent)
    @static if _USE_FD_SLOTS
        # O(1) lock-free dispatch via dense fd table; avoids taking `state.lock`
        # and hashing `registrations_by_token` on every ready descriptor event.
        idx = Int(event.token & UInt64(0x00ff_ffff)) + 1
        if 1 <= idx <= _FD_SLOT_LIMIT
            slots = @atomic :acquire state.fd_slots
            if idx <= length(slots)
                reg = @atomic :acquire (@inbounds slots[idx]).reg
                if reg !== nothing && reg.token == event.token
                    if !_is_valid_fd(event.fd) || reg.fd == event.fd
                        event.errored && (@atomic :release reg.event_err = true)
                        _notify_registration!(reg, event.mode, PollWakeReason.READY)
                    end
                    return nothing
                end
            end
        end
    end
    registration = nothing
    lock(state.lock)
    try
        registration = get(state.registrations_by_token, event.token, nothing)
        if registration === nothing
            return nothing
        end
        if _is_valid_fd(event.fd)
            registration.fd == event.fd || return nothing
        end
        event.errored && (@atomic :release registration.event_err = true)
    finally
        unlock(state.lock)
    end
    _notify_registration!(registration::Registration, event.mode, PollWakeReason.READY)
    return nothing
end

# Marks a registration's descriptor closing and wakes its waiters, which then
# fail with a closing error instead of waiting on a poller that is gone.
function _fail_registration!(registration::Registration)
    pd = registration.pollstate
    lock(pd.lock)
    try
        @atomic :release pd.closing = true
        @atomic :release pd.pollable = false
        @atomic pd.rseq += UInt64(1)
        @atomic pd.wseq += UInt64(1)
    finally
        unlock(pd.lock)
    end
    _notify_registration!(registration, PollMode.READWRITE, PollWakeReason.CANCELED)
    return nothing
end

# Runs on the poller thread after it has stopped (`running == false`) because
# its backend failed. Nothing will service the registered descriptors again,
# so they fail as in `shutdown!`, and timers are closed.
function _notify_all_waiters!(state::Poller)
    registrations = Registration[]
    timers = TimerState[]
    # Taking the lock also waits out any task that saw `running == true` and is
    # inside a locked registration or submission.
    lock(state.lock)
    try
        append!(registrations, values(state.registrations))
        lock(state.time_lock)
        try
            _discard_stale_time_entries_locked!(state)
            for entry in state.time_heap
                entry.kind == TimeEntryKind.TIMER || continue
                push!(timers, entry.timer::TimerState)
            end
        finally
            unlock(state.time_lock)
        end
    finally
        unlock(state.lock)
    end
    # IOCP operations own their buffers until their completion packets are
    # consumed; if they cannot be retired, the waiters stay parked rather than
    # hand back memory the kernel may still write.
    retired = _backend_retire_ops_after_failure!(state)
    for registration in registrations
        if retired
            _fail_registration!(registration)
        else
            _notify_registration!(registration, PollMode.READWRITE, PollWakeReason.CANCELED)
        end
    end
    for timer in timers
        _close_timer!(timer)
    end
    return nothing
end

function _poller_thread_main!(state::Poller)
    while @atomic state.running
        delay_ns = _poll_delay_ns(state)
        errno = _backend_poll_once!(state, delay_ns)
        @atomic :release state.poll_until_ns = Int64(0)
        _drain_expired_time_entries!(state, Int64(time_ns()))
        errno == Int32(0) && continue
        if errno == Int32(Base.Libc.EINTR)
            continue
        end
        # Publish terminal poller failure before waking descriptor tasks. An
        # interrupted raw IOCP caller must observe the stopped state instead of
        # canceling and re-parking after the only poller has exited. Its IOCP
        # storage remains rooted by the backend until shutdown or re-init drains
        # the queued completion.
        @atomic :release state.running = false
        _notify_all_waiters!(state)
    end
    notify(state.shutdown_event)
    return nothing
end

function _poller_thread_entry(arg::Ptr{Cvoid})::Ptr{Cvoid}
    state = unsafe_pointer_to_objref(arg)::Poller
    try
        _poller_thread_main!(state)
    catch
        # Never strand `shutdown!`: even if waiter notification itself throws,
        # the shutdown event must fire so `wait(state.shutdown_event)` returns.
        # Publish `running = false` first so the dead poller can't keep
        # accepting registrations that would never be serviced.
        @atomic :release state.running = false
        try
            _notify_all_waiters!(state)
        finally
            notify(state.shutdown_event)
        end
    end
    return C_NULL
end

function __init__()
    _POLLER_THREAD_ENTRY_C[] = @cfunction(_poller_thread_entry, Ptr{Cvoid}, (Ptr{Cvoid},))
    if _is_generating_output()
        atexit(shutdown!)
        POLLER[] = Poller()
    else
        # Initialize the runtime poller lazily on first use across all platforms
        # to avoid spawning a background OS thread during module load.
        POLLER[] = Poller()
    end
    @assert isassigned(POLLER)
    return nothing
end
