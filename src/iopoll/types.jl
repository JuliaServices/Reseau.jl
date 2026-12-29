const SysFD = SocketOps.SocketFD
const INVALID_FD = SocketOps.INVALID_SOCKET

@inline _is_valid_fd(fd::SysFD)::Bool = SocketOps.is_valid_socket(fd)

"""
    PollMode

Bitmask enum used for read, write, and combined read/write readiness and
deadline directions within `IOPoll`.
"""
module PollMode
Base.@enum T::UInt8 begin
    READ = 0x01
    WRITE = 0x02
    READWRITE = 0x03
end
end

module TimeEntryKind
Base.@enum T::UInt8 begin
    DEADLINE = 0x01
    TIMER = 0x02
end
end

module PollWakeReason
Base.@enum T::UInt8 begin
    READY = 0x01
    CANCELED = 0x02
end
end

module IocpOpKind
Base.@enum T::UInt8 begin
    PROBE_READ = 0x01
    PROBE_WRITE = 0x02
    CONNECT = 0x03
    ACCEPT = 0x04
    READ = 0x05
    WRITE = 0x06
    RECVFROM = 0x07
    SENDTO = 0x08
end
end

@inline function _mode_has_read(mode::PollMode.T)::Bool
    return (UInt8(mode) & UInt8(PollMode.READ)) != 0
end

@inline function _mode_has_write(mode::PollMode.T)::Bool
    return (UInt8(mode) & UInt8(PollMode.WRITE)) != 0
end

@inline function _mode_is_empty(mode::PollMode.T)::Bool
    return UInt8(mode) == 0x00
end

# Wake tokens are identity singletons: `===` on the single atomic word is the
# whole protocol, and reusing two preallocated instances keeps the notify path
# allocation-free on the poller thread.
mutable struct _PollWakeToken
    const reason::PollWakeReason.T
end

const _POLLWAKE_READY = _PollWakeToken(PollWakeReason.READY)
const _POLLWAKE_CANCELED = _PollWakeToken(PollWakeReason.CANCELED)

"""
    PollWaiter

Binary wake primitive used by descriptor registrations and timers.

The whole protocol lives in a single atomic word, mirroring the shape of Go's
`pollDesc.rg`/`wg` netpoll semaphores:

  * `nothing`            — empty: no waiter parked, no wake latched
  * a `Task`             — the parked (or parking) waiter task
  * `_POLLWAKE_READY`    — a latched READY wake
  * `_POLLWAKE_CANCELED` — a latched CANCELED wake

Every transition is one CAS on that word, so a notifier can never observe a
half-published waiter and a waiter can never lose a wake that lands mid-consume
(the two-word state+task variant admitted both). A single `PollWaiter` may
have at most one parked task at a time.
"""
mutable struct PollWaiter
    @atomic state::Union{Nothing, Task, _PollWakeToken}
    function PollWaiter()
        return new(nothing)
    end
end

# Tear-down for a waiter that is leaving `pollwait!` exceptionally
# (`schedule(task, exc; error=true)`); reclaims the slot so the waiter stays
# reusable. If a notifier committed a wake token concurrently with the
# interrupt, the token is consumed here: the interrupting error-schedule either
# stole that notifier's queue slot or the notifier's `schedule` was absorbed by
# `_pollwake_schedule!`'s not-runnable guard.
function _abort_pollwait!(waiter::PollWaiter, task::Task)
    while true
        state = @atomic :acquire waiter.state
        if state === task || state isa _PollWakeToken
            _, cleared = @atomicreplace(waiter.state, state => nothing)
            cleared && return nothing
        elseif state === nothing
            return nothing
        else
            throw(ArgumentError("invalid PollWaiter state"))
        end
    end
end

# `schedule(task)` is the low-level dual of the `wait()` in `pollwait!`.
function _pollwake_schedule!(task::Task)::Bool
    try
        schedule(task)
        return true
    catch err
        err isa ErrorException || rethrow()
        # The parked task was interrupted (`schedule(task, exc; error=true)`)
        # between our token commit and this wake, and the interrupt owns the
        # task's queue slot. The interrupt wake subsumes ours;
        # `_abort_pollwait!` consumes the committed token.
        return false
    end
end

"""
    pollwait!(waiter)

Park the current Julia task until the waiter is notified.
Concurrent waits on the same `PollWaiter` are forbidden.

Returns the `PollWakeReason` that woke the waiter.

Throws `ArgumentError` if two tasks try to wait on the same waiter
simultaneously, or if the waiter state machine is observed in an invalid state.
"""
function pollwait!(waiter::PollWaiter)::PollWakeReason.T
    task = current_task()
    # Intentionally preserve the caller's task stickiness. The poller wakes this
    # task via `schedule(task)`; for a migratable task that drops it into the
    # global run-queue, waking a cold parked worker whose cost scales with
    # nthreads. Stickiness is the caller's choice (`@async` to pin a hot reader,
    # `Threads.@spawn` to stay migratable) — don't override it here.
    #
    # Consume an already-latched wake without parking, or claim the empty slot
    # by publishing this task in the word. Publishing the task IS the park
    # commitment: from here on any notifier that swaps it for a token owns
    # exactly one `schedule` of this task.
    while true
        state = @atomic :acquire waiter.state
        if state === nothing
            _, claimed = @atomicreplace(waiter.state, nothing => task)
            claimed && break
        elseif state isa _PollWakeToken
            _, consumed = @atomicreplace(waiter.state, state => nothing)
            consumed && return state.reason
        else
            throw(ArgumentError("concurrent wait on PollWaiter"))
        end
    end
    try
        while true
            wait()
            # The token carries its reason in the same atomic word, so consuming
            # it cannot race a separate reason publication. A failed consume can
            # only mean the CANCELED→READY upgrade landed mid-consume: re-read
            # and consume the upgraded token — never re-park, the wake token
            # that got us here has already been spent.
            while true
                state = @atomic :acquire waiter.state
                if state isa _PollWakeToken
                    _, consumed = @atomicreplace(waiter.state, state => nothing)
                    consumed && return state.reason
                elseif state === task
                    # Stale wake with no token committed (an absorbed schedule
                    # from an earlier interrupt race): park again.
                    break
                else
                    throw(ArgumentError("invalid PollWaiter state"))
                end
            end
        end
    catch
        _abort_pollwait!(waiter, task)
        rethrow()
    end
end

"""
    pollnotify!(waiter, reason=PollWakeReason.READY)

Mark waiter as notified and wake the waiter task if it has already parked.
Returns `true` if a parked waiter was woken and `false` if the waiter was
already notified or had not yet parked. `PollWakeReason.READY` dominates a
previously latched `PollWakeReason.CANCELED` so once readiness has been
observed it is preserved.
"""
function pollnotify!(waiter::PollWaiter, reason::PollWakeReason.T = PollWakeReason.READY)::Bool
    token = reason == PollWakeReason.READY ? _POLLWAKE_READY : _POLLWAKE_CANCELED
    while true
        state = @atomic :acquire waiter.state
        if state === _POLLWAKE_READY
            # READY dominates; nothing to add.
            return false
        elseif state === _POLLWAKE_CANCELED
            reason == PollWakeReason.CANCELED && return false
            # Upgrade a latched CANCELED to READY without a wake: whoever the
            # token is destined for either has not parked or already owns the
            # wake that published it.
            _, upgraded = @atomicreplace(waiter.state, _POLLWAKE_CANCELED => _POLLWAKE_READY)
            upgraded && return false
        elseif state === nothing
            _, latched = @atomicreplace(waiter.state, nothing => token)
            latched && return false
        else
            # A parked (or parking) task: committing the token buys exactly one
            # wake of exactly this task.
            waiting = state::Task
            _, committed = @atomicreplace(waiter.state, state => token)
            committed && return _pollwake_schedule!(waiting)
        end
    end
end

"""
    TimerState

Poller-managed timer state shared by raw one-shot sleeps and future
resettable/repeating timers.

Unlike fd deadlines, timers do not belong to descriptor registrations. The
state is a latched `PollWaiter` plus timer metadata:
- `deadline_ns`: currently armed monotonic deadline, or `0` when disarmed
- `interval_ns`: repeat interval in nanoseconds, or `0` for one-shot timers
- `seq`: generation counter used to reject stale heap entries after rearm/close
- `closed`: suppresses future fire/rearm after shutdown or explicit close
"""
mutable struct TimerState
    lock::ReentrantLock
    waiter::PollWaiter
    @atomic deadline_ns::Int64
    @atomic interval_ns::Int64
    @atomic seq::UInt64
    @atomic closed::Bool
    function TimerState(deadline_ns::Int64 = Int64(0), interval_ns::Int64 = Int64(0))
        return new(ReentrantLock(), PollWaiter(), deadline_ns, interval_ns, UInt64(0), false)
    end
end

"""
    PollEvent

Readiness event decoded from the platform backend.

Fields:
- `fd`: OS descriptor/socket identifier
- `token`: monotonically increasing registration token used to reject stale
  events after descriptor reuse
- `mode`: which readiness direction fired
- `errored`: whether the backend reported an error/hangup condition
"""
struct PollEvent
    fd::SysFD
    token::UInt64
    mode::PollMode.T
    errored::Bool
end

"""
    PollState(sysfd=-1, token=0)

Descriptor-local state shared between descriptor operations and the runtime
poller.

It holds registration identity (`sysfd`, `token`), coarse descriptor state
(`pollable`, `closing`, `event_err`), and the read/write deadline words plus
their sequence numbers. Sequence counters reject callbacks already removed from
the heap before a deadline changed. The two heap indices are protected by the
poller's `time_lock`; zero means absent, and equal nonzero indices identify one
combined read/write entry. `registration` is the live `Registration` that owns this
state, or `nothing`; the poller sets and clears it under its lock, so readers
can load it without taking that lock.
"""
abstract type _AbstractRegistration end

abstract type _LoopJob end

"""
    LoopHandle

Cross-task channel for one event loop. `fd` is the loop's own epoll or kqueue
descriptor (or `-1` on the task-per-connection engine); `wakefd` is a Linux
eventfd or `-1`. `wake` is the task-per-connection supervisor's waiter (`nothing`
on real loops). `lock` protects `tokens`, `jobs`, `closed`, and wake writes so
that a descriptor cannot be closed and reused under a wake.

`alarm` is the earliest read deadline any watched or waiting socket on this loop
may hold. `draining` is set once the listener closes and the loop is draining.
"""
mutable struct LoopHandle
    const fd::Cint
    const wakefd::Cint
    const threadpool::Symbol
    const wake::Union{Nothing, PollWaiter}
    const lock::Base.Threads.SpinLock
    const tokens::Vector{UInt64}
    const jobs::Vector{_LoopJob}
    @atomic pending::Bool
    @atomic parked::Bool
    @atomic draining::Bool
    @atomic alarm::Int64
    closed::Bool
end

LoopHandle(fd::Cint, wakefd::Cint, threadpool::Symbol = :default, wake::Union{Nothing, PollWaiter} = nothing) =
    LoopHandle(fd, wakefd, threadpool, wake, Base.Threads.SpinLock(), UInt64[], _LoopJob[], false, false, false, typemax(Int64), false)

module WatchStatus
Base.@enum T::UInt8 begin
    # The loop calls the connection's callback when input arrives.
    WATCHED = 0x00
    # A callback that waited still has the connection. The loop leaves it alone.
    HELD = 0x01
    # As HELD, and input arrived meanwhile, so the loop stopped polling the socket.
    MUTED = 0x02
end
end

"""
    Watch

One socket's place in an event loop. `token` names the connection in events and
messages, so one that arrives after the socket was closed cannot reach another
connection that got the same descriptor. `jobs` counts the connection's
unfinished deferred jobs. `reader` is where a callback waits for more input; it
is created lazily once a callback blocks on a read and is woken directly by the
loop.
"""
mutable struct Watch
    const handle::LoopHandle
    const token::UInt64
    @atomic status::WatchStatus.T
    @atomic jobs::Int
    @atomic reader::Union{Nothing, PollWaiter}
end

Watch(handle::LoopHandle, token::UInt64) = Watch(handle, token, WatchStatus.WATCHED, 0, nothing)

mutable struct PollState
    lock::ReentrantLock
    sysfd::SysFD
    token::UInt64
    @atomic registration::Union{Nothing, _AbstractRegistration}
    @atomic pollable::Bool
    @atomic closing::Bool
    @atomic event_err::Bool
    @atomic rd_ns::Int64
    @atomic wd_ns::Int64
    @atomic rseq::UInt64
    @atomic wseq::UInt64
    read_timer_index::Int
    write_timer_index::Int
    # Private sets delegate only blocked writes to the shared poller.
    # Task-backed connections keep their original read/write registration.
    @atomic watch::Union{Nothing, Watch}
    # A read observed the end of the peer's data.
    @atomic saw_eof::Bool
    function PollState(sysfd::SysFD = INVALID_FD, token::UInt64 = UInt64(0))
        return new(
            ReentrantLock(),
            sysfd,
            token,
            nothing,
            false,
            false,
            false,
            Int64(0),
            Int64(0),
            UInt64(0),
            UInt64(0),
            0,
            0,
            nothing,
            false,
        )
    end
end

"""
    Registration

Per-fd registration state stored by the runtime poller.

Each active OS descriptor has one `Registration`, which is the home for:
- the current token and interest mask known to the backend
- one read waiter and one write waiter for parked Julia tasks
- any backend-discovered persistent event error
- the `PollState` consumed by higher layers
"""
mutable struct Registration <: _AbstractRegistration
    fd::SysFD
    token::UInt64
    mode::PollMode.T
    read_waiter::PollWaiter
    write_waiter::PollWaiter
    @atomic event_err::Bool
    pollstate::PollState
end

function Registration(
        fd::SysFD,
        token::UInt64,
        mode::PollMode.T,
        read_waiter::PollWaiter,
        write_waiter::PollWaiter,
        event_err::Bool,
    )
    return Registration(fd, token, mode, read_waiter, write_waiter, event_err, PollState(fd, token))
end

"""
    TimeEntry

One scheduled time event in the poller min-heap.

`TimeEntryKind.DEADLINE` entries are updated only while owned by the heap under
the poller's `time_lock`. Once removed for firing, their captured read/write generations
are unchanged, so a later deadline update can invalidate the callback. `pollstate`
identifies the descriptor whose deadline will be consumed.

`TimeEntryKind.TIMER` entries are object-owned timer wakeups. `primary_seq`
stores the timer generation captured when the entry was armed, and `timer`
points at the `TimerState` that will eventually be notified.
"""
mutable struct TimeEntry
    deadline_ns::Int64
    const kind::TimeEntryKind.T
    const pollstate::Union{Nothing, PollState}
    const timer::Union{Nothing, TimerState}
    mode::PollMode.T
    primary_seq::UInt64
    secondary_seq::UInt64
end

abstract type BackendState end

const _TIME_HEAP_MIN_COMPACT = 64

# A direct-mapped cache for the most recent registrations. Indexing by token
# bounds memory independently of the descriptor number and preserves all 64
# bits of the generation used to reject stale kernel events.
const _READY_CACHE_SIZE = 1024
mutable struct _ReadySlot
    @atomic registration::Union{Nothing,Registration}
end

"""
    Poller

Global runtime poller state. `lock` is a regular mutex because registration
updates can run adjacent to syscalls where spin waiting would be wasteful.

Notable fields:
- `registrations`/`registrations_by_token` let us validate that an event or
  time entry still belongs to the current occupant of an fd slot
- `time_heap` is the min-heap that drives finite backend poll timeouts;
  `compact_at` is the heap length at which stale entries are next dropped.
  Both are protected by `time_lock`, not `lock`, so deadline and timer updates
  never wait behind readiness dispatch or registration; code that holds both
  takes `lock` first
- `time_min_ns` is the deadline of the heap's top entry, or `0` when the heap is
  empty, so the poller can skip `time_lock` while nothing is due
- `poll_until_ns` records the deadline currently being slept toward so that a
  newly earlier deadline can call `_backend_wake!` and shorten a blocking poll
"""
mutable struct Poller
    lock::ReentrantLock
    time_lock::ReentrantLock
    registrations::Dict{SysFD, Registration}
    registrations_by_token::Dict{UInt64, Registration}
    ready_cache::Vector{_ReadySlot}
    time_heap::Vector{TimeEntry}
    compact_at::Int
    shutdown_event::Base.Threads.Event
    backend_state::Union{Nothing, BackendState}
    @atomic next_token::UInt64
    @atomic time_min_ns::Int64
    @atomic poll_until_ns::Int64
    @atomic running::Bool
end

function Poller()
    return Poller(
        ReentrantLock(),
        ReentrantLock(),
        Dict{SysFD, Registration}(),
        Dict{UInt64, Registration}(),
        _ReadySlot[],
        TimeEntry[],
        _TIME_HEAP_MIN_COMPACT,
        Base.Threads.Event(),
        nothing,
        UInt64(0),
        Int64(0),
        Int64(0),
        false,
    )
end
