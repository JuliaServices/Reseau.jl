@static if Sys.iswindows()

const _KERNEL32 = "Kernel32"
const _MSWSOCK = "Mswsock"
const _WS2_32 = "Ws2_32"
const _INVALID_HANDLE_VALUE = Ptr{Cvoid}(typemax(UInt))
const _INFINITE = UInt32(0xffff_ffff)
const _WAIT_TIMEOUT = UInt32(0x00000102)
const _ERROR_IO_PENDING = Int32(997)
const _ERROR_NOT_FOUND = UInt32(1168)
const _ERROR_INVALID_HANDLE = UInt32(6)
const _ERROR_INVALID_PARAMETER = UInt32(87)
const _ERROR_NOT_ENOUGH_MEMORY = UInt32(8)
const _ERROR_NETNAME_DELETED = UInt32(64)
const _ERROR_BROKEN_PIPE = UInt32(109)
const _ERROR_IO_INCOMPLETE = UInt32(996)
const _SIO_GET_EXTENSION_FUNCTION_POINTER = UInt32(0xC8000006)
const _SOL_SOCKET = Cint(0xffff)
const _SO_PROTOCOL_INFOW = Cint(0x2005)
const _FILE_SKIP_COMPLETION_PORT_ON_SUCCESS = UInt8(0x01)
const _FILE_SKIP_SET_EVENT_ON_HANDLE = UInt8(0x02)
const _XP1_IFS_HANDLES = UInt32(0x00020000)
const _WSA_FLAG_OVERLAPPED = UInt32(0x01)
const _AF_INET = Cint(2)
const _SOCK_STREAM = Cint(1)
const _IPPROTO_TCP = Cint(6)
const _WSAEWOULDBLOCK = Int32(10035)
const _WSAEINPROGRESS = Int32(10036)
const _WSAEALREADY = Int32(10037)
const _WSAENOTCONN = Int32(10057)
const _MAX_IOCP_EVENTS = 128
const _WAKE_KEY = typemax(UInt)
const _CONNECTEX_LOCK = ReentrantLock()
const _CONNECTEX_PTR = Ref{Ptr{Cvoid}}(C_NULL)

struct Guid
    data1::UInt32
    data2::UInt16
    data3::UInt16
    data4::NTuple{8, UInt8}
end

const _WSAID_CONNECTEX = Guid(
    0x25a207b9,
    0xddf3,
    0x4660,
    (UInt8(0x8e), UInt8(0xe9), UInt8(0x76), UInt8(0xe5), UInt8(0x8c), UInt8(0x74), UInt8(0x06), UInt8(0x3e)),
)

struct WSAProtocolChain
    chain_len::Int32
    chain_entries::NTuple{7, UInt32}
end

struct WSAProtocolInfo
    service_flags1::UInt32
    service_flags2::UInt32
    service_flags3::UInt32
    service_flags4::UInt32
    provider_flags::UInt32
    provider_id::Guid
    catalog_entry_id::UInt32
    protocol_chain::WSAProtocolChain
    version::Int32
    address_family::Int32
    max_sock_addr::Int32
    min_sock_addr::Int32
    socket_type::Int32
    protocol::Int32
    protocol_max_offset::Int32
    network_byte_order::Int32
    security_scheme::Int32
    message_size::UInt32
    provider_reserved::UInt32
    protocol_name::NTuple{256, UInt16}
end

struct Overlapped
    Internal::UInt
    InternalHigh::UInt
    Offset::UInt32
    OffsetHigh::UInt32
    hEvent::Ptr{Cvoid}
end

const _ZERO_OVERLAPPED = Overlapped(UInt(0), UInt(0), UInt32(0), UInt32(0), C_NULL)

struct OverlappedEntry
    key::UInt
    overlapped::Ptr{Cvoid}
    internal::UInt
    qty::UInt32
end

struct WSABUF
    len::UInt32
    buf::Ptr{UInt8}
end

mutable struct IocpConnectRequest
    addrbuf::Vector{UInt8}
    addrlen::Int32
end

mutable struct IocpAcceptRequest
    acceptfd::SysFD
    addrbuf::Vector{UInt8}
end

# WSARecvFrom writes the peer sockaddr and its length at completion time, so
# both out-buffers must stay reachable for the op's whole lifetime; rooting
# them here mirrors how CONNECT/ACCEPT root their address buffers.
mutable struct IocpRecvFromRequest
    addrbuf::Vector{UInt8}
    addrlen::Base.RefValue{Cint}
end

mutable struct IocpSendToRequest
    addrbuf::Vector{UInt8}
end

const IocpRequest = Union{
    Nothing,
    IocpConnectRequest,
    IocpAcceptRequest,
    IocpRecvFromRequest,
    IocpSendToRequest,
}

mutable struct IocpOp
    storage::Base.RefValue{Overlapped}
    mode::PollMode.T
    token::UInt64
    kind::IocpOpKind.T
    request::IocpRequest
    # Strong reference to the submitted data buffer for the full lifetime of a
    # READ/WRITE overlapped op, mirroring how CONNECT/ACCEPT root their address
    # buffer via `request`. This is either the caller's backing object or the
    # bounded bounce buffer used by pointer-only APIs. The kernel retains the
    # WSARecv/WSASend pointer until the completion packet is delivered, so the
    # op must keep that object reachable until terminal finish.
    buffer::Any
    @atomic active::Bool
end

mutable struct IocpRegistration
    fd::SysFD
    token::UInt64
    read_op::IocpOp
    write_op::IocpOp
    wait_on_success::Bool
    @atomic closing::Bool
end

mutable struct IocpBackendState <: BackendState
    port::Ptr{Cvoid}
    entries::Vector{OverlappedEntry}
    ready_events::Vector{PollEvent}
    by_fd::Dict{SysFD, IocpRegistration}
    by_ptr::Dict{Ptr{Cvoid}, IocpRegistration}
    zombies::Vector{IocpRegistration}
    @atomic wake_sig::UInt32
end

@inline function _socket_value(fd::SysFD)::UInt
    return fd
end

@inline function _socket_handle(fd::SysFD)::Ptr{Cvoid}
    return Ptr{Cvoid}(_socket_value(fd))
end

@inline function _op_ptr(op::IocpOp)::Ptr{Cvoid}
    return Ptr{Cvoid}(Base.unsafe_convert(Ptr{Overlapped}, op.storage))
end

@inline function _iocp_backend(state::Poller)
    backend = state.backend_state
    backend isa IocpBackendState || return nothing
    return backend::IocpBackendState
end

@inline function _win_get_last_error()::UInt32
    return @win32_cconv ccall((:GetLastError, _KERNEL32), UInt32, ())
end

@inline function _wsa_get_last_error()::Int32
    return Int32(@win32_cconv ccall((:WSAGetLastError, _WS2_32), Cint, ()))
end

@inline function _map_win_errno(err::UInt32)::Int32
    err == _ERROR_INVALID_HANDLE && return Int32(Base.Libc.EBADF)
    err == _ERROR_INVALID_PARAMETER && return Int32(Base.Libc.EINVAL)
    err == _ERROR_NOT_ENOUGH_MEMORY && return Int32(Base.Libc.ENOMEM)
    err == _ERROR_NETNAME_DELETED && return Int32(Base.Libc.ECONNRESET)
    err == _ERROR_BROKEN_PIPE && return Int32(Base.Libc.EPIPE)
    err == _ERROR_IO_INCOMPLETE && return Int32(Base.Libc.EAGAIN)
    return Int32(Base.Libc.EIO)
end

@inline function _map_overlapped_errno(err::Int32)::Int32
    err == Int32(0) && return Int32(0)
    mapped = SocketOps._map_wsa_errno(err)
    mapped != Int32(Base.Libc.EIO) && return mapped
    return _map_win_errno(UInt32(err))
end

function _new_iocp_registration(fd::SysFD, token::UInt64)::IocpRegistration
    read_op = IocpOp(Ref(_ZERO_OVERLAPPED), PollMode.READ, token, IocpOpKind.PROBE_READ, nothing, nothing, false)
    write_op = IocpOp(Ref(_ZERO_OVERLAPPED), PollMode.WRITE, token, IocpOpKind.PROBE_WRITE, nothing, nothing, false)
    return IocpRegistration(fd, token, read_op, write_op, true, false)
end

@inline function _reset_overlapped!(op::IocpOp)
    op.storage[] = _ZERO_OVERLAPPED
    return nothing
end

@inline function _set_probe_kind!(op::IocpOp)
    op.kind = op.mode == PollMode.READ ? IocpOpKind.PROBE_READ : IocpOpKind.PROBE_WRITE
    op.request = nothing
    op.buffer = nothing
    return nothing
end

function _load_connectex_ptr(fd::SysFD)::Ptr{Cvoid}
    ptr = _CONNECTEX_PTR[]
    ptr != C_NULL && return ptr
    lock(_CONNECTEX_LOCK)
    try
        ptr = _CONNECTEX_PTR[]
        ptr != C_NULL && return ptr
        guid_ref = Ref(_WSAID_CONNECTEX)
        out_ref = Ref{Ptr{Cvoid}}(C_NULL)
        bytes_ref = Ref{UInt32}(UInt32(0))
        rc = GC.@preserve guid_ref out_ref bytes_ref begin
            @gcsafe_win32_ccall _WS2_32.WSAIoctl(
                _socket_value(fd)::UInt,
                _SIO_GET_EXTENSION_FUNCTION_POINTER::UInt32,
                guid_ref::Ref{Guid},
                UInt32(sizeof(Guid))::UInt32,
                out_ref::Ref{Ptr{Cvoid}},
                UInt32(sizeof(Ptr{Cvoid}))::UInt32,
                bytes_ref::Ref{UInt32},
                C_NULL::Ptr{Cvoid},
                C_NULL::Ptr{Cvoid},
            )::Cint
        end
        rc == 0 || return C_NULL
        _CONNECTEX_PTR[] = out_ref[]
        return out_ref[]
    finally
        unlock(_CONNECTEX_LOCK)
    end
end

@inline function _wsagetoverlappedresult_bytes(fd::SysFD, op::IocpOp)::Tuple{UInt32, Int32}
    bytes_ref = Ref{UInt32}(UInt32(0))
    flags_ref = Ref{UInt32}(UInt32(0))
    ok = GC.@preserve op bytes_ref flags_ref begin
        @gcsafe_win32_ccall _WS2_32.WSAGetOverlappedResult(
            _socket_value(fd)::UInt,
            Base.unsafe_convert(Ptr{Overlapped}, op.storage)::Ptr{Overlapped},
            bytes_ref::Ref{UInt32},
            Int32(0)::Int32,
            flags_ref::Ref{UInt32},
        )::Int32
    end
    ok != 0 && return bytes_ref[], Int32(0)
    raw = _wsa_get_last_error()
    return UInt32(0), _map_overlapped_errno(raw)
end

@inline function _wsagetoverlappedresult(fd::SysFD, op::IocpOp)::Int32
    _, errno = _wsagetoverlappedresult_bytes(fd, op)
    return errno
end

@inline function _clear_iocp_op!(op::IocpOp)
    @atomic :release op.active = false
    _set_probe_kind!(op)
    _reset_overlapped!(op)
    return nothing
end

function _socket_can_skip_completion_port_on_success(fd::SysFD)::Bool
    info_ref = Ref{WSAProtocolInfo}()
    size_ref = Ref{Cint}(Cint(sizeof(WSAProtocolInfo)))
    rc = GC.@preserve info_ref size_ref begin
        @win32_cconv ccall(
            (:getsockopt, _WS2_32),
            Cint,
            (UInt, Cint, Cint, Ptr{UInt8}, Ref{Cint}),
            _socket_value(fd),
            _SOL_SOCKET,
            _SO_PROTOCOL_INFOW,
            Ptr{UInt8}(Base.unsafe_convert(Ptr{WSAProtocolInfo}, info_ref)),
            size_ref,
        )
    end
    rc == 0 || return false
    return (info_ref[].service_flags1 & _XP1_IFS_HANDLES) != 0
end

function _maybe_set_completion_modes!(fd::SysFD)::Bool
    modes = UInt8(_FILE_SKIP_SET_EVENT_ON_HANDLE)
    if _socket_can_skip_completion_port_on_success(fd)
        modes |= _FILE_SKIP_COMPLETION_PORT_ON_SUCCESS
    end
    ok = @gcsafe_win32_ccall _KERNEL32.SetFileCompletionNotificationModes(
        _socket_handle(fd)::Ptr{Cvoid},
        modes::UInt8,
    )::Int32
    if ok != 0 && (modes & _FILE_SKIP_COMPLETION_PORT_ON_SUCCESS) != 0
        return false
    end
    return true
end

@inline function _registration_has_active(reg::IocpRegistration)::Bool
    return (@atomic :acquire reg.read_op.active) || (@atomic :acquire reg.write_op.active)
end

# Caller must hold `state.lock`: `by_ptr` and `zombies` are mutated by
# `_backend_open_fd!`/`_backend_close_fd!` under that lock, and a Dict delete
# or Vector resize racing those mutations is memory-unsafe.
function _cleanup_registration_if_done!(backend::IocpBackendState, reg::IocpRegistration)
    if !(@atomic :acquire reg.closing)
        return nothing
    end
    _registration_has_active(reg) && return nothing
    delete!(backend.by_ptr, _op_ptr(reg.read_op))
    delete!(backend.by_ptr, _op_ptr(reg.write_op))
    idx = findfirst(x -> x === reg, backend.zombies)
    idx === nothing || deleteat!(backend.zombies, idx)
    return nothing
end

"""
Request cancellation of an active overlapped operation.

The return value says whether a completion packet is still owed and must be
drained, not whether `CancelIoEx` itself found and canceled the request.
`ERROR_NOT_FOUND` can mean that the operation has completed and its packet is
already queued (or dequeued by the poller while it waits for `state.lock`).
Only the completion consumer may clear `active`; until then the OVERLAPPED and
its buffer roots must remain live and the storage must not be reused.
"""
function _cancel_iocp_op!(reg::IocpRegistration, op::IocpOp; strict::Bool = false)::Bool
    (@atomic :acquire op.active) || return false
    ok = @gcsafe_win32_ccall _KERNEL32.CancelIoEx(
        _socket_handle(reg.fd)::Ptr{Cvoid},
        _op_ptr(op)::Ptr{Cvoid},
    )::Int32
    if ok == 0
        err = _win_get_last_error()
        if err == _ERROR_NOT_FOUND
            # No request remains cancellable, but the completion packet is
            # still the lifetime/reuse fence. In particular, GQCSEx may already
            # have dequeued it while the poller is blocked on `state.lock`.
            return true
        end
        # Ordinary deadline/close cancellation keeps waiting for terminal
        # completion even if cancellation itself failed. During global backend
        # teardown, however, there may be no future event capable of completing
        # the operation. Surface that failure before closing the port or
        # dropping any roots; shutdown! deliberately leaves waiters parked in
        # this case, preserving raw-pointer callers' GC.@preserve scopes.
        strict && throw(SystemError("CancelIoEx", Int(_map_win_errno(err))))
    end
    return true
end

function _submit_iocp_op!(
        registration::Registration,
        reg::IocpRegistration,
        op::IocpOp;
        ptr::Ptr{UInt8}=Ptr{UInt8}(C_NULL),
        nbytes::UInt32=UInt32(0),
        kind::Union{Nothing, IocpOpKind.T}=nothing,
        request::IocpRequest=nothing,
        buffer=nothing,
    )::Int32
    _, ok = @atomicreplace(op.active, false => true)
    ok || return Int32(Base.Libc.EALREADY)
    if (kind == IocpOpKind.READ || kind == IocpOpKind.WRITE ||
            kind == IocpOpKind.RECVFROM || kind == IocpOpKind.SENDTO) && buffer === nothing
        # An existing operation must win with EALREADY before validating the
        # next request. The read/write wrappers clear a newly failed
        # submission, so returning EINVAL for an already-active op would reset
        # live OVERLAPPED storage before its completion packet is consumed.
        _clear_iocp_op!(op)
        return Int32(Base.Libc.EINVAL)
    end
    if kind !== nothing
        op.kind = kind::IocpOpKind.T
        op.request = request
        # Root the READ/WRITE data buffer (`nothing` for probes/connect/accept,
        # which either carry no buffer or root it through `request`).
        op.buffer = buffer
    end
    _reset_overlapped!(op)
    rc = Cint(-1)
    if op.kind == IocpOpKind.PROBE_READ || op.kind == IocpOpKind.PROBE_WRITE
        wsabuf = Ref(WSABUF(UInt32(0), Ptr{UInt8}(C_NULL)))
        bytes = Ref{UInt32}(UInt32(0))
        flags = Ref{UInt32}(UInt32(0))
        rc = GC.@preserve op wsabuf bytes flags begin
            if op.mode == PollMode.READ
                @gcsafe_win32_ccall _WS2_32.WSARecv(
                    _socket_value(reg.fd)::UInt,
                    wsabuf::Ref{WSABUF},
                    UInt32(1)::UInt32,
                    bytes::Ref{UInt32},
                    flags::Ref{UInt32},
                    _op_ptr(op)::Ptr{Cvoid},
                    C_NULL::Ptr{Cvoid},
                )::Cint
            else
                @gcsafe_win32_ccall _WS2_32.WSASend(
                    _socket_value(reg.fd)::UInt,
                    wsabuf::Ref{WSABUF},
                    UInt32(1)::UInt32,
                    bytes::Ref{UInt32},
                    UInt32(0)::UInt32,
                    _op_ptr(op)::Ptr{Cvoid},
                    C_NULL::Ptr{Cvoid},
                )::Cint
            end
        end
    elseif op.kind == IocpOpKind.READ
        wsabuf = Ref(WSABUF(nbytes, ptr))
        bytes = Ref{UInt32}(UInt32(0))
        flags = Ref{UInt32}(UInt32(0))
        rc = GC.@preserve op wsabuf bytes flags begin
            @gcsafe_win32_ccall _WS2_32.WSARecv(
                _socket_value(reg.fd)::UInt,
                wsabuf::Ref{WSABUF},
                UInt32(1)::UInt32,
                bytes::Ref{UInt32},
                flags::Ref{UInt32},
                _op_ptr(op)::Ptr{Cvoid},
                C_NULL::Ptr{Cvoid},
            )::Cint
        end
    elseif op.kind == IocpOpKind.WRITE
        wsabuf = Ref(WSABUF(nbytes, ptr))
        bytes = Ref{UInt32}(UInt32(0))
        rc = GC.@preserve op wsabuf bytes begin
            @gcsafe_win32_ccall _WS2_32.WSASend(
                _socket_value(reg.fd)::UInt,
                wsabuf::Ref{WSABUF},
                UInt32(1)::UInt32,
                bytes::Ref{UInt32},
                UInt32(0)::UInt32,
                _op_ptr(op)::Ptr{Cvoid},
                C_NULL::Ptr{Cvoid},
            )::Cint
        end
    elseif op.kind == IocpOpKind.RECVFROM
        request = op.request
        request isa IocpRecvFromRequest || throw(ArgumentError("missing RecvFrom request"))
        wsabuf = Ref(WSABUF(nbytes, ptr))
        bytes = Ref{UInt32}(UInt32(0))
        flags = Ref{UInt32}(UInt32(0))
        addrbuf = request.addrbuf
        addrlen = request.addrlen
        addrlen[] = Cint(length(addrbuf))
        rc = GC.@preserve op wsabuf bytes flags addrbuf addrlen begin
            @gcsafe_win32_ccall _WS2_32.WSARecvFrom(
                _socket_value(reg.fd)::UInt,
                wsabuf::Ref{WSABUF},
                UInt32(1)::UInt32,
                bytes::Ref{UInt32},
                flags::Ref{UInt32},
                pointer(addrbuf)::Ptr{UInt8},
                Base.unsafe_convert(Ptr{Cint}, addrlen)::Ptr{Cint},
                _op_ptr(op)::Ptr{Cvoid},
                C_NULL::Ptr{Cvoid},
            )::Cint
        end
    elseif op.kind == IocpOpKind.SENDTO
        request = op.request
        request isa IocpSendToRequest || throw(ArgumentError("missing SendTo request"))
        wsabuf = Ref(WSABUF(nbytes, ptr))
        bytes = Ref{UInt32}(UInt32(0))
        addrbuf = request.addrbuf
        rc = GC.@preserve op wsabuf bytes addrbuf begin
            @gcsafe_win32_ccall _WS2_32.WSASendTo(
                _socket_value(reg.fd)::UInt,
                wsabuf::Ref{WSABUF},
                UInt32(1)::UInt32,
                bytes::Ref{UInt32},
                UInt32(0)::UInt32,
                pointer(addrbuf)::Ptr{UInt8},
                Cint(length(addrbuf))::Cint,
                _op_ptr(op)::Ptr{Cvoid},
                C_NULL::Ptr{Cvoid},
            )::Cint
        end
    elseif op.kind == IocpOpKind.CONNECT
        request = op.request
        request isa IocpConnectRequest || throw(ArgumentError("missing ConnectEx request"))
        connectex_ptr = _load_connectex_ptr(reg.fd)
        if connectex_ptr == C_NULL
            mapped = _map_overlapped_errno(_wsa_get_last_error())
            _clear_iocp_op!(op)
            return mapped
        end
        bytes_ref = Ref{UInt32}(UInt32(0))
        addrbuf = request.addrbuf
        rc = GC.@preserve op addrbuf bytes_ref begin
            @win32_cconv ccall(
                connectex_ptr,
                Int32,
                (UInt, Ptr{Cvoid}, Cint, Ptr{UInt8}, UInt32, Ref{UInt32}, Ptr{Cvoid}),
                _socket_value(reg.fd),
                pointer(addrbuf),
                request.addrlen,
                C_NULL,
                UInt32(0),
                bytes_ref,
                _op_ptr(op),
            )
        end
    else
        request = op.request
        request isa IocpAcceptRequest || throw(ArgumentError("missing AcceptEx request"))
        bytes_ref = Ref{UInt32}(UInt32(0))
        addrbuf = request.addrbuf
        rc = GC.@preserve op addrbuf bytes_ref begin
            @gcsafe_win32_ccall _MSWSOCK.AcceptEx(
                _socket_value(reg.fd)::UInt,
                _socket_value(request.acceptfd)::UInt,
                pointer(addrbuf)::Ptr{UInt8},
                UInt32(0)::UInt32,
                UInt32(length(addrbuf) ÷ 2)::UInt32,
                UInt32(length(addrbuf) ÷ 2)::UInt32,
                bytes_ref::Ref{UInt32},
                _op_ptr(op)::Ptr{Cvoid},
            )::Int32
        end
    end
    if op.kind == IocpOpKind.PROBE_READ || op.kind == IocpOpKind.PROBE_WRITE
        if rc == 0
            reg.wait_on_success && return Int32(0)
            @atomic :release op.active = false
            _notify_registration!(registration, op.mode)
            return Int32(0)
        end
        err = _wsa_get_last_error()
        if err == _ERROR_IO_PENDING
            return Int32(0)
        end
        @atomic :release op.active = false
        if err == _WSAEWOULDBLOCK || err == _WSAEINPROGRESS || err == _WSAEALREADY || err == _WSAENOTCONN
            # No operation was queued, so no completion can wake this waiter.
            # Retry the socket operation without reporting an error or EOF.
            _notify_registration!(registration, op.mode)
            return Int32(0)
        end
        @atomic :release registration.event_err = true
        _notify_registration!(registration, op.mode)
        return Int32(0)
    end
    if op.kind == IocpOpKind.READ || op.kind == IocpOpKind.WRITE ||
            op.kind == IocpOpKind.RECVFROM || op.kind == IocpOpKind.SENDTO
        # WSARecv/WSASend/WSARecvFrom/WSASendTo return 0 on synchronous
        # success, unlike the ConnectEx/AcceptEx BOOL convention handled below.
        if rc == 0
            reg.wait_on_success && return Int32(0)
            @atomic :release op.active = false
            _notify_registration!(registration, op.mode)
            return Int32(0)
        end
        err = _wsa_get_last_error()
        if err == _ERROR_IO_PENDING
            return Int32(0)
        end
        @atomic :release op.active = false
        _clear_iocp_op!(op)
        return _map_overlapped_errno(err)
    end
    if rc != 0
        reg.wait_on_success && return Int32(0)
        @atomic :release op.active = false
        _notify_registration!(registration, op.mode)
        return Int32(0)
    end
    err = _wsa_get_last_error()
    if err == _ERROR_IO_PENDING
        return Int32(0)
    end
    @atomic :release op.active = false
    _clear_iocp_op!(op)
    return _map_overlapped_errno(err)
end

function _iocp_op_for_mode(reg::IocpRegistration, mode::PollMode.T)::IocpOp
    mode == PollMode.READ && return reg.read_op
    mode == PollMode.WRITE && return reg.write_op
    throw(ArgumentError("invalid IOCP mode"))
end

function _lookup_iocp_registration(
        state::Poller,
        registration::Registration,
    )::Union{Nothing, IocpRegistration}
    (@atomic :acquire state.running) || return nothing
    # Validate object identity, not only fd/token. Poller generations restart
    # their token counter, so an old waiter must never alias a new registration
    # after shutdown/re-init happens to reuse both values.
    get(state.registrations_by_token, registration.token, nothing) === registration || return nothing
    get(state.registrations, registration.fd, nothing) === registration || return nothing
    backend = _iocp_backend(state)
    backend === nothing && return nothing
    reg = get(backend.by_fd, registration.fd, nothing)
    reg === nothing && return nothing
    reg.token == registration.token || return nothing
    return reg
end

function _finish_iocp_mode!(registration::Registration, mode::PollMode.T)::Int32
    _, errno = _finish_iocp_mode_with_bytes!(registration, mode)
    return errno
end

function _finish_iocp_mode_with_bytes!(registration::Registration, mode::PollMode.T)::Tuple{UInt32, Int32}
    isassigned(POLLER) || return UInt32(0), Int32(Base.Libc.EBADF)
    state = POLLER[]
    lock(state.lock)
    try
        reg = _lookup_iocp_registration(state, registration)
        reg === nothing && return UInt32(0), Int32(Base.Libc.EBADF)
        op = _iocp_op_for_mode(reg, mode)
        # `active` is the completion-packet fence. Even if
        # WSAGetOverlappedResult could already report a terminal result, the
        # OVERLAPPED cannot be reset or reused until GQCS[Ex] has consumed its
        # packet and published active=false.
        (@atomic :acquire op.active) &&
            return UInt32(0), Int32(Base.Libc.EAGAIN)
        bytes, result = _wsagetoverlappedresult_bytes(registration.fd, op)
        if result != Int32(Base.Libc.EAGAIN)
            _clear_iocp_op!(op)
        end
        return bytes, result
    finally
        unlock(state.lock)
    end
end

function _iocp_mode_active(registration::Registration, mode::PollMode.T)::Bool
    # An unavailable registration is not evidence of terminal I/O: shutdown
    # publishes running=false and clears the runtime maps before its synchronous
    # IOCP drain. Be conservative so raw-pointer callers remain parked until
    # shutdown marks their PollState closing after backend teardown.
    isassigned(POLLER) || return true
    state = POLLER[]
    (@atomic :acquire state.running) || return true
    lock(state.lock)
    try
        reg = _lookup_iocp_registration(state, registration)
        reg === nothing && return true
        op = _iocp_op_for_mode(reg, mode)
        return @atomic :acquire op.active
    finally
        unlock(state.lock)
    end
end

function _iocp_cancel_mode!(registration::Registration, mode::PollMode.T)::Bool
    isassigned(POLLER) || return false
    state = POLLER[]
    (@atomic :acquire state.running) || return false
    canceled = false
    lock(state.lock)
    try
        reg = _lookup_iocp_registration(state, registration)
        reg === nothing && return false
        canceled = _cancel_iocp_op!(reg, _iocp_op_for_mode(reg, mode))
    finally
        unlock(state.lock)
    end
    return canceled
end

function _iocp_submit_read!(registration::Registration, ptr::Ptr{UInt8}, nbytes::UInt32, root=nothing)::Int32
    isassigned(POLLER) || return Int32(Base.Libc.ENOSYS)
    state = POLLER[]
    (@atomic :acquire state.running) || return Int32(Base.Libc.EBADF)
    errno = Int32(0)
    lock(state.lock)
    try
        reg = _lookup_iocp_registration(state, registration)
        reg === nothing && return Int32(Base.Libc.EBADF)
        op = reg.read_op
        errno = _submit_iocp_op!(registration, reg, op; ptr, nbytes, kind=IocpOpKind.READ, buffer=root)
        if errno != Int32(0) && errno != Int32(Base.Libc.EALREADY)
            _clear_iocp_op!(op)
        end
    finally
        unlock(state.lock)
    end
    return errno
end

function _iocp_finish_read!(registration::Registration)::Tuple{UInt32, Int32}
    return _finish_iocp_mode_with_bytes!(registration, PollMode.READ)
end

function _iocp_submit_write!(registration::Registration, ptr::Ptr{UInt8}, nbytes::UInt32, root=nothing)::Int32
    isassigned(POLLER) || return Int32(Base.Libc.ENOSYS)
    state = POLLER[]
    (@atomic :acquire state.running) || return Int32(Base.Libc.EBADF)
    errno = Int32(0)
    lock(state.lock)
    try
        reg = _lookup_iocp_registration(state, registration)
        reg === nothing && return Int32(Base.Libc.EBADF)
        op = reg.write_op
        errno = _submit_iocp_op!(registration, reg, op; ptr, nbytes, kind=IocpOpKind.WRITE, buffer=root)
        if errno != Int32(0) && errno != Int32(Base.Libc.EALREADY)
            _clear_iocp_op!(op)
        end
    finally
        unlock(state.lock)
    end
    return errno
end

function _iocp_finish_write!(registration::Registration)::Tuple{UInt32, Int32}
    return _finish_iocp_mode_with_bytes!(registration, PollMode.WRITE)
end

function _iocp_submit_recvfrom!(
        registration::Registration,
        ptr::Ptr{UInt8},
        nbytes::UInt32,
        root,
        request::IocpRecvFromRequest,
    )::Int32
    isassigned(POLLER) || return Int32(Base.Libc.ENOSYS)
    state = POLLER[]
    (@atomic :acquire state.running) || return Int32(Base.Libc.EBADF)
    errno = Int32(0)
    lock(state.lock)
    try
        reg = _lookup_iocp_registration(state, registration)
        reg === nothing && return Int32(Base.Libc.EBADF)
        op = reg.read_op
        errno = _submit_iocp_op!(registration, reg, op; ptr, nbytes, kind=IocpOpKind.RECVFROM, request=request, buffer=root)
        if errno != Int32(0) && errno != Int32(Base.Libc.EALREADY)
            _clear_iocp_op!(op)
        end
    finally
        unlock(state.lock)
    end
    return errno
end

function _iocp_submit_sendto!(
        registration::Registration,
        ptr::Ptr{UInt8},
        nbytes::UInt32,
        root,
        request::IocpSendToRequest,
    )::Int32
    isassigned(POLLER) || return Int32(Base.Libc.ENOSYS)
    state = POLLER[]
    (@atomic :acquire state.running) || return Int32(Base.Libc.EBADF)
    errno = Int32(0)
    lock(state.lock)
    try
        reg = _lookup_iocp_registration(state, registration)
        reg === nothing && return Int32(Base.Libc.EBADF)
        op = reg.write_op
        errno = _submit_iocp_op!(registration, reg, op; ptr, nbytes, kind=IocpOpKind.SENDTO, request=request, buffer=root)
        if errno != Int32(0) && errno != Int32(Base.Libc.EALREADY)
            _clear_iocp_op!(op)
        end
    finally
        unlock(state.lock)
    end
    return errno
end

function _iocp_submit_connect!(registration::Registration, addrbuf::Vector{UInt8}, addrlen::Int32)::Int32
    isassigned(POLLER) || return Int32(Base.Libc.ENOSYS)
    state = POLLER[]
    (@atomic :acquire state.running) || return Int32(Base.Libc.EBADF)
    errno = Int32(0)
    lock(state.lock)
    try
        reg = _lookup_iocp_registration(state, registration)
        reg === nothing && return Int32(Base.Libc.EBADF)
        op = reg.write_op
        request = IocpConnectRequest(addrbuf, addrlen)
        errno = _submit_iocp_op!(registration, reg, op; kind=IocpOpKind.CONNECT, request=request)
        if errno != Int32(0) && errno != Int32(Base.Libc.EALREADY)
            _clear_iocp_op!(op)
        end
    finally
        unlock(state.lock)
    end
    return errno
end

function _iocp_finish_connect!(registration::Registration)::Int32
    return _finish_iocp_mode!(registration, PollMode.WRITE)
end

function _iocp_submit_accept!(registration::Registration, acceptfd::SysFD, addrbuf::Vector{UInt8})::Int32
    isassigned(POLLER) || return Int32(Base.Libc.ENOSYS)
    state = POLLER[]
    (@atomic :acquire state.running) || return Int32(Base.Libc.EBADF)
    errno = Int32(0)
    lock(state.lock)
    try
        reg = _lookup_iocp_registration(state, registration)
        reg === nothing && return Int32(Base.Libc.EBADF)
        op = reg.read_op
        request = IocpAcceptRequest(acceptfd, addrbuf)
        errno = _submit_iocp_op!(registration, reg, op; kind=IocpOpKind.ACCEPT, request=request)
        if errno != Int32(0) && errno != Int32(Base.Libc.EALREADY)
            _clear_iocp_op!(op)
        end
    finally
        unlock(state.lock)
    end
    return errno
end

function _iocp_finish_accept!(registration::Registration)::Tuple{SysFD, Vector{UInt8}, Int32}
    isassigned(POLLER) || return INVALID_FD, UInt8[], Int32(Base.Libc.EBADF)
    state = POLLER[]
    request = nothing
    lock(state.lock)
    try
        reg = _lookup_iocp_registration(state, registration)
        reg === nothing && return INVALID_FD, UInt8[], Int32(Base.Libc.EBADF)
        request = reg.read_op.request
    finally
        unlock(state.lock)
    end
    request isa IocpAcceptRequest || return INVALID_FD, UInt8[], Int32(Base.Libc.EINVAL)
    errno = _finish_iocp_mode!(registration, PollMode.READ)
    return request.acceptfd, request.addrbuf, errno
end

function _backend_init!(state::Poller)::Int32
    port = @gcsafe_win32_ccall _KERNEL32.CreateIoCompletionPort(
        _INVALID_HANDLE_VALUE::Ptr{Cvoid},
        C_NULL::Ptr{Cvoid},
        UInt(0)::UInt,
        UInt32(0)::UInt32,
    )::Ptr{Cvoid}
    port == C_NULL && return _map_win_errno(_win_get_last_error())
    state.backend_state = IocpBackendState(
        port,
        Vector{OverlappedEntry}(undef, _MAX_IOCP_EVENTS),
        Vector{PollEvent}(undef, _MAX_IOCP_EVENTS),
        Dict{SysFD, IocpRegistration}(),
        Dict{Ptr{Cvoid}, IocpRegistration}(),
        IocpRegistration[],
        UInt32(0),
    )
    return Int32(0)
end

function _iocp_any_op_active(backend::IocpBackendState)::Bool
    for reg in values(backend.by_fd)
        _registration_has_active(reg) && return true
    end
    for reg in backend.zombies
        _registration_has_active(reg) && return true
    end
    return false
end

"""
Cancel and drain every in-flight overlapped op before the completion port is
torn down.

Closing the completion port does NOT cancel outstanding
WSARecv/WSASend/AcceptEx/ConnectEx operations: the kernel keeps ownership of
each submitted OVERLAPPED (and the associated data buffer) until its completion
packet is delivered. Those OVERLAPPED structures are rooted only by `by_fd` /
`by_ptr` / `zombies`, so if `_backend_close!` released them and closed the port
while the kernel could still post a late completion, the GC could reclaim the
storage and the kernel write would land in freed memory. Mirroring Go's
`fd_windows.go` teardown, this issues `CancelIoEx` for every op and then pumps
completions until the kernel no longer owns any OVERLAPPED.

Completions are pumped synchronously with `GetQueuedCompletionStatus` rather
than through the poller thread: `_backend_close!` only runs once the poller has
stopped (shutdown! reaches it strictly after `wait(state.shutdown_event)`, and
the init! failure path never started the thread), so nothing else dequeues from
the port and no `state.lock` is required — every Julia-task entry point gates on
`state.running`, which shutdown! publishes false under `state.lock` before the
wait, leaving this drain with exclusive access to the port and op state.

A zombie registration's socket handle may already be closed while its
completion packet is still unconsumed (possible only after poller failure).
`CancelIoEx` then fails with `ERROR_INVALID_HANDLE` and the strict throw
deliberately leaves the backend and every op root intact rather than reasoning
about a dead handle's remaining kernel ownership.
"""
function _drain_pending_ops_on_close!(backend::IocpBackendState)
    backend.port == C_NULL && return nothing
    for reg in values(backend.by_fd)
        _cancel_iocp_op!(reg, reg.read_op; strict = true)
        _cancel_iocp_op!(reg, reg.write_op; strict = true)
    end
    for reg in backend.zombies
        _cancel_iocp_op!(reg, reg.read_op; strict = true)
        _cancel_iocp_op!(reg, reg.write_op; strict = true)
    end
    bytes_ref = Ref{UInt32}(UInt32(0))
    key_ref = Ref{UInt}(UInt(0))
    ov_ref = Ref{Ptr{Cvoid}}(C_NULL)
    while _iocp_any_op_active(backend)
        ov_ref[] = C_NULL
        ok = GC.@preserve bytes_ref key_ref ov_ref begin
            @gcsafe_win32_ccall _KERNEL32.GetQueuedCompletionStatus(
                backend.port::Ptr{Cvoid},
                bytes_ref::Ref{UInt32},
                key_ref::Ref{UInt},
                ov_ref::Ref{Ptr{Cvoid}},
                _INFINITE::UInt32,
            )::Int32
        end
        ov = ov_ref[]
        if ov == C_NULL
            # A successful null-overlapped result is the residual wake packet.
            # With an infinite wait, a failed null result is a real API failure:
            # retain the backend and every operation root rather than freeing
            # memory that the kernel may still own.
            ok != 0 && continue
            throw(SystemError(
                "GetQueuedCompletionStatus",
                Int(_map_win_errno(_win_get_last_error())),
            ))
        end
        reg = get(backend.by_ptr, ov, nothing)
        if reg === nothing
            # Stale/foreign packets do not prove anything about the operations
            # still marked active; keep draining until each one is terminal.
            continue
        end
        if ov == _op_ptr(reg.read_op)
            @atomic :release reg.read_op.active = false
        elseif ov == _op_ptr(reg.write_op)
            @atomic :release reg.write_op.active = false
        end
    end
    return nothing
end

function _backend_close!(state::Poller)
    backend = _iocp_backend(state)
    if backend !== nothing
        if backend.port != C_NULL
            # Retire kernel ownership of every OVERLAPPED before closing the port
            # and dropping the registration objects the GC would otherwise free.
            _drain_pending_ops_on_close!(backend)
            _ = @gcsafe_win32_ccall _KERNEL32.CloseHandle(
                backend.port::Ptr{Cvoid},
            )::Int32
        end
    end
    state.backend_state = nothing
    return nothing
end

function _backend_open_fd!(
        state::Poller,
        fd::SysFD,
        mode::PollMode.T,
        token::UInt64,
    )::Int32
    _ = mode
    backend = _iocp_backend(state)
    backend === nothing && return Int32(Base.Libc.ENOSYS)
    associated = @gcsafe_win32_ccall _KERNEL32.CreateIoCompletionPort(
        _socket_handle(fd)::Ptr{Cvoid},
        backend.port::Ptr{Cvoid},
        UInt(token)::UInt,
        UInt32(0)::UInt32,
    )::Ptr{Cvoid}
    associated == C_NULL && return _map_win_errno(_win_get_last_error())
    reg = _new_iocp_registration(fd, token)
    reg.wait_on_success = _maybe_set_completion_modes!(fd)
    backend.by_fd[fd] = reg
    backend.by_ptr[_op_ptr(reg.read_op)] = reg
    backend.by_ptr[_op_ptr(reg.write_op)] = reg
    return Int32(0)
end

# IOCP has no persistent readiness interest: each wait submits a probe, so
# `arm_waiter!` must run its locked lifetime checks before calling the hook.
const _BACKEND_ARMS_WAITERS = true

# Called on the poller thread after it stopped on a backend failure. Pending
# overlapped operations still own their buffers, so cancel them and consume
# their completion packets before waiters may fail. Returns false, leaving the
# waiters parked, if that is not possible (for example the port itself broke).
function _backend_retire_ops_after_failure!(state::Poller)::Bool
    backend = _iocp_backend(state)
    backend === nothing && return true
    try
        _drain_pending_ops_on_close!(backend)
    catch
        return false
    end
    return true
end

function _backend_arm_waiter!(state::Poller, registration::Registration, mode::PollMode.T)::Int32
    backend = _iocp_backend(state)
    backend === nothing && return Int32(Base.Libc.ENOSYS)
    reg = get(backend.by_fd, registration.fd, nothing)
    reg === nothing && return Int32(0)
    reg.token == registration.token || return Int32(0)
    if _mode_has_read(mode) && _mode_has_read(registration.mode)
        _submit_iocp_op!(registration, reg, reg.read_op; kind=IocpOpKind.PROBE_READ)
    end
    if _mode_has_write(mode) && _mode_has_write(registration.mode)
        _submit_iocp_op!(registration, reg, reg.write_op; kind=IocpOpKind.PROBE_WRITE)
    end
    return Int32(0)
end

function _backend_close_fd!(state::Poller, fd::SysFD)::Int32
    backend = _iocp_backend(state)
    backend === nothing && return Int32(Base.Libc.ENOSYS)
    reg = pop!(backend.by_fd, fd, nothing)
    reg === nothing && return Int32(0)
    @atomic :release reg.closing = true
    _cancel_iocp_op!(reg, reg.read_op)
    _cancel_iocp_op!(reg, reg.write_op)
    if _registration_has_active(reg)
        idx = findfirst(x -> x === reg, backend.zombies)
        idx === nothing && push!(backend.zombies, reg)
    else
        delete!(backend.by_ptr, _op_ptr(reg.read_op))
        delete!(backend.by_ptr, _op_ptr(reg.write_op))
    end
    return Int32(0)
end

function _backend_wake!(state::Poller)::Int32
    backend = _iocp_backend(state)
    backend === nothing && return Int32(Base.Libc.ENOSYS)
    _, ok = @atomicreplace(backend.wake_sig, UInt32(0) => UInt32(1))
    ok || return Int32(0)
    posted = @gcsafe_win32_ccall _KERNEL32.PostQueuedCompletionStatus(
        backend.port::Ptr{Cvoid},
        UInt32(0)::UInt32,
        _WAKE_KEY::UInt,
        C_NULL::Ptr{Cvoid},
    )::Int32
    if posted == 0
        @atomic :release backend.wake_sig = UInt32(0)
        return _map_win_errno(_win_get_last_error())
    end
    return Int32(0)
end

@inline function _iocp_timeout_ms(delay_ns::Int64)::UInt32
    if delay_ns < 0
        return _INFINITE
    end
    if delay_ns == 0
        return UInt32(0)
    end
    if delay_ns < Int64(1_000_000)
        return UInt32(1)
    end
    if delay_ns < Int64(1_000_000_000_000_000)
        return UInt32(delay_ns ÷ Int64(1_000_000))
    end
    return UInt32(1_000_000_000)
end

function _backend_poll_once!(state::Poller, delay_ns::Int64)::Int32
    backend = _iocp_backend(state)
    backend === nothing && return Int32(Base.Libc.ENOSYS)
    entries = backend.entries
    removed = Ref{UInt32}(UInt32(0))
    wait_ms = _iocp_timeout_ms(delay_ns)
    ok = GC.@preserve entries removed begin
        @gcsafe_win32_ccall _KERNEL32.GetQueuedCompletionStatusEx(
            backend.port::Ptr{Cvoid},
            pointer(entries)::Ptr{OverlappedEntry},
            UInt32(length(entries))::UInt32,
            removed::Ref{UInt32},
            wait_ms::UInt32,
            Int32(0)::Int32,
        )::Int32
    end
    if ok == 0
        err = _win_get_last_error()
        err == UInt32(0) && return Int32(0)
        err == _WAIT_TIMEOUT && return Int32(0)
        !(@atomic :acquire state.running) && return Int32(0)
        return _map_win_errno(err)
    end
    n = Int(removed[])
    ready_events = backend.ready_events
    ready_count = 0
    for i in 1:n
        entry = entries[i]
        if entry.key == _WAKE_KEY && entry.overlapped == C_NULL
            # Reseau runs one dedicated poller thread, so once the wake packet is
            # consumed the coalescing latch must always be cleared. Leaving it set
            # after a zero-timeout poll can suppress the next real wake and strand
            # later timers or deadline updates behind an infinite GQCS wait.
            @atomic backend.wake_sig = UInt32(0)
            continue
        end
        entry.overlapped == C_NULL && continue
        # `by_ptr` and `zombies` are mutated by `_backend_open_fd!` /
        # `_backend_close_fd!` on Julia threads under `state.lock`; reading the
        # Dict here unlocked would race a rehash. Taking `state.lock` on the
        # poller thread cannot deadlock: every path that holds it (submit,
        # finish, cancel, register/deregister) only performs
        # bounded non-blocking work and never waits for poller progress while
        # holding the lock. The critical section below is brief and
        # allocation-free.
        token = UInt64(0)
        mode = PollMode.READ
        is_probe = false
        dispatch = false
        lock(state.lock)
        try
            reg = get(backend.by_ptr, entry.overlapped, nothing)
            if reg !== nothing
                op = if entry.overlapped == _op_ptr(reg.read_op)
                    reg.read_op
                elseif entry.overlapped == _op_ptr(reg.write_op)
                    reg.write_op
                else
                    nothing
                end
                if op !== nothing
                    # Capture identity fields before publishing `active = false`:
                    # clearing `active` licenses a resubmitting task to overwrite
                    # `op.kind`/`op.mode`/`op.token`/`op.request`, and the
                    # dispatch below runs after this lock is released.
                    token = op.token
                    mode = op.mode
                    is_probe = op.kind == IocpOpKind.PROBE_READ || op.kind == IocpOpKind.PROBE_WRITE
                    @atomic :release op.active = false
                    _cleanup_registration_if_done!(backend, reg)
                    dispatch = !(@atomic :acquire reg.closing)
                end
            end
        finally
            unlock(state.lock)
        end
        dispatch || continue
        status = UInt32(entry.internal & UInt(typemax(UInt32)))
        ready_count += 1
        ready_events[ready_count] = PollEvent(
            INVALID_FD,
            token,
            mode,
            is_probe && status != UInt32(0),
        )
    end
    # GQCSEx dequeues the whole batch atomically. Retire every corresponding
    # operation above before any waiter dispatch can throw; otherwise a later
    # entry could remain active even though its only completion packet was
    # already removed, causing shutdown's synchronous drain to wait forever.
    for i in 1:ready_count
        _dispatch_ready_event!(state, ready_events[i])
    end
    return Int32(0)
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

function _backend_open_fd!(state::Poller, fd::SysFD, mode::PollMode.T, token::UInt64)::Int32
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

function _backend_close_fd!(state::Poller, fd::SysFD)::Int32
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

function _iocp_submit_read!(registration::Registration, ptr::Ptr{UInt8}, nbytes::UInt32, root=nothing)::Int32
    _ = registration
    _ = ptr
    _ = nbytes
    _ = root
    return Int32(Base.Libc.ENOSYS)
end

function _iocp_finish_read!(registration::Registration)::Tuple{UInt32, Int32}
    _ = registration
    return UInt32(0), Int32(Base.Libc.ENOSYS)
end

function _iocp_submit_write!(registration::Registration, ptr::Ptr{UInt8}, nbytes::UInt32, root=nothing)::Int32
    _ = registration
    _ = ptr
    _ = nbytes
    _ = root
    return Int32(Base.Libc.ENOSYS)
end

function _iocp_finish_write!(registration::Registration)::Tuple{UInt32, Int32}
    _ = registration
    return UInt32(0), Int32(Base.Libc.ENOSYS)
end

function _iocp_mode_active(registration::Registration, mode::PollMode.T)::Bool
    _ = registration
    _ = mode
    return false
end

function _iocp_submit_connect!(registration::Registration, addrbuf::Vector{UInt8}, addrlen::Int32)::Int32
    _ = registration
    _ = addrbuf
    _ = addrlen
    return Int32(Base.Libc.ENOSYS)
end

function _iocp_finish_connect!(registration::Registration)::Int32
    _ = registration
    return Int32(Base.Libc.ENOSYS)
end

function _iocp_submit_accept!(registration::Registration, acceptfd::SysFD, addrbuf::Vector{UInt8})::Int32
    _ = registration
    _ = acceptfd
    _ = addrbuf
    return Int32(Base.Libc.ENOSYS)
end

function _iocp_finish_accept!(registration::Registration)::Tuple{SysFD, Vector{UInt8}, Int32}
    _ = registration
    return INVALID_FD, UInt8[], Int32(Base.Libc.ENOSYS)
end

function _iocp_cancel_mode!(registration::Registration, mode::PollMode.T)::Bool
    _ = registration
    _ = mode
    return false
end

end
