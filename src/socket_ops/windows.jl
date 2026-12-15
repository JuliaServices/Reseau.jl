# Windows socket syscall bindings used by `SocketOps`.
#
# This backend deliberately translates WinSock behavior into a POSIX-flavored
# contract so the rest of Reseau can share logic with the Unix implementations.
# The main adaptations are:
# - mapping WinSock and Win32 errors onto `Base.Libc` errno values
# - remembering non-blocking state in Julia because WinSock does not expose the
#   same `fcntl(F_GETFL)` style query API
# - configuring handles to be non-inheritable so they behave like CLOEXEC fds

const _WS2_32 = "Ws2_32"
const _MSWSOCK = "Mswsock"
const _KERNEL32 = "Kernel32"
const _SOCKET_ERROR = Cint(-1)
# FIONBIO is defined as an unsigned ioctl bit-pattern; preserve bits, then
# reinterpret as signed long for the ioctlsocket `cmd` parameter.
const _FIONBIO_BITS = UInt32(0x8004667e)
const _FIONBIO = reinterpret(Int32, _FIONBIO_BITS)
const _WSA_FLAG_OVERLAPPED = UInt32(0x01)
const _WSA_FLAG_NO_HANDLE_INHERIT = UInt32(0x80)
const _HANDLE_FLAG_INHERIT = UInt32(0x00000001)
const _ACCEPT_ADDRBUF_LEN = 128
const _SIO_GET_EXTENSION_FUNCTION_POINTER = UInt32(0xC8000006)
const _IPPROTO_UDP = Cint(17)

const _WSAEINTR = Int32(10004)
const _WSAEBADF = Int32(10009)
const _WSAEACCES = Int32(10013)
const _WSAEFAULT = Int32(10014)
const _WSAEINVAL = Int32(10022)
const _WSAEMFILE = Int32(10024)
const _WSAEWOULDBLOCK = Int32(10035)
const _WSAEINPROGRESS = Int32(10036)
const _WSAEALREADY = Int32(10037)
const _WSAENOTSOCK = Int32(10038)
const _WSAEDESTADDRREQ = Int32(10039)
const _WSAEMSGSIZE = Int32(10040)
const _WSAEPROTOTYPE = Int32(10041)
const _WSAENOPROTOOPT = Int32(10042)
const _WSAEPROTONOSUPPORT = Int32(10043)
const _WSAESOCKTNOSUPPORT = Int32(10044)
const _WSAEOPNOTSUPP = Int32(10045)
const _WSAEPFNOSUPPORT = Int32(10046)
const _WSAEAFNOSUPPORT = Int32(10047)
const _WSAEADDRINUSE = Int32(10048)
const _WSAEADDRNOTAVAIL = Int32(10049)
const _WSAENETDOWN = Int32(10050)
const _WSAENETUNREACH = Int32(10051)
const _WSAENETRESET = Int32(10052)
const _WSAECONNABORTED = Int32(10053)
const _WSAECONNRESET = Int32(10054)
const _WSAENOBUFS = Int32(10055)
const _WSAEISCONN = Int32(10056)
const _WSAENOTCONN = Int32(10057)
const _WSAESHUTDOWN = Int32(10058)
const _WSAETIMEDOUT = Int32(10060)
const _WSAECONNREFUSED = Int32(10061)
const _WSAEHOSTDOWN = Int32(10064)
const _WSAEHOSTUNREACH = Int32(10065)

const _ERROR_IO_PENDING = Int32(997)
const _ERROR_OPERATION_ABORTED = Int32(995)
const _ERROR_NETNAME_DELETED = UInt32(64)
const _ERROR_INVALID_PARAMETER = UInt32(87)
const _ERROR_NOT_ENOUGH_MEMORY = UInt32(8)
const _ERROR_INVALID_HANDLE = UInt32(6)
const _ERROR_NOT_SUPPORTED = UInt32(50)
const _SO_UPDATE_ACCEPT_CONTEXT = Cint(0x700b)
const _SO_UPDATE_CONNECT_CONTEXT = Cint(0x7010)
const _WSADATA_DESC_ZERO = ntuple(_ -> UInt8(0), 257)
const _WSADATA_STATUS_ZERO = ntuple(_ -> UInt8(0), 129)
const _ERRNO_ESOCKTNOSUPPORT = @static isdefined(Base.Libc, :ESOCKTNOSUPPORT) ? Int32(getfield(Base.Libc, :ESOCKTNOSUPPORT)) : Int32(Base.Libc.EPROTONOSUPPORT)
const _ERRNO_ESHUTDOWN = @static isdefined(Base.Libc, :ESHUTDOWN) ? Int32(getfield(Base.Libc, :ESHUTDOWN)) : Int32(Base.Libc.ENOTCONN)
const _ERRNO_EHOSTDOWN = @static isdefined(Base.Libc, :EHOSTDOWN) ? Int32(getfield(Base.Libc, :EHOSTDOWN)) : Int32(Base.Libc.EHOSTUNREACH)
const _ERRNO_ECANCELED = @static isdefined(Base.Libc, :ECANCELED) ? Int32(getfield(Base.Libc, :ECANCELED)) : Int32(Base.Libc.EINTR)

struct _SockAddrHeader
    sa_family::UInt16
end

struct _WSAData
    wVersion::UInt16
    wHighVersion::UInt16
    szDescription::NTuple{257, UInt8}
    szSystemStatus::NTuple{129, UInt8}
    iMaxSockets::UInt16
    iMaxUdpDg::UInt16
    lpVendorInfo::Ptr{UInt8}
end

struct Guid
    data1::UInt32
    data2::UInt16
    data3::UInt16
    data4::NTuple{8, UInt8}
end

struct WSABuf
    len::UInt32
    buf::Ptr{UInt8}
end

struct WSAMsg
    name::Ptr{Cvoid}
    namelen::Cint
    buffers::Ptr{WSABuf}
    buffercount::UInt32
    control::WSABuf
    flags::UInt32
end

const _WSAID_WSASENDMSG = Guid(
    0xa441e712,
    0x754f,
    0x43ca,
    (UInt8(0x84), UInt8(0xa7), UInt8(0x0d), UInt8(0xee), UInt8(0x44), UInt8(0xcf), UInt8(0x60), UInt8(0x6d)),
)

const _WSAID_WSARECVMSG = Guid(
    0xf689d7c8,
    0x6f1f,
    0x436b,
    (UInt8(0x8a), UInt8(0x53), UInt8(0xe5), UInt8(0x4f), UInt8(0xe3), UInt8(0x51), UInt8(0xc3), UInt8(0x22)),
)

const _winsock_lock = ReentrantLock()
const _winsock_initialized = Ref{Bool}(false)
const _winsock_init_pid = Ref{Int}(0)
const _fd_state_lock = ReentrantLock()
const _fd_nonblocking_state = Dict{SocketFD, Bool}()
const _sendrecvmsg_lock = ReentrantLock()
const _wsasendmsg_ptr = Ref{Ptr{Cvoid}}(C_NULL)
const _wsarecvmsg_ptr = Ref{Ptr{Cvoid}}(C_NULL)

@inline function _socket_value(fd::SocketFD)::UInt
    return fd
end

@inline function _socket_handle(fd::SocketFD)::Ptr{Cvoid}
    return Ptr{Cvoid}(_socket_value(fd))
end

@inline function _wsa_get_last_error()::Int32
    return Int32(@win32_cconv ccall((:WSAGetLastError, _WS2_32), Cint, ()))
end

@inline function _win_get_last_error()::UInt32
    return @win32_cconv ccall((:GetLastError, _KERNEL32), UInt32, ())
end

@inline function _map_win32_errno(err::UInt32)::Int32
    err == _ERROR_INVALID_HANDLE && return Int32(Base.Libc.EBADF)
    err == _ERROR_INVALID_PARAMETER && return Int32(Base.Libc.EINVAL)
    err == _ERROR_NOT_ENOUGH_MEMORY && return Int32(Base.Libc.ENOMEM)
    err == _ERROR_NOT_SUPPORTED && return Int32(Base.Libc.ENOSYS)
    err == _ERROR_NETNAME_DELETED && return Int32(Base.Libc.ECONNRESET)
    return Int32(Base.Libc.EIO)
end

@inline function _map_wsa_errno(err::Int32)::Int32
    err == Int32(0) && return Int32(0)
    err == _ERROR_IO_PENDING && return Int32(Base.Libc.EINPROGRESS)
    err == _ERROR_OPERATION_ABORTED && return _ERRNO_ECANCELED
    err == _WSAEINTR && return Int32(Base.Libc.EINTR)
    err == _WSAEBADF && return Int32(Base.Libc.EBADF)
    err == _WSAEACCES && return Int32(Base.Libc.EACCES)
    err == _WSAEFAULT && return Int32(Base.Libc.EFAULT)
    err == _WSAEINVAL && return Int32(Base.Libc.EINVAL)
    err == _WSAEMFILE && return Int32(Base.Libc.EMFILE)
    err == _WSAEWOULDBLOCK && return Int32(Base.Libc.EAGAIN)
    err == _WSAEINPROGRESS && return Int32(Base.Libc.EINPROGRESS)
    err == _WSAEALREADY && return Int32(Base.Libc.EALREADY)
    err == _WSAENOTSOCK && return Int32(Base.Libc.EBADF)
    err == _WSAEDESTADDRREQ && return Int32(Base.Libc.EDESTADDRREQ)
    err == _WSAEMSGSIZE && return Int32(Base.Libc.EMSGSIZE)
    err == _WSAEPROTOTYPE && return Int32(Base.Libc.EPROTOTYPE)
    err == _WSAENOPROTOOPT && return Int32(Base.Libc.ENOPROTOOPT)
    err == _WSAEPROTONOSUPPORT && return Int32(Base.Libc.EPROTONOSUPPORT)
    err == _WSAESOCKTNOSUPPORT && return _ERRNO_ESOCKTNOSUPPORT
    err == _WSAEOPNOTSUPP && return Int32(Base.Libc.EOPNOTSUPP)
    err == _WSAEPFNOSUPPORT && return Int32(Base.Libc.EAFNOSUPPORT)
    err == _WSAEAFNOSUPPORT && return Int32(Base.Libc.EAFNOSUPPORT)
    err == _WSAEADDRINUSE && return Int32(Base.Libc.EADDRINUSE)
    err == _WSAEADDRNOTAVAIL && return Int32(Base.Libc.EADDRNOTAVAIL)
    err == _WSAENETDOWN && return Int32(Base.Libc.ENETDOWN)
    err == _WSAENETUNREACH && return Int32(Base.Libc.ENETUNREACH)
    err == _WSAENETRESET && return Int32(Base.Libc.ENETRESET)
    err == _WSAECONNABORTED && return Int32(Base.Libc.ECONNABORTED)
    err == _WSAECONNRESET && return Int32(Base.Libc.ECONNRESET)
    err == _WSAENOBUFS && return Int32(Base.Libc.ENOBUFS)
    err == _WSAEISCONN && return Int32(Base.Libc.EISCONN)
    err == _WSAENOTCONN && return Int32(Base.Libc.ENOTCONN)
    err == _WSAESHUTDOWN && return _ERRNO_ESHUTDOWN
    err == _WSAETIMEDOUT && return Int32(Base.Libc.ETIMEDOUT)
    err == _WSAECONNREFUSED && return Int32(Base.Libc.ECONNREFUSED)
    err == _WSAEHOSTDOWN && return _ERRNO_EHOSTDOWN
    err == _WSAEHOSTUNREACH && return Int32(Base.Libc.EHOSTUNREACH)
    return Int32(Base.Libc.EIO)
end

function _throw_errno(op::AbstractString, errno::Int32)
    throw(SystemError(op, Int(errno)))
end

function _set_fd_nonblocking_state!(fd::SocketFD, enabled::Bool)
    lock(_fd_state_lock)
    try
        _fd_nonblocking_state[fd] = enabled
    finally
        unlock(_fd_state_lock)
    end
    return nothing
end

function _clear_fd_state!(fd::SocketFD)
    lock(_fd_state_lock)
    try
        delete!(_fd_nonblocking_state, fd)
    finally
        unlock(_fd_state_lock)
    end
    return nothing
end

function _fd_nonblocking_enabled(fd::SocketFD)::Bool
    lock(_fd_state_lock)
    try
        return get(() -> false, _fd_nonblocking_state, fd)
    finally
        unlock(_fd_state_lock)
    end
end

@inline function _cint_bits_u32(v::Cint)::UInt32
    return reinterpret(UInt32, Int32(v))
end

@inline function _msg_iov_count(msg::MsgHdr)::Int
    return Int(msg.msg_iovlen)
end

function _wsabufs_from_msghdr(msg::MsgHdr)::Vector{WSABuf}
    count = _msg_iov_count(msg)
    count < 0 && throw(ArgumentError("negative msg_iovlen"))
    count == 0 && return WSABuf[]
    msg.msg_iov == C_NULL && throw(ArgumentError("msg_iov must not be null when msg_iovlen > 0"))
    bufs = Vector{WSABuf}(undef, count)
    for i in 1:count
        iov = unsafe_load(msg.msg_iov, i)
        len = UInt32(min(iov.iov_len, Csize_t(typemax(UInt32))))
        bufs[i] = WSABuf(len, Ptr{UInt8}(iov.iov_base))
    end
    return bufs
end

@inline function _wsabuf_ptr(bufs::Vector{WSABuf})::Ptr{WSABuf}
    isempty(bufs) && return Ptr{WSABuf}(C_NULL)
    return pointer(bufs)
end

@inline function _control_wsabuf(msg::MsgHdr)::WSABuf
    len = UInt32(min(Csize_t(msg.msg_controllen), Csize_t(typemax(UInt32))))
    ptr = msg.msg_control == C_NULL ? Ptr{UInt8}(C_NULL) : Ptr{UInt8}(msg.msg_control)
    return WSABuf(len, ptr)
end

@inline function _wsamsg_from_msghdr(msg::MsgHdr, bufs::Vector{WSABuf}, flags::Cint)::WSAMsg
    return WSAMsg(
        msg.msg_name,
        Cint(msg.msg_namelen),
        _wsabuf_ptr(bufs),
        UInt32(length(bufs)),
        _control_wsabuf(msg),
        _cint_bits_u32(flags),
    )
end

function _store_wsamsg_back!(msg_ref::Ref{MsgHdr}, msg::MsgHdr, wsamsg::WSAMsg)
    msg_ref[] = MsgHdr(
        msg.msg_name,
        SockLen(wsamsg.namelen),
        msg.msg_iov,
        msg.msg_iovlen,
        msg.msg_control,
        SockLen(wsamsg.control.len),
        Cint(wsamsg.flags),
    )
    return nothing
end

function _load_extension_ptr!(sock::SocketFD, guid::Guid)::Ptr{Cvoid}
    guid_ref = Ref(guid)
    out_ref = Ref{Ptr{Cvoid}}(C_NULL)
    bytes_ref = Ref{UInt32}(UInt32(0))
    rc = GC.@preserve guid_ref out_ref bytes_ref begin
        @gcsafe_win32_ccall _WS2_32.WSAIoctl(
            _socket_value(sock)::UInt,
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
    return out_ref[]
end

const _SIO_UDP_CONNRESET = UInt32(0x9800000C)

"""
    set_udp_connreset!(sock, enabled)

Toggle delivery of `WSAECONNRESET` on a UDP socket. Windows reports ICMP
port-unreachable from *any* prior send as a reset on subsequent receives;
unconnected sockets disable this so one dead peer cannot poison a shared
socket, while connected sockets keep it so refused sends surface as errors.
"""
function set_udp_connreset!(sock::SocketFD, enabled::Bool)::Nothing
    in_ref = Ref{UInt32}(enabled ? UInt32(1) : UInt32(0))
    bytes_ref = Ref{UInt32}(UInt32(0))
    rc = GC.@preserve in_ref bytes_ref begin
        @gcsafe_win32_ccall _WS2_32.WSAIoctl(
            _socket_value(sock)::UInt,
            _SIO_UDP_CONNRESET::UInt32,
            in_ref::Ref{UInt32},
            UInt32(sizeof(UInt32))::UInt32,
            C_NULL::Ptr{Cvoid},
            UInt32(0)::UInt32,
            bytes_ref::Ref{UInt32},
            C_NULL::Ptr{Cvoid},
            C_NULL::Ptr{Cvoid},
        )::Cint
    end
    rc == 0 || _throw_errno("WSAIoctl(SIO_UDP_CONNRESET)", _map_wsa_errno(_wsa_get_last_error()))
    return nothing
end

function _load_sendrecvmsg_ptrs!()::Tuple{Ptr{Cvoid}, Ptr{Cvoid}}
    send_ptr = _wsasendmsg_ptr[]
    recv_ptr = _wsarecvmsg_ptr[]
    (send_ptr != C_NULL && recv_ptr != C_NULL) && return send_ptr, recv_ptr
    lock(_sendrecvmsg_lock)
    try
        send_ptr = _wsasendmsg_ptr[]
        recv_ptr = _wsarecvmsg_ptr[]
        if send_ptr != C_NULL && recv_ptr != C_NULL
            return send_ptr, recv_ptr
        end
        sock = open_socket(AF_INET, SOCK_DGRAM, _IPPROTO_UDP)
        try
            recv_ptr = _load_extension_ptr!(sock, _WSAID_WSARECVMSG)
            send_ptr = _load_extension_ptr!(sock, _WSAID_WSASENDMSG)
        finally
            close_socket_nothrow(sock)
        end
        recv_ptr == C_NULL && _throw_errno("WSAIoctl(WSARecvMsg)", _map_wsa_errno(_wsa_get_last_error()))
        send_ptr == C_NULL && _throw_errno("WSAIoctl(WSASendMsg)", _map_wsa_errno(_wsa_get_last_error()))
        _wsarecvmsg_ptr[] = recv_ptr
        _wsasendmsg_ptr[] = send_ptr
        return send_ptr, recv_ptr
    finally
        unlock(_sendrecvmsg_lock)
    end
end

function _recv_msg_simple!(fd::SocketFD, msg_ref::Ref{MsgHdr}, flags::Cint)::Cssize_t
    msg = msg_ref[]
    bufs = _wsabufs_from_msghdr(msg)
    bytes_ref = Ref{UInt32}(UInt32(0))
    flags_ref = Ref{UInt32}(_cint_bits_u32(flags))
    n = GC.@preserve bufs bytes_ref flags_ref begin
        @win32_cconv ccall(
            (:WSARecv, _WS2_32),
            Cint,
            (UInt, Ptr{WSABuf}, UInt32, Ref{UInt32}, Ref{UInt32}, Ptr{Cvoid}, Ptr{Cvoid}),
            _socket_value(fd),
            _wsabuf_ptr(bufs),
            UInt32(length(bufs)),
            bytes_ref,
            flags_ref,
            C_NULL,
            C_NULL,
        )
    end
    n == _SOCKET_ERROR && return Cssize_t(-1)
    msg_ref[] = MsgHdr(
        msg.msg_name,
        msg.msg_namelen,
        msg.msg_iov,
        msg.msg_iovlen,
        msg.msg_control,
        msg.msg_controllen,
        Cint(flags_ref[]),
    )
    return Cssize_t(bytes_ref[])
end

function _send_msg_simple!(fd::SocketFD, msg_ref::Ref{MsgHdr}, flags::Cint)::Cssize_t
    msg = msg_ref[]
    bufs = _wsabufs_from_msghdr(msg)
    bytes_ref = Ref{UInt32}(UInt32(0))
    n = GC.@preserve bufs bytes_ref begin
        @win32_cconv ccall(
            (:WSASend, _WS2_32),
            Cint,
            (UInt, Ptr{WSABuf}, UInt32, Ref{UInt32}, UInt32, Ptr{Cvoid}, Ptr{Cvoid}),
            _socket_value(fd),
            _wsabuf_ptr(bufs),
            UInt32(length(bufs)),
            bytes_ref,
            _cint_bits_u32(flags),
            C_NULL,
            C_NULL,
        )
    end
    n == _SOCKET_ERROR && return Cssize_t(-1)
    return Cssize_t(bytes_ref[])
end

function _recv_msg_ext!(fd::SocketFD, msg_ref::Ref{MsgHdr}, flags::Cint)::Cssize_t
    _, recv_ptr = _load_sendrecvmsg_ptrs!()
    msg = msg_ref[]
    bufs = _wsabufs_from_msghdr(msg)
    wmsg = Ref(_wsamsg_from_msghdr(msg, bufs, flags))
    bytes_ref = Ref{UInt32}(UInt32(0))
    n = GC.@preserve bufs wmsg bytes_ref begin
        @win32_cconv ccall(
            recv_ptr,
            Cint,
            (UInt, Ref{WSAMsg}, Ref{UInt32}, Ptr{Cvoid}, Ptr{Cvoid}),
            _socket_value(fd),
            wmsg,
            bytes_ref,
            C_NULL,
            C_NULL,
        )
    end
    n == _SOCKET_ERROR && return Cssize_t(-1)
    _store_wsamsg_back!(msg_ref, msg, wmsg[])
    return Cssize_t(bytes_ref[])
end

function _send_msg_ext!(fd::SocketFD, msg_ref::Ref{MsgHdr}, flags::Cint)::Cssize_t
    send_ptr, _ = _load_sendrecvmsg_ptrs!()
    msg = msg_ref[]
    bufs = _wsabufs_from_msghdr(msg)
    wmsg = Ref(_wsamsg_from_msghdr(msg, bufs, flags))
    bytes_ref = Ref{UInt32}(UInt32(0))
    n = GC.@preserve bufs wmsg bytes_ref begin
        @win32_cconv ccall(
            send_ptr,
            Cint,
            (UInt, Ref{WSAMsg}, UInt32, Ref{UInt32}, Ptr{Cvoid}, Ptr{Cvoid}),
            _socket_value(fd),
            wmsg,
            UInt32(0),
            bytes_ref,
            C_NULL,
            C_NULL,
        )
    end
    n == _SOCKET_ERROR && return Cssize_t(-1)
    return Cssize_t(bytes_ref[])
end

"""
    ensure_winsock!()

Initialize WinSock for the current process if it has not already been started.

This is safe to call repeatedly. The per-process pid check matters because a
Julia process can fork in ways that invalidate the inherited WinSock state.
"""
function ensure_winsock!()
    pid = Base.getpid()
    if _winsock_initialized[] && _winsock_init_pid[] == pid
        return nothing
    end
    lock(_winsock_lock)
    try
        if _winsock_initialized[] && _winsock_init_pid[] == pid
            return nothing
        end
        wsa_data = Ref(_WSAData(
            UInt16(0),
            UInt16(0),
            _WSADATA_DESC_ZERO,
            _WSADATA_STATUS_ZERO,
            UInt16(0),
            UInt16(0),
            C_NULL,
        ))
        rc = @gcsafe_win32_ccall _WS2_32.WSAStartup(
            UInt16(0x0202)::UInt16,
            wsa_data::Ref{_WSAData},
        )::Cint
        rc == 0 || _throw_errno("WSAStartup", _map_wsa_errno(Int32(rc)))
        _winsock_initialized[] = true
        _winsock_init_pid[] = pid
    finally
        unlock(_winsock_lock)
    end
    return nothing
end

function last_error()::Int32
    return _map_wsa_errno(_wsa_get_last_error())
end

function fd_is_cloexec(fd::SocketFD)::Bool
    flags = Ref{UInt32}(UInt32(0))
    ok = @win32_cconv ccall((:GetHandleInformation, _KERNEL32), Int32, (Ptr{Cvoid}, Ref{UInt32}), _socket_handle(fd), flags)
    if ok == 0
        _throw_errno("GetHandleInformation", _map_win32_errno(_win_get_last_error()))
    end
    return (flags[] & _HANDLE_FLAG_INHERIT) == UInt32(0)
end

function fd_is_nonblocking(fd::SocketFD)::Bool
    return _fd_nonblocking_enabled(fd)
end

function set_close_on_exec!(fd::SocketFD)
    ok = @win32_cconv ccall(
        (:SetHandleInformation, _KERNEL32),
        Int32,
        (Ptr{Cvoid}, UInt32, UInt32),
        _socket_handle(fd),
        _HANDLE_FLAG_INHERIT,
        UInt32(0),
    )
    ok == 0 && _throw_errno("SetHandleInformation", _map_win32_errno(_win_get_last_error()))
    return nothing
end

"""
    set_nonblocking!(fd, enabled=true)

Toggle WinSock non-blocking mode and update the Julia-side bookkeeping used by
`fd_is_nonblocking`.
"""
function set_nonblocking!(fd::SocketFD, enabled::Bool = true)
    ensure_winsock!()
    arg = Ref{UInt32}(enabled ? UInt32(1) : UInt32(0))
    ret = @win32_cconv ccall((:ioctlsocket, _WS2_32), Cint, (UInt, Clong, Ref{UInt32}), _socket_value(fd), Clong(_FIONBIO), arg)
    ret == 0 || _throw_errno("ioctlsocket(FIONBIO)", _map_wsa_errno(_wsa_get_last_error()))
    _set_fd_nonblocking_state!(fd, enabled)
    return nothing
end

"""
    open_socket(family, sotype, proto=0) -> SocketFD

Create a WinSock socket configured for overlapped I/O, non-inheritable handle
semantics, and non-blocking operation.

`WSA_FLAG_NO_HANDLE_INHERIT` is required so the socket is never observable as
inheritable. This matches current Go rather than retrying without the atomic
creation guarantee.
"""
function open_socket(family::Integer, sotype::Integer, proto::Integer = 0)::SocketFD
    ensure_winsock!()
    raw_type = Cint(sotype)
    flags = UInt32(_WSA_FLAG_OVERLAPPED | _WSA_FLAG_NO_HANDLE_INHERIT)
    sock = @win32_cconv ccall(
        (:WSASocketW, _WS2_32),
        UInt,
        (Cint, Cint, Cint, Ptr{Cvoid}, UInt32, UInt32),
        Cint(family),
        raw_type,
        Cint(proto),
        C_NULL,
        UInt32(0),
        flags,
    )
    sock == INVALID_SOCKET && _throw_errno("socket", _map_wsa_errno(_wsa_get_last_error()))
    fd = sock
    try
        set_nonblocking!(fd, true)
    catch
        close_socket_nothrow(fd)
        rethrow()
    end
    return fd
end

"""
    close_socket_nothrow(fd) -> Int32

Best-effort close that mirrors the Unix backends: return `0` for success or
consumed close errors, and return `EBADF` only when the socket handle was
already invalid.
"""
function close_socket_nothrow(fd::SocketFD)::Int32
    _clear_fd_state!(fd)
    ret = @gcsafe_win32_ccall _WS2_32.closesocket(
        _socket_value(fd)::UInt,
    )::Cint
    ret == 0 && return Int32(0)
    errno = _map_wsa_errno(_wsa_get_last_error())
    errno == Int32(Base.Libc.EBADF) && return errno
    return Int32(0)
end

function close_socket(fd::SocketFD)
    errno = close_socket_nothrow(fd)
    errno == Int32(0) && return nothing
    _throw_errno("closesocket", errno)
end

function bind_socket(fd::SocketFD, addr::SockAddrIn)
    addr_ref = Ref(addr)
    GC.@preserve addr_ref begin
        bind_socket(fd, Base.unsafe_convert(Ptr{Cvoid}, addr_ref), SockLen(sizeof(SockAddrIn)))
    end
    return nothing
end

function bind_socket(fd::SocketFD, addr::SockAddrIn6)
    addr_ref = Ref(addr)
    GC.@preserve addr_ref begin
        bind_socket(fd, Base.unsafe_convert(Ptr{Cvoid}, addr_ref), SockLen(sizeof(SockAddrIn6)))
    end
    return nothing
end

function bind_socket(fd::SocketFD, addr::Ptr{Cvoid}, addrlen::SockLen)
    ret = @gcsafe_win32_ccall _WS2_32.bind(
        _socket_value(fd)::UInt,
        addr::Ptr{Cvoid},
        Cint(addrlen)::Cint,
    )::Cint
    ret == 0 && return nothing
    _throw_errno("bind", _map_wsa_errno(_wsa_get_last_error()))
end

function listen_socket(fd::SocketFD, backlog::Integer)
    ret = @gcsafe_win32_ccall _WS2_32.listen(
        _socket_value(fd)::UInt,
        Cint(backlog)::Cint,
    )::Cint
    ret == 0 && return nothing
    _throw_errno("listen", _map_wsa_errno(_wsa_get_last_error()))
end

function connect_socket(fd::SocketFD, addr::SockAddrIn)::Int32
    addr_ref = Ref(addr)
    GC.@preserve addr_ref begin
        return connect_socket(fd, Base.unsafe_convert(Ptr{Cvoid}, addr_ref), SockLen(sizeof(SockAddrIn)))
    end
end

function connect_socket(fd::SocketFD, addr::SockAddrIn6)::Int32
    addr_ref = Ref(addr)
    GC.@preserve addr_ref begin
        return connect_socket(fd, Base.unsafe_convert(Ptr{Cvoid}, addr_ref), SockLen(sizeof(SockAddrIn6)))
    end
end

"""
    connect_socket(fd, addr::Ptr{Cvoid}, addrlen::SockLen) -> Int32

Attempt one non-blocking WinSock connect and return a POSIX-like errno code.

WinSock reports deferred completion as `WSAEWOULDBLOCK`; this backend maps that
to `EINPROGRESS` so the transport layer can use the same poll-driven connect
completion path as it does on Unix.
"""
function connect_socket(fd::SocketFD, addr::Ptr{Cvoid}, addrlen::SockLen)::Int32
    ret = @gcsafe_win32_ccall "Ws2_32".connect(
        _socket_value(fd)::UInt,
        addr::Ptr{Cvoid},
        Cint(addrlen)::Cint,
    )::Cint
    ret == 0 && return Int32(0)
    err = _wsa_get_last_error()
    err == _WSAEWOULDBLOCK && return Int32(Base.Libc.EINPROGRESS)
    return _map_wsa_errno(err)
end

"""
    sockaddr_bytes(addr) -> Vector{UInt8}

Copy a sockaddr struct into a byte vector suitable for APIs like ConnectEx that
want raw address buffers instead of typed Julia structs.
"""
function sockaddr_bytes(addr::SockAddrIn)::Vector{UInt8}
    bytes = Vector{UInt8}(undef, sizeof(SockAddrIn))
    addr_ref = Ref(addr)
    GC.@preserve addr_ref bytes begin
        unsafe_copyto!(
            pointer(bytes),
            Ptr{UInt8}(Base.unsafe_convert(Ptr{SockAddrIn}, addr_ref)),
            sizeof(SockAddrIn),
        )
    end
    return bytes
end

function sockaddr_bytes(addr::SockAddrIn6)::Vector{UInt8}
    bytes = Vector{UInt8}(undef, sizeof(SockAddrIn6))
    addr_ref = Ref(addr)
    GC.@preserve addr_ref bytes begin
        unsafe_copyto!(
            pointer(bytes),
            Ptr{UInt8}(Base.unsafe_convert(Ptr{SockAddrIn6}, addr_ref)),
            sizeof(SockAddrIn6),
        )
    end
    return bytes
end

@inline function _decode_accept_peer(addrptr::Ptr{UInt8}, addrlen::SockLen)::AcceptPeer
    Int(addrlen) < sizeof(_SockAddrHeader) && return nothing
    header = unsafe_load(Ptr{_SockAddrHeader}(addrptr))
    family = Cint(header.sa_family)
    if family == AF_INET && Int(addrlen) >= sizeof(SockAddrIn)
        return unsafe_load(Ptr{SockAddrIn}(addrptr))
    end
    if family == AF_INET6 && Int(addrlen) >= sizeof(SockAddrIn6)
        return unsafe_load(Ptr{SockAddrIn6}(addrptr))
    end
    return nothing
end

"""
    try_accept_socket(fd) -> Tuple{SocketFD, AcceptPeer, Int32}

Perform one non-blocking WinSock `accept` attempt and return `(newfd, peer,
errno)`.

The returned child socket is normalized to the same invariants as Unix:
non-inheritable and non-blocking before it escapes to higher layers.

Plain `accept` has no `WSA_FLAG_NO_HANDLE_INHERIT` equivalent, so the child
handle is briefly inheritable until `set_close_on_exec!` runs
`SetHandleInformation`; that window is inherent to this fallback path. The
production IOCP accept path is atomic: `AcceptEx` (`iopoll/iocp.jl`) lands the
connection on a socket pre-created via `open_socket` with
`WSA_FLAG_NO_HANDLE_INHERIT`.
"""
function try_accept_socket(fd::SocketFD)::Tuple{SocketFD, AcceptPeer, Int32}
    addrbuf = Ref{NTuple{_ACCEPT_ADDRBUF_LEN, UInt8}}()
    addrlen = Ref{SockLen}(SockLen(_ACCEPT_ADDRBUF_LEN))
    new_sock = GC.@preserve addrbuf begin
        @gcsafe_win32_ccall "Ws2_32".accept(
            _socket_value(fd)::UInt,
            Base.unsafe_convert(Ptr{Cvoid}, addrbuf)::Ptr{Cvoid},
            addrlen::Ref{SockLen},
        )::UInt
    end
    if new_sock == INVALID_SOCKET
        return INVALID_SOCKET, nothing, _map_wsa_errno(_wsa_get_last_error())
    end
    newfd = new_sock
    try
        set_close_on_exec!(newfd)
        set_nonblocking!(newfd, true)
    catch err
        close_socket_nothrow(newfd)
        if err isa SystemError
            return INVALID_SOCKET, nothing, Int32(err.errnum)
        end
        rethrow(err)
    end
    peer = GC.@preserve addrbuf begin
        addrptr = Ptr{UInt8}(Base.unsafe_convert(Ptr{NTuple{_ACCEPT_ADDRBUF_LEN, UInt8}}, addrbuf))
        _decode_accept_peer(addrptr, addrlen[])
    end
    return newfd, peer, Int32(0)
end

function accept_socket(fd::SocketFD)::SocketFD
    newfd, _, errno = try_accept_socket(fd)
    is_valid_socket(newfd) && return newfd
    _throw_errno("accept", errno)
end

function _set_sockopt_ptr!(fd::SocketFD, optname::Cint, ptr::Ptr{UInt8}, optlen::Integer)
    ret = @win32_cconv ccall(
        (:setsockopt, _WS2_32),
        Cint,
        (UInt, Cint, Cint, Ptr{UInt8}, Cint),
        _socket_value(fd),
        SOL_SOCKET,
        optname,
        ptr,
        Cint(optlen),
    )
    ret == 0 && return nothing
    _throw_errno("setsockopt", _map_wsa_errno(_wsa_get_last_error()))
end

"""
    update_connect_context!(fd)

Finalize a socket that completed connection establishment through ConnectEx.

Windows requires `SO_UPDATE_CONNECT_CONTEXT` before APIs like `getsockname` and
`getpeername` reflect the connected state consistently.
"""
function update_connect_context!(fd::SocketFD)
    handle_ref = Ref{UInt}(_socket_value(fd))
    GC.@preserve handle_ref begin
        _set_sockopt_ptr!(
            fd,
            _SO_UPDATE_CONNECT_CONTEXT,
            Ptr{UInt8}(Base.unsafe_convert(Ptr{UInt}, handle_ref)),
            sizeof(UInt),
        )
    end
    return nothing
end

"""
    finish_accept_ex!(listener_fd, acceptfd, addrbuf) -> AcceptPeer

Finalize a socket accepted through AcceptEx and decode the remote peer address
from the AcceptEx scratch buffer.
"""
function finish_accept_ex!(listener_fd::SocketFD, acceptfd::SocketFD, addrbuf::Vector{UInt8})::AcceptPeer
    listener_ref = Ref{UInt}(_socket_value(listener_fd))
    GC.@preserve listener_ref begin
        _set_sockopt_ptr!(
            acceptfd,
            _SO_UPDATE_ACCEPT_CONTEXT,
            Ptr{UInt8}(Base.unsafe_convert(Ptr{UInt}, listener_ref)),
            sizeof(UInt),
        )
    end
    local_ptr = Ref{Ptr{UInt8}}(C_NULL)
    local_len = Ref{Cint}(0)
    remote_ptr = Ref{Ptr{UInt8}}(C_NULL)
    remote_len = Ref{Cint}(0)
    GC.@preserve addrbuf begin
        @gcsafe_win32_ccall _MSWSOCK.GetAcceptExSockaddrs(
            pointer(addrbuf)::Ptr{UInt8},
            UInt32(0)::UInt32,
            UInt32(_ACCEPT_ADDRBUF_LEN)::UInt32,
            UInt32(_ACCEPT_ADDRBUF_LEN)::UInt32,
            local_ptr::Ref{Ptr{UInt8}},
            local_len::Ref{Cint},
            remote_ptr::Ref{Ptr{UInt8}},
            remote_len::Ref{Cint},
        )::Cvoid
    end
    remote_ptr[] == C_NULL && return nothing
    return _decode_accept_peer(remote_ptr[], SockLen(remote_len[]))
end

"""
    get_sockopt_int(fd, level, optname) -> Int32

Read an integer socket option and return it in host byte order.
"""
function get_sockopt_int(fd::SocketFD, level::Cint, optname::Cint)::Int32
    value, errno = try_get_sockopt_int(fd, level, optname)
    errno == Int32(0) || _throw_errno("getsockopt", errno)
    return value
end

"""
    try_get_sockopt_int(fd, level, optname) -> (value, errno)

Like `get_sockopt_int`, but reports failure as a nonzero `errno`.
"""
function try_get_sockopt_int(fd::SocketFD, level::Cint, optname::Cint)::Tuple{Int32, Int32}
    value = Ref{Cint}(0)
    optlen = Ref{Cint}(Cint(sizeof(Cint)))
    ret = GC.@preserve value begin
        @win32_cconv ccall(
            (:getsockopt, _WS2_32),
            Cint,
            (UInt, Cint, Cint, Ptr{UInt8}, Ref{Cint}),
            _socket_value(fd),
            level,
            optname,
            Ptr{UInt8}(Base.unsafe_convert(Ptr{Cint}, value)),
            optlen,
        )
    end
    ret == 0 && return Int32(value[]), Int32(0)
    return Int32(0), _map_wsa_errno(_wsa_get_last_error())
end

"""
    set_sockopt_int(fd, level, optname, value)

Write an integer socket option.
"""
function set_sockopt_int(fd::SocketFD, level::Cint, optname::Cint, value::Integer)
    errno = try_set_sockopt_int(fd, level, optname, value)
    errno == Int32(0) || _throw_errno("setsockopt", errno)
    return nothing
end

"""
    try_set_sockopt_int(fd, level, optname, value) -> errno

Like `set_sockopt_int`, but reports failure as a nonzero `errno`.
"""
function try_set_sockopt_int(fd::SocketFD, level::Cint, optname::Cint, value::Integer)::Int32
    raw = Ref{Cint}(Cint(value))
    ret = GC.@preserve raw begin
        @win32_cconv ccall(
            (:setsockopt, _WS2_32),
            Cint,
            (UInt, Cint, Cint, Ptr{UInt8}, Cint),
            _socket_value(fd),
            level,
            optname,
            Ptr{UInt8}(Base.unsafe_convert(Ptr{Cint}, raw)),
            Cint(sizeof(Cint)),
        )
    end
    ret == 0 && return Int32(0)
    return _map_wsa_errno(_wsa_get_last_error())
end


"""
    set_sockopt_bytes(fd, level, optname, ptr, len)

Write a socket option wider than a `Cint` (e.g. `SO_LINGER`) from a raw byte
buffer. The caller must keep the memory behind `ptr` rooted for the call.
"""
function set_sockopt_bytes(fd::SocketFD, level::Cint, optname::Cint, ptr::Ptr{Cvoid}, len::Integer)::Nothing
    ret = @win32_cconv ccall(
        (:setsockopt, _WS2_32),
        Cint,
        (UInt, Cint, Cint, Ptr{UInt8}, Cint),
        _socket_value(fd),
        level,
        optname,
        Ptr{UInt8}(ptr),
        Cint(len),
    )
    ret == 0 && return nothing
    _throw_errno("setsockopt", _map_wsa_errno(_wsa_get_last_error()))
end

"""
    get_sockopt_bytes!(fd, level, optname, ptr, len) -> Int

Read a socket option into a raw byte buffer, returning the number of bytes the
OS wrote. The caller must keep the memory behind `ptr` rooted for the call.
"""
function get_sockopt_bytes!(fd::SocketFD, level::Cint, optname::Cint, ptr::Ptr{Cvoid}, len::Integer)::Int
    len_ref = Ref{Cint}(Cint(len))
    ret = GC.@preserve len_ref begin
        @win32_cconv ccall(
            (:getsockopt, _WS2_32),
            Cint,
            (UInt, Cint, Cint, Ptr{UInt8}, Ref{Cint}),
            _socket_value(fd),
            level,
            optname,
            Ptr{UInt8}(ptr),
            len_ref,
        )
    end
    ret == 0 && return Int(len_ref[])
    _throw_errno("getsockopt", _map_wsa_errno(_wsa_get_last_error()))
end

"""
    get_socket_error(fd) -> Int32

Read `SO_ERROR`, primarily for finishing non-blocking connect attempts.
"""
function get_socket_error(fd::SocketFD)::Int32
    return get_sockopt_int(fd, SOL_SOCKET, SO_ERROR)
end

function get_socket_name_in(fd::SocketFD)::SockAddrIn
    addr = Ref{SockAddrIn}()
    addrlen = Ref{SockLen}(SockLen(sizeof(SockAddrIn)))
    ret = @win32_cconv ccall(
        (:getsockname, _WS2_32),
        Cint,
        (UInt, Ptr{Cvoid}, Ref{SockLen}),
        _socket_value(fd),
        Base.unsafe_convert(Ptr{Cvoid}, addr),
        addrlen,
    )
    ret == 0 && return addr[]
    _throw_errno("getsockname", _map_wsa_errno(_wsa_get_last_error()))
end

function get_socket_name_in6(fd::SocketFD)::SockAddrIn6
    addr = Ref{SockAddrIn6}()
    addrlen = Ref{SockLen}(SockLen(sizeof(SockAddrIn6)))
    ret = @win32_cconv ccall(
        (:getsockname, _WS2_32),
        Cint,
        (UInt, Ptr{Cvoid}, Ref{SockLen}),
        _socket_value(fd),
        Base.unsafe_convert(Ptr{Cvoid}, addr),
        addrlen,
    )
    ret == 0 && return addr[]
    _throw_errno("getsockname", _map_wsa_errno(_wsa_get_last_error()))
end

function get_peer_name_in(fd::SocketFD)::SockAddrIn
    addr = Ref{SockAddrIn}()
    addrlen = Ref{SockLen}(SockLen(sizeof(SockAddrIn)))
    ret = @win32_cconv ccall(
        (:getpeername, _WS2_32),
        Cint,
        (UInt, Ptr{Cvoid}, Ref{SockLen}),
        _socket_value(fd),
        Base.unsafe_convert(Ptr{Cvoid}, addr),
        addrlen,
    )
    ret == 0 && return addr[]
    _throw_errno("getpeername", _map_wsa_errno(_wsa_get_last_error()))
end

function get_peer_name_in6(fd::SocketFD)::SockAddrIn6
    addr = Ref{SockAddrIn6}()
    addrlen = Ref{SockLen}(SockLen(sizeof(SockAddrIn6)))
    ret = @win32_cconv ccall(
        (:getpeername, _WS2_32),
        Cint,
        (UInt, Ptr{Cvoid}, Ref{SockLen}),
        _socket_value(fd),
        Base.unsafe_convert(Ptr{Cvoid}, addr),
        addrlen,
    )
    ret == 0 && return addr[]
    _throw_errno("getpeername", _map_wsa_errno(_wsa_get_last_error()))
end

"""
    shutdown_socket(fd, how)

Half-close or fully close the directions designated by `how`.
"""
function shutdown_socket(fd::SocketFD, how::Integer)
    ret = @gcsafe_win32_ccall _WS2_32.shutdown(
        _socket_value(fd)::UInt,
        Cint(how)::Cint,
    )::Cint
    ret == 0 && return nothing
    _throw_errno("shutdown", _map_wsa_errno(_wsa_get_last_error()))
end

"""
    read_once!(fd, ptr, nbytes) -> Cssize_t

Perform one raw `recv` call. WinSock already reports interruption through the
error code, so this wrapper simply returns `-1` on failure and leaves error
inspection to the caller.
"""
function read_once!(fd::SocketFD, ptr::Ptr{UInt8}, nbytes::Csize_t)::Cssize_t
    n = Int(min(nbytes, Csize_t(typemax(Cint))))
    ret = @gcsafe_win32_ccall "Ws2_32".recv(
        _socket_value(fd)::UInt,
        ptr::Ptr{UInt8},
        Cint(n)::Cint,
        Cint(0)::Cint,
    )::Cint
    ret >= 0 && return Cssize_t(ret)
    return Cssize_t(-1)
end

"""
    write_once!(fd, ptr, nbytes) -> Cssize_t

Perform one raw `send` call and surface short writes or errors to the caller.
"""
function write_once!(fd::SocketFD, ptr::Ptr{UInt8}, nbytes::Csize_t)::Cssize_t
    n = Int(min(nbytes, Csize_t(typemax(Cint))))
    ret = @gcsafe_win32_ccall "Ws2_32".send(
        _socket_value(fd)::UInt,
        ptr::Ptr{UInt8},
        Cint(n)::Cint,
        Cint(0)::Cint,
    )::Cint
    ret >= 0 && return Cssize_t(ret)
    return Cssize_t(-1)
end

function recv_from!(
        fd::SocketFD,
        ptr::Ptr{UInt8},
        nbytes::Csize_t,
        flags::Cint = Cint(0),
        from::Ptr{Cvoid} = Ptr{Cvoid}(C_NULL),
        fromlen::Ptr{SockLen} = Ptr{SockLen}(C_NULL),
    )::Cssize_t
    n = Int(min(nbytes, Csize_t(typemax(Cint))))
    ret = @gcsafe_win32_ccall "Ws2_32".recvfrom(
        _socket_value(fd)::UInt,
        ptr::Ptr{UInt8},
        Cint(n)::Cint,
        flags::Cint,
        from::Ptr{Cvoid},
        fromlen::Ptr{SockLen},
    )::Cint
    ret >= 0 && return Cssize_t(ret)
    return Cssize_t(-1)
end

function send_to!(
        fd::SocketFD,
        ptr::Ptr{UInt8},
        nbytes::Csize_t,
        flags::Cint = Cint(0),
        to::Ptr{Cvoid} = C_NULL,
        tolen::SockLen = SockLen(0),
    )::Cssize_t
    n = Int(min(nbytes, Csize_t(typemax(Cint))))
    ret = @gcsafe_win32_ccall "Ws2_32".sendto(
        _socket_value(fd)::UInt,
        ptr::Ptr{UInt8},
        Cint(n)::Cint,
        flags::Cint,
        to::Ptr{Cvoid},
        Cint(tolen)::Cint,
    )::Cint
    ret >= 0 && return Cssize_t(ret)
    return Cssize_t(-1)
end

function recv_msg!(fd::SocketFD, msg::Ref{MsgHdr}, flags::Cint = Cint(0))::Cssize_t
    msghdr = msg[]
    if msghdr.msg_name == C_NULL && msghdr.msg_control == C_NULL
        return _recv_msg_simple!(fd, msg, flags)
    end
    return _recv_msg_ext!(fd, msg, flags)
end

function send_msg!(fd::SocketFD, msg::Ref{MsgHdr}, flags::Cint = Cint(0))::Cssize_t
    msghdr = msg[]
    if msghdr.msg_name == C_NULL && msghdr.msg_control == C_NULL
        return _send_msg_simple!(fd, msg, flags)
    end
    return _send_msg_ext!(fd, msg, flags)
end

function __init__()
    ensure_winsock!()
    return nothing
end
