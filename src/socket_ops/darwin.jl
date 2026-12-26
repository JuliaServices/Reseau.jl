# Darwin socket syscall bindings used by `SocketOps`.
#
# Darwin lacks Linux's atomic `SOCK_NONBLOCK`/`SOCK_CLOEXEC` and `accept4`
# convenience flags, so this backend has a few more post-open/post-accept fixup
# steps. The higher layers still get the same contract: sockets handed to the
# poller are ready for non-blocking, close-on-exec use.
const _F_GETFD = Cint(1)
const _F_SETFD = Cint(2)
const _F_GETFL = Cint(3)
const _FD_CLOEXEC = Cint(0x0001)
const _O_NONBLOCK = Cint(0x0004)
const _FIONBIO = Culong(0x8004667e)
const _ACCEPT_ADDRBUF_LEN = 128

struct _SockAddrHeader
    sa_len::UInt8
    sa_family::UInt8
end

@inline function _errno_i32()::Int32
    return Int32(Base.Libc.errno())
end

@inline function ensure_winsock!()
    return nothing
end

@inline function last_error()::Int32
    return _errno_i32()
end

function _throw_errno(op::AbstractString, errno::Int32)
    throw(SystemError(op, Int(errno)))
end

"""
    fd_is_cloexec(fd)

Check whether `fd` has the close-on-exec flag set.
"""
function fd_is_cloexec(fd::Cint)::Bool
    while true
        flags = @ccall fcntl(fd::Cint, _F_GETFD::Cint)::Cint
        if flags != -1
            return (flags & _FD_CLOEXEC) != 0
        end
        errno = _errno_i32()
        errno == Int32(Base.Libc.EINTR) && continue
        _throw_errno("fcntl(F_GETFD)", errno)
    end
end

"""
    fd_is_nonblocking(fd)

Check whether `fd` is in non-blocking mode.
"""
function fd_is_nonblocking(fd::Cint)::Bool
    while true
        flags = @ccall fcntl(fd::Cint, _F_GETFL::Cint)::Cint
        if flags != -1
            return (flags & _O_NONBLOCK) != 0
        end
        errno = _errno_i32()
        errno == Int32(Base.Libc.EINTR) && continue
        _throw_errno("fcntl(F_GETFL)", errno)
    end
end

"""
    set_close_on_exec!(fd)

Set close-on-exec on `fd`.
"""
function set_close_on_exec!(fd::Cint)
    while true
        flags = @ccall fcntl(fd::Cint, _F_GETFD::Cint)::Cint
        if flags != -1
            ret = @ccall fcntl(fd::Cint, _F_SETFD::Cint; Cint(flags | _FD_CLOEXEC)::Cint)::Cint
            ret == 0 && return nothing
            errno = _errno_i32()
            errno == Int32(Base.Libc.EINTR) && continue
            _throw_errno("fcntl(F_SETFD)", errno)
        end
        errno = _errno_i32()
        errno == Int32(Base.Libc.EINTR) && continue
        _throw_errno("fcntl(F_GETFD)", errno)
    end
end

"""
    set_nonblocking!(fd, enabled=true)

Enable or disable non-blocking mode on `fd`.
"""
function set_nonblocking!(fd::Cint, enabled::Bool = true)
    flag = Ref{Cint}(enabled ? 1 : 0)
    while true
        ret = @ccall ioctl(fd::Cint, _FIONBIO::Culong; flag::Ref{Cint})::Cint
        ret == 0 && return nothing
        errno = _errno_i32()
        errno == Int32(Base.Libc.EINTR) && continue
        _throw_errno("ioctl(FIONBIO)", errno)
    end
end

"""
    open_socket(family, sotype, proto=0)

Create a socket and configure it as close-on-exec and non-blocking.

Darwin requires setting both flags after `socket`, so there is a narrow race
window compared with Linux. Ideally the descriptor would be protected from
fork/exec inheritance even before `fcntl(F_SETFD)` runs.

Returns the new file descriptor or throws `SystemError` on failure.
"""
function open_socket(family::Integer, sotype::Integer, proto::Integer = 0)::Cint
    # TODO: Evaluate a Julia equivalent of a spawn/exec guard here so a
    # fork/exec cannot inherit this descriptor in the tiny race window before
    # `fcntl(F_SETFD)` runs.
    fd = @gcsafe_ccall socket(Cint(family)::Cint, Cint(sotype)::Cint, Cint(proto)::Cint)::Cint
    fd == -1 && _throw_errno("socket", _errno_i32())
    try
        set_close_on_exec!(fd)
        set_nonblocking!(fd, true)
    catch
        close_socket_nothrow(fd)
        rethrow()
    end
    return fd
end

"""
    close_socket_nothrow(fd)

Best-effort close that returns `0` for success/consumed close errors and
`EBADF` when the descriptor is invalid.

On BSD/Darwin, `close` usually consumes the descriptor number even if it reports
an error. Surfacing only `EBADF` keeps callers from retrying `close` on an fd
number that may already have been reused for a different socket.
"""
function close_socket_nothrow(fd::Cint)::Int32
    # GC-safe: with SO_LINGER set, close can block until the linger timeout,
    # and a GC-unsafe wait would hold up every thread's garbage collection.
    ret = @gcsafe_ccall close(fd::Cint)::Cint
    ret == 0 && return Int32(0)
    errno = _errno_i32()
    # On BSD/Darwin, close deallocates the descriptor for all errors except EBADF.
    # Returning success for non-EBADF avoids dangerous close retries on a reused fd.
    errno == Int32(Base.Libc.EBADF) && return errno
    return Int32(0)
end

"""
    close_socket(fd)

Close a socket descriptor or throw on failure.
"""
function close_socket(fd::Cint)
    errno = close_socket_nothrow(fd)
    errno == Int32(0) && return nothing
    _throw_errno("close", errno)
end

function bind_socket(fd::Cint, addr::SockAddrIn)
    addr_ref = Ref(addr)
    GC.@preserve addr_ref begin
        bind_socket(fd, Base.unsafe_convert(Ptr{Cvoid}, addr_ref), SockLen(sizeof(SockAddrIn)))
    end
    return nothing
end

function bind_socket(fd::Cint, addr::SockAddrIn6)
    addr_ref = Ref(addr)
    GC.@preserve addr_ref begin
        bind_socket(fd, Base.unsafe_convert(Ptr{Cvoid}, addr_ref), SockLen(sizeof(SockAddrIn6)))
    end
    return nothing
end

function bind_socket(fd::Cint, addr::Ptr{Cvoid}, addrlen::SockLen)
    while true
        ret = @gcsafe_ccall bind(fd::Cint, addr::Ptr{Cvoid}, addrlen::SockLen)::Cint
        ret == 0 && return nothing
        errno = _errno_i32()
        errno == Int32(Base.Libc.EINTR) && continue
        _throw_errno("bind", errno)
    end
end

function listen_socket(fd::Cint, backlog::Integer)
    while true
        ret = @gcsafe_ccall listen(fd::Cint, Cint(backlog)::Cint)::Cint
        ret == 0 && return nothing
        errno = _errno_i32()
        errno == Int32(Base.Libc.EINTR) && continue
        _throw_errno("listen", errno)
    end
end

function connect_socket(fd::Cint, addr::SockAddrIn)::Int32
    addr_ref = Ref(addr)
    GC.@preserve addr_ref begin
        return connect_socket(fd, Base.unsafe_convert(Ptr{Cvoid}, addr_ref), SockLen(sizeof(SockAddrIn)))
    end
end

function connect_socket(fd::Cint, addr::SockAddrIn6)::Int32
    addr_ref = Ref(addr)
    GC.@preserve addr_ref begin
        return connect_socket(fd, Base.unsafe_convert(Ptr{Cvoid}, addr_ref), SockLen(sizeof(SockAddrIn6)))
    end
end

"""
    connect_socket(fd, addr::Ptr{Cvoid}, addrlen::SockLen) -> Int32

Attempt one non-blocking connect and return the raw errno-style result expected
by the transport layer.

`0` means the socket connected immediately. `EINPROGRESS` and similar values are
not treated as exceptional here; they are returned so `TCP.connect` can
switch into the poll-driven "wait writable, then inspect `SO_ERROR`" path used
by Go as well.
"""
function connect_socket(fd::Cint, addr::Ptr{Cvoid}, addrlen::SockLen)::Int32
    # Exposes raw errno (e.g. EINPROGRESS) so upper layers can drive connect via poll.
    ret = @gcsafe_ccall connect(fd::Cint, addr::Ptr{Cvoid}, addrlen::SockLen)::Cint
    ret == 0 && return Int32(0)
    return _errno_i32()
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
    try_accept_socket(fd)

Perform one non-blocking `accept` attempt and return `(newfd, peer, errno)`.

Because Darwin does not provide `accept4`, the accepted descriptor must be
manually marked close-on-exec and non-blocking before it is handed upward. If
either fixup fails, the child socket is immediately closed and the failure is
reported through the returned errno.
"""
function try_accept_socket(fd::Cint)::Tuple{Cint, AcceptPeer, Int32}
    addrbuf = Ref{NTuple{_ACCEPT_ADDRBUF_LEN, UInt8}}()
    addrlen = Ref{SockLen}(SockLen(_ACCEPT_ADDRBUF_LEN))
    newfd = GC.@preserve addrbuf begin
        @gcsafe_ccall accept(
            fd::Cint,
            Base.unsafe_convert(Ptr{Cvoid}, addrbuf)::Ptr{Cvoid},
            addrlen::Ref{SockLen},
        )::Cint
    end
    newfd == -1 && return Cint(-1), nothing, _errno_i32()
    try
        set_close_on_exec!(newfd)
        set_nonblocking!(newfd, true)
    catch err
        close_socket_nothrow(newfd)
        if err isa SystemError
            return Cint(-1), nothing, Int32(err.errnum)
        end
        rethrow(err)
    end
    peer = GC.@preserve addrbuf begin
        addrptr = Ptr{UInt8}(Base.unsafe_convert(Ptr{NTuple{_ACCEPT_ADDRBUF_LEN, UInt8}}, addrbuf))
        _decode_accept_peer(addrptr, addrlen[])
    end
    return newfd, peer, Int32(0)
end

"""
    accept_socket(fd)

Accept a connection or throw `SystemError` on failure.

This is the throwing wrapper over `try_accept_socket` for callers that prefer
exception-based control flow.
"""
function accept_socket(fd::Cint)::Cint
    newfd, _, errno = try_accept_socket(fd)
    newfd != -1 && return newfd
    _throw_errno("accept", errno)
end

"""
    get_sockopt_int(fd, level, optname) -> Int32

Read an integer socket option and return it in host byte order.
"""
function get_sockopt_int(fd::Cint, level::Cint, optname::Cint)::Int32
    value, errno = try_get_sockopt_int(fd, level, optname)
    errno == Int32(0) || _throw_errno("getsockopt", errno)
    return value
end

"""
    try_get_sockopt_int(fd, level, optname) -> (value, errno)

Like `get_sockopt_int`, but reports failure as a nonzero `errno`.
"""
function try_get_sockopt_int(fd::Cint, level::Cint, optname::Cint)::Tuple{Int32, Int32}
    value = Ref{Cint}(0)
    optlen = Ref{SockLen}(SockLen(sizeof(Cint)))
    while true
        ret = @ccall getsockopt(
            fd::Cint,
            level::Cint,
            optname::Cint,
            value::Ref{Cint},
            optlen::Ref{SockLen},
        )::Cint
        ret == 0 && return Int32(value[]), Int32(0)
        errno = _errno_i32()
        errno == Int32(Base.Libc.EINTR) && continue
        return Int32(0), errno
    end
end

"""
    set_sockopt_int(fd, level, optname, value)

Write an integer socket option.
"""
function set_sockopt_int(fd::Cint, level::Cint, optname::Cint, value::Integer)
    errno = try_set_sockopt_int(fd, level, optname, value)
    errno == Int32(0) || _throw_errno("setsockopt", errno)
    return nothing
end

"""
    try_set_sockopt_int(fd, level, optname, value) -> errno

Like `set_sockopt_int`, but reports failure as a nonzero `errno`.
"""
function try_set_sockopt_int(fd::Cint, level::Cint, optname::Cint, value::Integer)::Int32
    raw = Ref{Cint}(Cint(value))
    while true
        ret = @ccall setsockopt(
            fd::Cint,
            level::Cint,
            optname::Cint,
            raw::Ref{Cint},
            SockLen(sizeof(Cint))::SockLen,
        )::Cint
        ret == 0 && return Int32(0)
        errno = _errno_i32()
        errno == Int32(Base.Libc.EINTR) && continue
        return errno
    end
end


"""
    set_sockopt_bytes(fd, level, optname, ptr, len)

Write a socket option wider than a `Cint` (e.g. `SO_LINGER`) from a raw byte
buffer. The caller must keep the memory behind `ptr` rooted for the call.
"""
function set_sockopt_bytes(fd::Cint, level::Cint, optname::Cint, ptr::Ptr{Cvoid}, len::Integer)::Nothing
    while true
        ret = @ccall setsockopt(
            fd::Cint,
            level::Cint,
            optname::Cint,
            ptr::Ptr{Cvoid},
            SockLen(len)::SockLen,
        )::Cint
        ret == 0 && return nothing
        errno = _errno_i32()
        errno == Int32(Base.Libc.EINTR) && continue
        _throw_errno("setsockopt", errno)
    end
end

"""
    get_sockopt_bytes!(fd, level, optname, ptr, len) -> Int

Read a socket option into a raw byte buffer, returning the number of bytes the
kernel wrote. The caller must keep the memory behind `ptr` rooted for the call.
"""
function get_sockopt_bytes!(fd::Cint, level::Cint, optname::Cint, ptr::Ptr{Cvoid}, len::Integer)::Int
    len_ref = Ref{SockLen}(SockLen(len))
    while true
        ret = @ccall getsockopt(
            fd::Cint,
            level::Cint,
            optname::Cint,
            ptr::Ptr{Cvoid},
            len_ref::Ref{SockLen},
        )::Cint
        ret == 0 && return Int(len_ref[])
        errno = _errno_i32()
        errno == Int32(Base.Libc.EINTR) && continue
        _throw_errno("getsockopt", errno)
    end
end

"""
    get_socket_error(fd) -> Int32

Read `SO_ERROR`, primarily for completing non-blocking connect attempts after a
write-readiness notification.
"""
function get_socket_error(fd::Cint)::Int32
    return get_sockopt_int(fd, SOL_SOCKET, SO_ERROR)
end

function get_socket_name_in(fd::Cint)::SockAddrIn
    addr = Ref{SockAddrIn}()
    addrlen = Ref{SockLen}(SockLen(sizeof(SockAddrIn)))
    while true
        ret = @ccall getsockname(fd::Cint, addr::Ref{SockAddrIn}, addrlen::Ref{SockLen})::Cint
        ret == 0 && return addr[]
        errno = _errno_i32()
        errno == Int32(Base.Libc.EINTR) && continue
        _throw_errno("getsockname", errno)
    end
end

function get_socket_name_in6(fd::Cint)::SockAddrIn6
    addr = Ref{SockAddrIn6}()
    addrlen = Ref{SockLen}(SockLen(sizeof(SockAddrIn6)))
    while true
        ret = @ccall getsockname(fd::Cint, addr::Ref{SockAddrIn6}, addrlen::Ref{SockLen})::Cint
        ret == 0 && return addr[]
        errno = _errno_i32()
        errno == Int32(Base.Libc.EINTR) && continue
        _throw_errno("getsockname", errno)
    end
end

function get_peer_name_in(fd::Cint)::SockAddrIn
    addr = Ref{SockAddrIn}()
    addrlen = Ref{SockLen}(SockLen(sizeof(SockAddrIn)))
    while true
        ret = @ccall getpeername(fd::Cint, addr::Ref{SockAddrIn}, addrlen::Ref{SockLen})::Cint
        ret == 0 && return addr[]
        errno = _errno_i32()
        errno == Int32(Base.Libc.EINTR) && continue
        _throw_errno("getpeername", errno)
    end
end

function get_peer_name_in6(fd::Cint)::SockAddrIn6
    addr = Ref{SockAddrIn6}()
    addrlen = Ref{SockLen}(SockLen(sizeof(SockAddrIn6)))
    while true
        ret = @ccall getpeername(fd::Cint, addr::Ref{SockAddrIn6}, addrlen::Ref{SockLen})::Cint
        ret == 0 && return addr[]
        errno = _errno_i32()
        errno == Int32(Base.Libc.EINTR) && continue
        _throw_errno("getpeername", errno)
    end
end

"""
    shutdown_socket(fd, how)

Half-close or fully close the directions designated by `how`.
"""
function shutdown_socket(fd::Cint, how::Integer)
    while true
        ret = @gcsafe_ccall shutdown(fd::Cint, Cint(how)::Cint)::Cint
        ret == 0 && return nothing
        errno = _errno_i32()
        errno == Int32(Base.Libc.EINTR) && continue
        _throw_errno("shutdown", errno)
    end
end

"""
    read_once!(fd, ptr, nbytes) -> Cssize_t

Perform exactly one raw `read(2)` attempt, retrying only `EINTR`.
"""
function read_once!(fd::Cint, ptr::Ptr{UInt8}, nbytes::Csize_t)::Cssize_t
    # Single read syscall with EINTR retry; caller owns EAGAIN and short-read handling.
    while true
        n = @gcsafe_ccall read(fd::Cint, ptr::Ptr{UInt8}, nbytes::Csize_t)::Cssize_t
        if n == -1
            _errno_i32() == Int32(Base.Libc.EINTR) && continue
        end
        return n
    end
end

"""
    write_once!(fd, ptr, nbytes) -> Cssize_t

Perform exactly one raw `write(2)` attempt, retrying only `EINTR`.
"""
function write_once!(fd::Cint, ptr::Ptr{UInt8}, nbytes::Csize_t)::Cssize_t
    # Single write syscall with EINTR retry; caller owns EAGAIN and short-write handling.
    while true
        n = @gcsafe_ccall write(fd::Cint, ptr::Ptr{UInt8}, nbytes::Csize_t)::Cssize_t
        if n == -1
            _errno_i32() == Int32(Base.Libc.EINTR) && continue
        end
        return n
    end
end

function recv_from!(
        fd::Cint,
        ptr::Ptr{UInt8},
        nbytes::Csize_t,
        flags::Cint = Cint(0),
        from::Ptr{Cvoid} = Ptr{Cvoid}(C_NULL),
        fromlen::Ptr{SockLen} = Ptr{SockLen}(C_NULL),
    )::Cssize_t
    while true
        n = @gcsafe_ccall recvfrom(
            fd::Cint,
            ptr::Ptr{UInt8},
            nbytes::Csize_t,
            flags::Cint,
            from::Ptr{Cvoid},
            fromlen::Ptr{SockLen},
        )::Cssize_t
        if n == -1
            _errno_i32() == Int32(Base.Libc.EINTR) && continue
        end
        return n
    end
end

function send_to!(
        fd::Cint,
        ptr::Ptr{UInt8},
        nbytes::Csize_t,
        flags::Cint = Cint(0),
        to::Ptr{Cvoid} = C_NULL,
        tolen::SockLen = SockLen(0),
    )::Cssize_t
    while true
        n = @gcsafe_ccall sendto(
            fd::Cint,
            ptr::Ptr{UInt8},
            nbytes::Csize_t,
            flags::Cint,
            to::Ptr{Cvoid},
            tolen::SockLen,
        )::Cssize_t
        if n == -1
            _errno_i32() == Int32(Base.Libc.EINTR) && continue
        end
        return n
    end
end

function recv_msg!(fd::Cint, msg::Ref{MsgHdr}, flags::Cint = Cint(0))::Cssize_t
    while true
        n = @gcsafe_ccall recvmsg(fd::Cint, msg::Ref{MsgHdr}, flags::Cint)::Cssize_t
        if n == -1
            _errno_i32() == Int32(Base.Libc.EINTR) && continue
        end
        return n
    end
end

function send_msg!(fd::Cint, msg::Ref{MsgHdr}, flags::Cint = Cint(0))::Cssize_t
    while true
        n = @gcsafe_ccall sendmsg(fd::Cint, msg::Ref{MsgHdr}, flags::Cint)::Cssize_t
        if n == -1
            _errno_i32() == Int32(Base.Libc.EINTR) && continue
        end
        return n
    end
end
