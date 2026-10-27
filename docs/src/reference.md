```@meta
CollapsedDocStrings = true
Description = "Canonical API reference for Reseau.jl's public TCP and TLS surfaces."
```

# [API Reference](@id api-reference-manual)

This page is the canonical home for Reseau's public package, TCP, and TLS
docstrings.

```@contents
Pages = ["reference.md"]
Depth = 2:2
```

## Package Modules

```@docs
Reseau
Reseau.TCP
Reseau.Unix
Reseau.UDP
Reseau.TLS
Reseau.QUIC
```

## TCP

```@meta
CurrentModule = Reseau.TCP
```

### Address Types and Constructors

```@docs
SocketAddr
SocketAddrV4
SocketAddrV6
loopback_addr
any_addr
loopback_addr6
any_addr6
```

### Connections and I/O

```@docs
Conn
Listener
connect
listen
accept
Base.read!(::Conn, ::Vector{UInt8})
Base.readbytes!(::Conn, ::Vector{UInt8}, ::Integer)
Base.readavailable(::Conn)
Base.eof(::Conn)
tryread!
Base.isopen(::Conn)
Base.isopen(::Listener)
Base.write(::Conn, ::AbstractVector{UInt8})
Base.close(::Conn)
Base.close(::Listener)
NetClosingError
closeread
Base.closewrite(::Conn)
```

### Deadlines, Socket Options, and Address Inspection

```@docs
set_deadline!
set_read_deadline!
set_write_deadline!
DeadlineExceededError
set_nodelay!
set_keepalive!
set_quickack!
set_linger!
set_read_buffer!
set_write_buffer!
listenany
rawfd
local_addr
remote_addr
addr
```

## Unix Socket Clients

```@meta
CurrentModule = Reseau.Unix
```

```@docs
Conn
connect
DeadlineExceededError
NetClosingError
```

Unix connections use the shared stream IO, deadline, half-close and borrowed
descriptor methods documented above. See [Unix Socket Clients](@ref unix-manual)
for path limits and lifecycle details.

## UDP

```@meta
CurrentModule = Reseau.UDP
```

### Connections and Datagram I/O

```@docs
Conn
listen
connect
send
sendto
recv
recv!
recvfrom
recvfrom!
TruncatedDatagramError
```

### Deadlines, Socket Options, and Address Inspection

```@docs
UDP.DeadlineExceededError
set_deadline!
set_read_deadline!
set_write_deadline!
set_broadcast!
set_ttl!
set_read_buffer!
set_write_buffer!
UDP.local_addr
UDP.remote_addr
```

## TLS

```@meta
CurrentModule = Reseau.TLS
```

### Configuration, State, and Errors

```@docs
ClientAuthMode
Config
ConnectionState
Conn
Listener
ConfigError
TLSError
TLSHandshakeTimeoutError
DeadlineExceededError
```

### Client and Server Construction

```@docs
client
server
connect
listen
accept
handshake!
```

### I/O, Lifecycle, Deadlines, and Inspection

```@docs
Base.read!(::Conn, ::Vector{UInt8})
Base.readbytes!(::Conn, ::Vector{UInt8}, ::Integer)
Base.readavailable(::Conn)
Base.eof(::Conn)
tryread!
Base.isopen(::Conn)
Base.isopen(::Listener)
Base.write(::Conn, ::AbstractVector{UInt8})
Base.close(::Conn)
Base.close(::Listener)
Base.closewrite(::Conn)
set_deadline!
set_read_deadline!
set_write_deadline!
local_addr
remote_addr
net_conn
connection_state
addr
```

### QUIC

```@docs
QUICConn
QUICEncryptionLevel
QUICEventKind
QUICEvent
quic_client
quic_server
start!
next_event!
handle_data!
set_transport_parameters!
send_session_ticket!
alert_code
Base.close(::QUICConn)
```

## QUIC

```@meta
CurrentModule = Reseau.QUIC
```

```@docs
connect
listen
accept
Base.close(::Listener)
local_addr
remote_addr
Connection
Listener
alpn_protocol
open_stream
cancel_pending_opens!
accept_stream
Base.close(::Connection)
Stream
stream_id
isbidi
Base.readbytes!(::Stream, ::AbstractVector{UInt8}, ::Integer)
Base.closewrite(::Stream)
reset_stream!
stop_sending!
set_read_deadline!
set_write_deadline!
ConnectionError
StreamResetError
StreamStoppedError
StreamOpenCancelledError
```

## Internal Support Layers

These modules power the public transport surface and are documented here for
completeness, but they are not the primary public entrypoints.

```@meta
CurrentModule = Main
```

```@docs
Reseau.SocketOps
Reseau.IOPoll
Reseau.IOPoll.PollMode
Reseau.NetCommon
Reseau.HostResolvers
Reseau.SOCKS
Reseau.SOCKS.BoundAddr
Reseau.SOCKS.TargetAddressError
Reseau.SOCKS.ProtocolError
Reseau.SOCKS.AuthenticationError
Reseau.SOCKS.ReplyError
Reseau.SOCKS.connect!
```

## Docstring Index

```@meta
CurrentModule = Main
```

```@index
Pages = ["reference.md"]
Modules = [Reseau, Reseau.TCP, Reseau.TLS]
Order = [:module, :type, :function]
```
