```@meta
CurrentModule = Reseau
Description = "QUIC connections and streams in Reseau.jl: connecting, listening, streams as IO, errors, and deadlines."
```

# [QUIC](@id quic-manual)

`Reseau.QUIC` runs QUIC (RFC 9000, 9001, and 9002) over [`Reseau.UDP`](@ref),
with the TLS 1.3 handshake from [`Reseau.TLS`](@ref). It is the transport for
HTTP/3. The module is not exported: use it as `Reseau.QUIC`.

```@contents
Pages = ["quic.md"]
Depth = 2:3
```

## Connecting and listening

[`QUIC.connect`](@ref QUIC.connect) opens a connection over a new connected UDP
socket and returns once the handshake completes. QUIC requires ALPN, so the
client `TLS.Config` names its application protocols:

```julia
using Reseau
const QUIC = Reseau.QUIC

addr = first(Reseau.HostResolvers.resolve_tcp_addrs("udp", "cloudflare-quic.com:443"))
config = TLS.Config(server_name = "cloudflare-quic.com", alpn_protocols = ["h3"])
conn = QUIC.connect(addr, config; deadline_ns = Int64(time_ns()) + 5_000_000_000)
QUIC.alpn_protocol(conn)  # "h3"
close(conn)
```

A server binds with [`QUIC.listen`](@ref QUIC.listen) and takes connections
whose handshake completed with [`QUIC.accept`](@ref QUIC.accept). One UDP
socket carries every connection the listener accepts. Closing the listener
stops new connections; accepted ones go on.

Each UDP socket has a task that receives datagrams and runs the connections'
timers. Connections, streams, and listeners can be used from any task.

### Address validation and stateless resets

`QUIC.listen(...; verify_source_address = true)` makes every client prove it
receives at its address before the listener sets up a connection: its first
Initial is answered with a Retry, at the cost of one round trip, so a spoofed
Initial costs the listener only a small Retry packet and no connection state.
Clients always follow a server's Retry.

A listener given `stateless_reset_key` (32 secret bytes) answers packets for
connections it does not know with a stateless reset. Give a restarted server
the same key, and clients of the old process learn at their next packet that
their connection is gone, instead of waiting out the idle timeout; they see a
[`QUIC.ConnectionError`](@ref QUIC.ConnectionError) with reason
`"stateless reset"`. Clients always recognize the peer's resets.

Each side issues the other a few connection IDs once the handshake
completes, and switches to one of the peer's, retiring the handshake's, as
quic-go does.

## Streams

[`QUIC.open_stream`](@ref QUIC.open_stream) opens a bidirectional stream, or
with `bidi = false` a unidirectional one, and
[`QUIC.accept_stream`](@ref QUIC.accept_stream) takes the next stream the
peer opened. A [`QUIC.Stream`](@ref QUIC.Stream) is an `IO`:

```julia
s = QUIC.open_stream(conn)
write(s, "request")
closewrite(s)          # send the FIN
response = read(s)     # until the peer's FIN
```

Reads wait for data. `readbytes!(s, buf, n; all = false)` returns as soon as
some data has arrived. Writes are buffered, up to 1 MiB unacknowledged per
stream, and then wait; flow control and congestion control decide when data
is sent. A write of less than a packet is sent by the socket's task, woken at
once, so small writes made back to back, and a `closewrite` after them, share
a packet. `open_stream` waits while the peer's stream limit allows no more.

[`QUIC.reset_stream!`](@ref QUIC.reset_stream!) abandons the sending side and
[`QUIC.stop_sending!`](@ref QUIC.stop_sending!) asks the peer to abandon its
side, each with an application error code. `close(stream)` only sends the
FIN.

## Errors and deadlines

- [`QUIC.StreamResetError`](@ref QUIC.StreamResetError): reads after the
  peer's RESET_STREAM, and writes after this endpoint's `reset_stream!`.
- [`QUIC.StreamStoppedError`](@ref QUIC.StreamStoppedError): writes after the
  peer's STOP_SENDING, and reads after this endpoint's `stop_sending!`.
- [`QUIC.StreamOpenCancelledError`](@ref QUIC.StreamOpenCancelledError):
  `open_stream` calls waiting for stream credit when
  [`QUIC.cancel_pending_opens!`](@ref QUIC.cancel_pending_opens!) is called.
- [`QUIC.ConnectionError`](@ref QUIC.ConnectionError): any operation once the
  connection has closed, saying who closed it and with what code. An idle
  connection closes after 30 seconds, or the peer's shorter idle timeout.

`connect`, `accept`, `open_stream`, and `accept_stream` take a `deadline_ns`
keyword, and [`QUIC.set_read_deadline!`](@ref QUIC.set_read_deadline!) and
[`QUIC.set_write_deadline!`](@ref QUIC.set_write_deadline!) set them for a
stream's reads and writes. A deadline is a `time_ns()` value; waiting past it
throws `UDP.DeadlineExceededError`.

## Performance

On Linux, datagrams leave in batches through UDP segmentation offload and
arrive in batches through receive offload; elsewhere they go one per system
call. Congestion control is CUBIC. Datagrams start at 1200 bytes, and path
MTU discovery raises them to what the path carries: by default up to the
route's MTU where the kernel reports it (connected client sockets on Linux,
up to 9000 bytes) and up to 1452 bytes otherwise. Pass `max_datagram_size` to
`connect` or `listen` to set that ceiling, for example on a jumbo-frame
network. Discovery needs Don't Fragment, so datagrams stay at 1200 bytes
where it cannot be set: on macOS before 11, and for a listener on the IPv6
wildcard address, which takes IPv4 traffic too, on macOS before 15 and on
FreeBSD; listen on an IPv4 or a specific IPv6 address there instead.
Sockets ask for 7 MiB buffers; raise `net.core.rmem_max` and
`net.core.wmem_max` on Linux to let the kernel grant them.

Flow control starts each connection with the receive windows `max_data` (4
MiB) and `max_stream_data` (1 MiB per stream), and grows them as quic-go
does: a window the application reads at more than a quarter of it per round
trip doubles, up to `max_connection_receive_window` (15 MiB) and
`max_stream_receive_window` (6 MiB), and the connection's window stays at
least 1.5 times any stream's. A download on a long path is then limited by
the maximum, not the initial, window per round trip.

## Limitations

Packets are not paced. There is no 0-RTT, no connection migration (so the
spare connection IDs serve only to unlink packets on one path), no
NEW_TOKEN, and no handling of Version Negotiation.

Unless it verifies source addresses, a listener sets up a connection for
every Initial, so spoofed Initial packets each cost it a connection until
they time out. As in quic-go, a handshake is dropped after 5 seconds without
activity or 10 seconds in all, and at most 32 handshaken connections wait to
be accepted; further ones are refused with CONNECTION_REFUSED. Stateless
resets are recognized only by the token of the peer's connection ID in use,
as in quic-go.
