//! jumpgate: QUIC (RFC 9000), from the bytes up. `wire` reads and writes the protocol's packets, frames and transport
//! parameters. `connection` is one connection on top of it, without I/O: datagrams and the time go in and come out.
//! `dispatch` says whose a datagram is and answers strangers, without I/O too. `endpoint` is all of it over a socket.
//! `qlog` writes down what a connection does.
const std = @import("std");

pub const wire = @import("wire.zig");
pub const connection = @import("connection.zig");
pub const dispatch = @import("dispatch.zig");
pub const endpoint = @import("endpoint.zig");
pub const qlog = @import("qlog.zig");
/// A socket and all connections over it.
pub const Endpoint = endpoint.Endpoint;
/// One of an endpoint's connections. The one without I/O is `connection.Connection`.
pub const Connection = endpoint.Connection;
/// A stream of one.
pub const Stream = endpoint.Stream;

test {
    std.testing.refAllDecls(@This());
    _ = @import("tests.zig");
}
