//! A client that came, before anything was computed for it. The program says what is to become of it: exactly one of
//! `accept`, `retry`, `refuse` and `ignore`, after which this is no longer used.
const std = @import("std");
const Connection = @import("Connection.zig");
const Hub = @import("Hub.zig");
const Link = @import("Link.zig");
const options_of = @import("options.zig");
const Io = std.Io;

/// Private: the endpoint and what will be the connection.
hub: *Hub,
link: *Link,

const Incoming = @This();

/// Where it says it is.
pub fn address(incoming: Incoming) Io.net.IpAddress {
    return incoming.link.address;
}

/// Whether that is so: it came back with a token this server gave to that address.
pub fn isProven(incoming: Incoming) bool {
    return incoming.link.arrival.?.is_proven;
}

/// Makes the connection. The handshake runs on the calling task, its signatures too, and is over when this returns; a
/// program that serves many clients calls it in a task for each, and how many it lets run at once is how much of the
/// machine handshakes can take.
///
/// With `Accept.early`, and a client whose early data is taken, it returns once the server has said its part: the client's
/// proof is still to come, and `Connection.confirmed` waits for that.
pub fn accept(incoming: Incoming, io: Io, options: options_of.Accept) Hub.BeginError!Connection {
    try incoming.hub.accept(io, incoming.link, &options);
    return .{ .hub = incoming.hub, .link = incoming.link };
}

/// Asks the client to come again with a token that proves its address. False where it has done so already; then this one
/// is still to be decided on.
pub fn retry(incoming: Incoming, io: Io) Io.Cancelable!bool {
    return incoming.hub.retry(io, incoming.link);
}

/// Tells the client no, with words for a person, of which 128 bytes are kept.
pub fn refuse(incoming: Incoming, io: Io, reason: []const u8) Io.Cancelable!void {
    return incoming.hub.refuse(io, incoming.link, reason);
}

/// Forgets the client without a word.
pub fn ignore(incoming: Incoming, io: Io) void {
    incoming.hub.ignore(io, incoming.link);
}
