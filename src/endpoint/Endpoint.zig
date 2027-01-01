//! A UDP socket and all QUIC connections over it, those it begins and those that come. Two tasks serve it, however many
//! connections there are. Everything goes through the `std.Io` it is given.
//!
//! ```
//! const endpoint = try Endpoint.bind(gpa, io, &address, .{ .is_serving = true });
//! defer endpoint.deinit(io);
//! while (true) {
//!     const incoming = try endpoint.accept(io);
//!     group.concurrent(io, serve, .{ io, incoming }) catch incoming.ignore(io);
//! }
//! ```
const std = @import("std");
const clock = @import("clock.zig");
const time = @import("../connection/time.zig");
const Connection = @import("Connection.zig");
const Foreign = @import("Foreign.zig");
const Hub = @import("Hub.zig");
const Incoming = @import("Incoming.zig");
const Outbox = @import("Outbox.zig");
const options_of = @import("options.zig");
const system = @import("system.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;

/// Private: everything is in it.
hub: *Hub,

const Endpoint = @This();

pub const Options = options_of.Options;
pub const Abilities = options_of.Abilities;
pub const AdoptError = Hub.InitError || system.ConfineError;
pub const BindError = AdoptError || IpAddress.BindError;
pub const ConnectError = Hub.ConnectError;
pub const PreferError = Hub.PreferError;

/// Binds a socket to `address` and starts. Port 0 takes any that is free; `localAddress` says which.
///
/// A server on a machine with several addresses binds one of them, or has an endpoint for each. Bound to the unspecified
/// address it answers from whichever the system's routes choose, and a client drops what does not come from where it sent
/// to. std has no way to ask which address a datagram came to.
///
/// A client binds the unspecified address, and its connections go on when the machine changes its network:
/// `Options.roams`.
///
/// One that sends hundreds of datagrams a tick wants a larger buffer than the system gives a socket: Linux' own holds some
/// hundred full ones, and the rest of a tick waits for the endpoint's task. std has no option for that, so such a server
/// makes its socket itself, sets `SO_SNDBUF`, and gives it to `adopt`.
pub fn bind(gpa: Allocator, io: Io, address: *const IpAddress, options: Options) BindError!Endpoint {
    const socket = try address.bind(io, .{ .mode = .dgram });
    errdefer socket.close(io);
    const asked = try system.prepare(io, &socket, options.interface, .{}, options.is_full_speed);
    const is_free = switch (address.*) {
        inline else => |there| std.mem.allEqual(u8, &there.bytes, 0),
    };
    return .{ .hub = try Hub.open(gpa, io, socket, &asked, &options, options.roams and is_free and !options.is_serving) };
}

/// Starts on a socket the program made, with options std does not have: `SO_SNDBUF` with room for a tick's datagrams and
/// `SO_RCVBUF` for those of all players, each counted at some 2 KiB. It is the endpoint's from here on, and still the
/// program's after an error. `set_up` says what it was set to do that std's cannot, `.{}` for nothing: with
/// `Options.is_full_speed` the endpoint sets the rest itself.
pub fn adopt(gpa: Allocator, io: Io, socket: Io.net.Socket, set_up: Abilities, options: Options) AdoptError!Endpoint {
    const asked = try system.prepare(io, &socket, options.interface, set_up, options.is_full_speed);
    return .{ .hub = try Hub.open(gpa, io, socket, &asked, &options, false) };
}

/// What the socket it began with does that std's `Io` has no option for: what `adopt` was told, and what the system gave
/// where `Options.is_full_speed` asked for it.
pub fn abilities(endpoint: Endpoint) Abilities {
    return endpoint.hub.abilities;
}

/// Closes what is open, tells the peers and closes its sockets. The program has let go of every connection, and no task of
/// its own uses the endpoint. It does not wait for the peers: `finish` does. One of a `Group` goes with that.
pub fn deinit(endpoint: Endpoint, io: Io) void {
    endpoint.hub.destroy(io);
}

/// Where it was bound. A connection that went another way since has another: `Connection.localAddress`.
pub fn localAddress(endpoint: Endpoint) IpAddress {
    return endpoint.hub.address;
}

/// Connects to a server, and returns when the handshake is done. The handshake runs on the calling task. An address the
/// system has no way to is `error.NetworkUnreachable` at once, so that a client goes on to the server's next. That is said
/// of the first datagrams alone, and can be a matter of a second, as while the machine changes its network: a client whose
/// server has no other address waits a moment and tries again. Once one has gone a refusal is a lost datagram.
///
/// Where the server does not speak the first of `Connect.versions`, and says so, this begins once more in another of them.
///
/// With `early` in the options, and a session of an earlier connection, it returns at once: streams opened with the word go
/// with the first packets, and the handshake goes on aside. `Connection.ending` says `no_route` then where there is no way.
pub fn connect(endpoint: Endpoint, io: Io, address: *const IpAddress, options: options_of.Connect) ConnectError!Connection {
    return .{ .hub = endpoint.hub, .link = try endpoint.hub.connect(io, address, &options) };
}

/// Waits for the next client. The endpoint was made with `Options.is_serving`. `error.SocketFailed` is of the socket clients
/// come to first: connections that went over to the one of `prefer` go on.
pub fn accept(endpoint: Endpoint, io: Io) (Io.Cancelable || Hub.Closed)!Incoming {
    return .{ .hub = endpoint.hub, .link = try endpoint.hub.meetNext(io) };
}

/// Asks the clients `accept` gives out from here on to go over to another address once their handshake is done, and returns
/// where the socket for that is bound. The endpoint was made with `Options.is_serving`.
///
/// So a game's players come to one address, whatever stands behind that, and each match goes on at the address of the
/// machine it is on: a balancer has the handshakes to carry, and nothing of the match, and the players need not connect
/// anew. A client that does not go over, as it may choose, stays where it is, so what is in front of the first address has
/// to bring one connection's packets to one machine for as long as it lives. Where it does that by the client's address set
/// `Tuning.pins_peer`: that holds for the first address alone.
///
/// Called again it is the new address that later clients hear of. The old one stays for those that have it.
pub fn prefer(endpoint: Endpoint, io: Io, preferred: options_of.Preferred) PreferError!IpAddress {
    return endpoint.hub.prefer(io, &preferred);
}

/// Room for many connections' datagrams, for a thread that sends them itself: as many as one tick has, best. One of a
/// `Group` makes it for the connections of all.
pub fn outbox(endpoint: Endpoint, gpa: Allocator, capacity: usize) Allocator.Error!Outbox {
    return .init(endpoint.hub, gpa, capacity);
}

/// Waits for a datagram that is not QUIC's. `Options.foreign` says how many are kept.
pub fn receiveForeign(endpoint: Endpoint, io: Io, buffer: []u8) Foreign.ReceiveError!Foreign.Message {
    return endpoint.hub.foreign.receive(io, buffer);
}

/// Sends a datagram that is not QUIC's from the endpoint's socket: the one a new connection would begin by.
pub fn sendForeign(endpoint: Endpoint, io: Io, to: *const IpAddress, bytes: []const u8) Io.net.Socket.SendError!void {
    return endpoint.hub.sendAlone(io, to, bytes);
}

/// Lets no connection begin any more and closes all there are, with a code of the program's and words for a person.
pub fn close(endpoint: Endpoint, io: Io, code: u62, reason: []const u8) void {
    endpoint.hub.close(io, code, reason);
}

/// Lets no connection begin any more, ends each once its peer has everything that was finished, and waits for that:
/// `timeout` at most. Returns whether all had it by then. A client that `accept` gave out and nobody has decided on is
/// waited for too.
///
/// `accept` says `EndpointClosed` as soon as this has begun. Whoever has a connection then keeps it until it is `closed`:
/// `Connection.deinit` ends one at once, whatever its peer still waits for.
pub fn finish(endpoint: Endpoint, io: Io, code: u62, reason: []const u8, timeout: time.Span) Io.Cancelable!bool {
    return endpoint.hub.finish(io, code, reason, timeout);
}

/// How many connections there are, and what strangers sent.
pub fn census(endpoint: Endpoint, io: Io) Hub.Census {
    return endpoint.hub.census(io);
}

/// The moment it is, by the clock its connections use: to tell how long ago a datagram came, or its peer was heard.
pub fn now(io: Io) time.Instant {
    return clock.now(io);
}
