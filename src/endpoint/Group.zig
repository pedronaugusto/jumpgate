//! Several endpoints on one port, for a server that has more to do than one processor can: each has tasks and a lock of its
//! own, and its connections are its own for as long as they live. Together they are one server. A client is met by any of
//! them, a token any of them gave is good at all, `Options.limits` count for all, and what comes for a connection of
//! another's is handed over.
//!
//! ```
//! const group = try Group.bind(gpa, io, &address, 4, .{ .is_serving = true, .is_full_speed = true });
//! defer group.deinit(io);
//! for (group.endpoints()) |endpoint| try tasks.concurrent(io, meetPlayers, .{ io, endpoint });
//! ```
//!
//! How much there is to win is the system's matter, and `bind` takes what it has:
//!
//! - On Linux and FreeBSD each endpoint has a socket of its own, and the system spreads over them what comes, so that
//!   everything grows with the processors. Linux goes by the connection ids, so that nothing is handed over; FreeBSD by the
//!   sender's address, and a client that changes its network has its packets handed over from there on. `spread` says which
//!   it came to.
//! - On macOS, Windows, NetBSD and OpenBSD no system spreads one port's datagrams, so all have one socket. The first endpoint
//!   receives, and deals out new clients evenly. Handshakes, what the packets hold and sending are each endpoint's own work;
//!   receiving stays one processor's.
//!
//! One endpoint is enough for most games: a match of a hundred players keeps no processor busy. This is for thousands.
const std = @import("std");
const aegis = @import("aegis");
const clock = @import("clock.zig");
const time = @import("../connection/time.zig");
const Common = @import("../dispatch/Common.zig");
const Dispatch = @import("../dispatch/Dispatch.zig");
const Door = @import("Door.zig");
const Endpoint = @import("Endpoint.zig");
const Hub = @import("Hub.zig");
const options_of = @import("options.zig");
const system = @import("system.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Given = options_of.Given;
const Options = options_of.Options;

/// Private: everything is in it.
whole: *Whole,
/// How the group's datagrams come to its endpoints. The system may refuse what is best, which is no error, as every way
/// brings each datagram where it belongs: a program that counts on `by_id` for its speed looks here.
spread: Spread,

const Group = @This();

pub const Spread = system.Spread;

/// Private: what a group keeps in one place.
pub const Whole = struct {
    gpa: Allocator,
    common: Common,
    hubs: []*Hub,
    members: []Endpoint,
};

/// Binds `size` endpoints to `address`, 1 at least, and starts them. Port 0 takes any that is free; `localAddress` says
/// which. As many as the machine has processors is the most that helps.
///
/// Sockets of their own they get with `Options.is_full_speed`, as that takes an option of the system's std does not have.
/// Without it, and where the system does not spread a port, they have one together.
///
/// FreeBSD spreads nothing over sockets of IPv6 on the unspecified address that take IPv4 as well, which they do where
/// `net.inet6.ip6.v6only` is 0: one endpoint gets everything then. A server there has a group for each of the two.
pub fn bind(gpa: Allocator, io: Io, address: *const IpAddress, size: u8, options: Options) Endpoint.BindError!Group {
    aegis.assert.invariant(size > 0, "a group has an endpoint");
    const sockets = try gpa.alloc(Io.net.Socket, size);
    defer gpa.free(sockets);
    const spread: Spread = if (size > 1 and options.is_full_speed) try system.bindSpread(io, address, options.interface, sockets) else .one_socket;
    if (spread == .one_socket) sockets[0] = try address.bind(io, .{ .mode = .dgram });
    const bound = if (spread == .one_socket) sockets[0..1] else sockets;
    errdefer for (bound) |*socket| socket.close(io);
    const given = try gpa.alloc(Given, bound.len);
    defer gpa.free(given);
    for (given, bound) |*one, socket| one.* = .{ .socket = socket };
    var group = try adopt(gpa, io, given, size, options);
    group.spread = spread;
    return group;
}

/// Starts `size` endpoints on sockets the program made: one for each, in the order of the endpoints, or one for all. They
/// are the group's from here on, and still the program's after an error.
///
/// With one for each the system is to spread one port's datagrams over them, or something in front of the machine one
/// address' over several. Any way will do, as what comes to another endpoint than its connection's is handed over: by the
/// senders' addresses is good, and by the ids better, as `dispatch.endpointOf` reads them. Each sender's datagrams have to
/// come to one socket for as long as it stays where it is, or its first packets begin two connections. A socket that fails
/// is closed, and whatever stands before the machine has to find out by itself.
///
/// With `Options.interface` on Linux the program binds the sockets that share a port to it itself (`SO_BINDTOIFINDEX`),
/// each before it binds it to the address: asked later the system would take each out of the others. It is
/// `error.OptionUnsupported` where one is not.
pub fn adopt(gpa: Allocator, io: Io, sockets: []const Given, size: u8, options: Options) Endpoint.AdoptError!Group {
    aegis.assert.invariant(size > 0, "a group has an endpoint");
    aegis.assert.invariant(sockets.len == size or sockets.len == 1, "each endpoint has a socket, or all have one");
    aegis.assert.invariant(options.is_serving, "a group is for a server: a client has no port others know");
    var secret: aegis.Secret([Dispatch.secret_len]u8) = .init(@splat(0));
    defer secret.deinit();
    const kept = secret.exposeMut();
    if (options.secret) |given| kept.* = given.* else try io.randomSecure(kept);
    var each = options;
    each.secret = kept;
    each.limits = shareOf(&options.limits, size);

    const whole = try gpa.create(Whole);
    errdefer gpa.destroy(whole);
    var common: Common = try .init(gpa, options.limits.tokens, clock.wall(io));
    errdefer common.deinit(gpa);
    const members = try gpa.alloc(Endpoint, size);
    errdefer gpa.free(members);
    const hubs = try gpa.alloc(*Hub, size);
    errdefer gpa.free(hubs);
    whole.* = .{ .gpa = gpa, .common = common, .hubs = hubs, .members = members };

    var made: usize = 0;
    errdefer for (hubs[0..made]) |hub| hub.free(io, .stays);
    var asked: system.Asked = .{};
    for (hubs, members, 0..) |*hub, *member, number| {
        const is_lent = number >= sockets.len;
        const given = if (is_lent) &sockets[0] else &sockets[number];
        if (!is_lent) asked = try system.prepare(io, &given.socket, options.interface, given.abilities, options.is_full_speed);
        const role: Door.Role = if (is_lent) .lent else if (sockets.len < size) .lending else .own;
        const place: Hub.Place = .{ .number = @intCast(number), .size = size, .common = &whole.common, .role = role }; // safe: below the size
        hub.* = try Hub.create(gpa, io, given.socket, &asked, &place, &each, false);
        member.* = .{ .hub = hub.* };
        made += 1;
    }
    for (hubs) |hub| hub.siblings = hubs;
    try start(io, hubs);
    return .{ .whole = whole, .spread = if (sockets.len == 1) .one_socket else .as_given };
}

/// After an error no task runs.
fn start(io: Io, hubs: []const *Hub) Io.ConcurrentError!void {
    errdefer stopAll(io, hubs);
    // The receiving ones last: once one runs it hands datagrams to any.
    for (hubs) |hub| try hub.startSending(io);
    for (hubs) |hub| try hub.startReceiving(io);
}

/// Closes what is open and stops every task. What there was to say is said, as a client may have come already.
fn stopAll(io: Io, hubs: []const *Hub) void {
    const before = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(before);
    for (hubs) |hub| hub.stop(io);
    for (hubs) |hub| hub.farewell(io);
}

/// The limits of one endpoint where so many have `whole` together. Connections and tokens are counted for all.
fn shareOf(whole: *const Dispatch.Limits, size: u8) Dispatch.Limits {
    var limits = whole.*;
    inline for (.{ "waiting", "unproven", "answers" }) |name| {
        const most = @field(whole, name);
        @field(limits, name) = most / size + @intFromBool(most % size > 0);
    }
    return limits;
}

/// Closes what is open, tells the peers and closes the sockets. The program has let go of every connection, and no task of
/// its own uses an endpoint of the group. It does not wait for the peers: `finish` does.
pub fn deinit(group: Group, io: Io) void {
    const whole = group.whole;
    const gpa = whole.gpa;
    const before = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(before);
    stopAll(io, whole.hubs);
    // The first closes the socket the others may be lent.
    var left = whole.hubs.len;
    while (left > 0) {
        left -= 1;
        whole.hubs[left].free(io, .closes);
    }
    whole.common.deinit(gpa);
    gpa.free(whole.hubs);
    gpa.free(whole.members);
    gpa.destroy(whole);
}

/// The endpoints, for as long as the group lives. Each meets clients of its own, so each has tasks of the program's that
/// `accept`. What a program has of one endpoint it has of each of these but `deinit`: they go with the group.
///
/// `Endpoint.prefer` is one's alone. For all to prefer one address each is given a socket there, made as those of `adopt`.
/// `receiveForeign` gives what came by the endpoint's own socket: by the first one's, where all have that.
///
/// One of them may end alone, and the others go on and meet its clients. A program lets the tasks end that `accept` there,
/// and that is all: it does not come back, so whoever wants as many as before ends the group and binds another.
///
/// - After `close` or `finish` of that one alone `accept` is `error.EndpointClosed`. It receives still, and hands on what
///   clients the system brings there.
/// - Where its own socket failed `accept` is `error.SocketFailed` and its connections are over. The socket is closed as soon
///   as they have ended, within a second or so, however long the program keeps them. Linux and FreeBSD bring its clients to
///   the others from then on. What they bring there until then is lost, and those clients try again by themselves. On Linux
///   the last endpoint's datagrams then come by another's socket, and are handed over.
/// - Where all have one socket its failure is everybody's, and every `accept` says so.
pub fn endpoints(group: Group) []const Endpoint {
    return group.whole.members;
}

/// Where the first of them was bound: all of them, where they have one port.
pub fn localAddress(group: Group) IpAddress {
    return group.whole.members[0].localAddress();
}

/// `Endpoint.close` for each.
pub fn close(group: Group, io: Io, code: u62, reason: []const u8) void {
    for (group.whole.hubs) |hub| hub.close(io, code, reason);
}

/// `Endpoint.finish` for all at once: `timeout` is that of them together.
pub fn finish(group: Group, io: Io, code: u62, reason: []const u8, timeout: time.Span) Io.Cancelable!bool {
    const ends_at = clock.now(io).saturatingAdd(timeout);
    for (group.whole.hubs) |hub| hub.beginToFinish(io, code, reason, timeout);
    var are_gone = true;
    for (group.whole.hubs) |hub| {
        if (!try hub.isGoneBy(io, ends_at)) are_gone = false;
    }
    return are_gone;
}

/// What all of them count, together.
pub fn census(group: Group, io: Io) Hub.Census {
    var total = group.whole.hubs[0].census(io);
    for (group.whole.hubs[1..]) |hub| total.add(&hub.census(io));
    return total;
}
