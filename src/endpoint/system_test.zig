//! On the system's own sockets, over the loopback interface: a simulation has no interfaces, and spreads no port.
const std = @import("std");
const builtin = @import("builtin");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const wire = @import("../wire.zig");
const door_of = @import("../testing/door.zig");
const World = @import("../testing/World.zig");
const Batch = @import("Batch.zig");
const Connection = @import("Connection.zig");
const Endpoint = @import("Endpoint.zig");
const Group = @import("Group.zig");
const Incoming = @import("Incoming.zig");
const Stream = @import("Stream.zig");
const name = @import("../dispatch/name.zig");
const control = @import("control.zig");
const inlet = @import("inlet.zig");
const system = @import("system.zig");
const Io = std.Io;
const IpAddress = Io.net.IpAddress;

const gpa = std.testing.allocator;

/// The loopback interface has this index on every system the test runs on.
const loopback: Io.net.Interface = .{ .index = 1 };
const has_option = switch (builtin.target.os.tag) {
    .linux, .windows => true,
    else => |os| os.isDarwin(),
};

test "an endpoint sends by the interface it was given, and is not made on a system that has no such option" {
    const io = std.testing.io;
    const address: IpAddress = try .parse("127.0.0.1", 0);
    const options: Endpoint.Options = .{ .interface = loopback, .foreign = 1, .receive_batch = 1 };
    if (!has_option) return expect.failure(error.OptionUnsupported, Endpoint.bind(gpa, io, &address, options));
    const endpoint: Endpoint = try .bind(gpa, io, &address, options);
    defer endpoint.deinit(io);
    // The second bit of its first byte is 0, so it is not QUIC's.
    const to = endpoint.localAddress();
    try endpoint.sendForeign(io, &to, "\x00by loopback");
    var buffer: [64]u8 = undefined;
    const came = try endpoint.receiveForeign(io, &buffer);
    try expect.equalSlices(u8, "\x00by loopback", came.bytes);
}

test "what becomes of a connection's beginning has a name a program can write" {
    const endpoint = @import("../endpoint.zig");
    try std.testing.expect(endpoint.ConnectError == Endpoint.ConnectError);
    const timed_out: endpoint.BeginError = error.HandshakeTimedOut;
    try expect.failure(error.HandshakeTimedOut, @as(endpoint.ConnectError!void, timed_out));
}

/// Sends `lens` in one batch from a socket that was asked for everything to itself, and checks how they come.
fn expectWhole(address: *const IpAddress) !void {
    const io = std.testing.io;
    const socket = address.bind(io, .{ .mode = .dgram }) catch |err| switch (err) {
        // The machine has no IPv6.
        error.AddressUnavailable, error.AddressFamilyUnsupported => return error.SkipZigTest,
        else => |other| return other,
    };
    defer socket.close(io);
    const abilities = (try system.ask(io, &socket)).abilities;
    const os = builtin.target.os.tag;
    const is_unix = os == .linux or os.isDarwin();
    if (is_unix) try std.testing.expect(abilities.is_unfragmented and abilities.marks);
    if (os == .linux) try std.testing.expect(abilities.is_joined);
    if (os == .windows) try std.testing.expect(!abilities.marks and !abilities.is_joined and abilities.segments == 1);
    const mark: wire.Mark = if (abilities.marks) .ect0 else .none;
    const lens = [_]usize{ 1200, 1200, 1200, 1200, 700 };
    var door = door_of.around(socket);
    // The loopback interface takes a send of several in every build.
    var batch: Batch = try .init(gpa, lens.len, if (os == .linux) 64 else 1);
    defer batch.deinit(gpa);
    for (lens, 0..) |len, number| {
        @memset(batch.slot().?[0..len], @intCast(number)); // safe: there are five
        try std.testing.expect(batch.admits(&door));
        batch.commit(&door, len, &socket.address, mark);
    }
    try expect.equal(@as(usize, if (os == .linux) 1 else lens.len), batch.len);
    try expect.equal(@as(usize, 0), try batch.flush(io, null));
    var buffer: [2 * inlet.max_datagram]u8 = undefined;
    var had: usize = 0;
    while (had < lens.len) {
        var messages: [2]Io.net.IncomingMessage = undefined;
        var controls: [2]control.Incoming = undefined;
        _, const count = try inlet.receive(io, &socket, &messages, &controls, &buffer);
        for (messages[0..count]) |*message| {
            if (abilities.marks) try expect.equal(mark, control.markOf(message.control));
            var parts: inlet.Parts = .init(message);
            while (parts.next()) |datagram| : (had += 1) {
                try expect.equal(lens[had], datagram.data.len);
                try expect.equal(had, datagram.data[0]);
            }
        }
    }
}

test "a socket that was asked for everything gives each datagram whole and with its mark, by IPv4" {
    try expectWhole(&try .parse("127.0.0.1", 0));
}

test "a socket that was asked for everything gives each datagram whole and with its mark, by IPv6" {
    try expectWhole(&try .parse("::1", 0));
}

test "an endpoint at full speed says what the system gave it, and one that was not asked for it has nothing" {
    const io = std.testing.io;
    const address: IpAddress = try .parse("127.0.0.1", 0);
    for ([_]bool{ false, true }) |is_full_speed| {
        const endpoint: Endpoint = try .bind(gpa, io, &address, .{ .is_full_speed = is_full_speed, .receive_batch = 1 });
        defer endpoint.deinit(io);
        const got = endpoint.abilities();
        if (!is_full_speed) try expect.equal(Endpoint.Abilities{}, got);
        if (is_full_speed and has_option) try std.testing.expect(got.is_unfragmented);
    }
}

test "a group has one port on every system, and nobody else is let in beside it" {
    const io = std.testing.io;
    const address: IpAddress = try .parse("127.0.0.1", 0);
    const options: Endpoint.Options = .{ .is_serving = true, .is_full_speed = true, .receive_batch = 1 };
    const group: Group = try .bind(gpa, io, &address, 3, options);
    defer group.deinit(io);
    try expect.equal(at_best, group.spread);
    const port = group.localAddress().getPort();
    try std.testing.expect(port != 0);
    for (group.endpoints()) |endpoint| try expect.equal(port, endpoint.localAddress().getPort());
    try expect.failure(error.AddressInUse, Group.bind(gpa, io, &group.localAddress(), 3, options));
    try expect.failure(error.AddressInUse, Endpoint.bind(gpa, io, &group.localAddress(), .{}));
}

/// A datagram a balancer sees as one to the id that begins with `number`: with a long header, and with a short one.
fn seenAsTo(number: u8, is_long: bool, bytes: *[32]u8) []const u8 {
    bytes.* = @splat(0x77);
    bytes[0] = if (is_long) 0xc0 else 0x41;
    if (is_long) bytes[name.at_in_long - 1] = name.len;
    bytes[if (is_long) name.at_in_long else name.at_in_short] = number;
    return bytes;
}

/// What a group with sockets of its own has on this system.
const at_best: system.Spread = switch (builtin.target.os.tag) {
    .linux => .by_id,
    .freebsd => .by_sender,
    else => .one_socket,
};

test "where the system spreads a port, one sender's datagrams come to one socket, and on Linux to the one their id names" {
    try expectSpread(&try .parse("127.0.0.1", 0), .none);
}

test "a port of IPv6 is spread as one of IPv4 is" {
    try expectSpread(&try .parse("::1", 0), .none);
}

test "sockets that share a port on Linux go by the ids though they send by one interface alone" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    try expectSpread(&try .parse("127.0.0.1", 0), loopback);
    try expectSpread(&try .parse("::1", 0), loopback);
}

test "a socket that shares its port on Linux is not given an interface later, and one that has it is taken as it is" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    const io = std.testing.io;
    const address: IpAddress = try .parse("127.0.0.1", 0);
    var sockets: [2]Io.net.Socket = undefined;
    for ([_]Io.net.Interface{ .none, loopback }) |interface| {
        try expect.equal(at_best, try system.bindSpread(io, &address, interface, &sockets));
        defer for (&sockets) |*socket| socket.close(io);
        for (&sockets) |*socket| {
            const asked = system.confine(io, socket, loopback);
            if (interface.isNone()) try expect.failure(error.OptionUnsupported, asked) else try asked;
        }
    }
}

fn expectSpread(address: *const IpAddress, interface: Io.net.Interface) !void {
    const io = std.testing.io;
    var sockets: [3]Io.net.Socket = undefined;
    const spread = system.bindSpread(io, address, interface, &sockets) catch |err| switch (err) {
        // The machine has no IPv6.
        error.AddressUnavailable, error.AddressFamilyUnsupported => return error.SkipZigTest,
        else => |other| return other,
    };
    try expect.equal(at_best, spread);
    if (spread == .one_socket) return;
    defer for (&sockets) |*socket| socket.close(io);
    const sender = try address.bind(io, .{ .mode = .dgram });
    defer sender.close(io);
    var bytes: [32]u8 = undefined;
    var room: [64]u8 = undefined;
    var ids_seen: usize = 0;
    // Number 7 no socket has: the sender's address says where it goes.
    for ([_]u8{ 0, 1, 2, 7, 7 }) |number| for ([_]bool{ false, true }) |is_long| {
        const sent = seenAsTo(number, is_long, &bytes);
        try sender.send(io, &sockets[0].address, sent);
        const by = try socketWith(io, &sockets, &room);
        if (number < sockets.len and by == number) ids_seen += 1;
        if (number == 7) try expect.equal(try home(io, &sender, &sockets), by);
    };
    if (spread == .by_id) try expect.equal(@as(usize, 6), ids_seen);
}

test "what comes to a port is spread among the sockets that are left, once one of them is closed" {
    const io = std.testing.io;
    const address: IpAddress = try .parse("127.0.0.1", 0);
    var sockets: [3]Io.net.Socket = undefined;
    if (try system.bindSpread(io, &address, .none, &sockets) == .one_socket) return error.SkipZigTest;
    defer for (sockets[1..]) |*socket| socket.close(io);
    sockets[0].close(io);
    var bytes: [32]u8 = undefined;
    var room: [64]u8 = undefined;
    for (0..8) |_| {
        const sender = try address.bind(io, .{ .mode = .dgram });
        defer sender.close(io);
        // The closed one's, the others', and one no socket has.
        for ([_]u8{ 0, 1, 2, 7 }) |number| for ([_]bool{ false, true }) |is_long| {
            try sender.send(io, &sockets[1].address, seenAsTo(number, is_long, &bytes));
            _ = try socketWith(io, sockets[1..], &room);
        };
    }
}

test "on Linux the system alone brings each packet to its connection's endpoint, also once the client is at another port" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    for ([_]Io.net.Interface{ .none, loopback }) |interface| try expectAllMet(.by_id, interface);
}

test "on FreeBSD many clients come to more than one endpoint, and those that are at another port go on" {
    if (builtin.target.os.tag != .freebsd) return error.SkipZigTest;
    try expectAllMet(.by_sender, .none);
}

/// Has thirty clients, each at a port of its own, meet a group of three, and then go over to another port.
fn expectAllMet(spread: Group.Spread, interface: Io.net.Interface) !void {
    const io = std.testing.io;
    // Only for the names and keys it has: nothing of this is simulated.
    var world: World = undefined;
    try world.init(.{});
    defer world.deinit();
    const address: IpAddress = try .parse("127.0.0.1", 0);
    const group: Group = try .bind(gpa, io, &address, 3, .{ .is_serving = true, .is_full_speed = true, .interface = interface });
    defer group.deinit(io);
    try expect.equal(spread, group.spread);
    var serving: Io.Group = .init;
    defer serving.cancel(io);
    for (group.endpoints()) |member| try serving.concurrent(io, answerAll, .{ io, &world, member });
    var clients: [30]Endpoint = undefined;
    var connections: [clients.len]Connection = undefined;
    var many: usize = 0;
    defer for (clients[0..many], connections[0..many]) |client, connection| {
        connection.deinit(io);
        client.deinit(io);
    };
    for (&clients, &connections) |*client, *connection| {
        client.* = try .bind(gpa, io, &address, .{ .receive_batch = 1 });
        errdefer client.deinit(io);
        connection.* = try client.connect(io, &group.localAddress(), world.connecting());
        many += 1;
        try expectAnswer(io, connection.*);
    }
    var busy: usize = 0;
    for (group.endpoints()) |member| busy += @intFromBool(member.census(io).connections > 0);
    // That all come to one of three by chance happens once in 3^29 times.
    try std.testing.expect(busy > 1);
    // A client's first id may name another than its address leads to, where the system goes by that.
    const before_all = group.census(io).handed;
    if (spread == .by_id) try expect.equal(@as(u64, 0), before_all);
    for (connections) |connection| {
        const before = connection.localAddress(io).getPort();
        try connection.move(io, .system);
        try std.testing.expect(connection.localAddress(io).getPort() != before);
        try expectAnswer(io, connection);
    }
    const handed = group.census(io).handed - before_all;
    if (spread == .by_id) try expect.equal(@as(u64, 0), handed) else try std.testing.expect(handed > 0);
}

/// Sends a word on a stream of its own, and expects it back.
fn expectAnswer(io: Io, connection: Connection) !void {
    const stream = try connection.open(io, .{});
    defer stream.deinit(io);
    try stream.write(io, "who is there");
    try stream.finish(io);
    var buffer: [64]u8 = undefined;
    var len: usize = 0;
    while (true) {
        const count = try stream.read(io, buffer[len..]);
        if (count == 0) break;
        len += count;
    }
    try expect.equalSlices(u8, "who is there", buffer[0..len]);
}

/// Meets every client of an endpoint, each in a task of its own, until the endpoint ends.
fn answerAll(io: Io, world: *World, endpoint: Endpoint) Io.Cancelable!void {
    var group: Io.Group = .init;
    defer group.cancel(io);
    while (true) {
        const incoming = endpoint.accept(io) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.EndpointClosed, error.SocketFailed => return,
        };
        group.concurrent(io, answerOne, .{ io, world, incoming }) catch |err| switch (err) {
            error.ConcurrencyUnavailable => incoming.ignore(io),
        };
    }
}

fn answerOne(io: Io, world: *World, incoming: Incoming) Io.Cancelable!void {
    const connection = incoming.accept(io, world.accepting()) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => |other| return std.log.debug("no connection: {t}", .{other}),
    };
    defer connection.deinit(io);
    while (true) {
        const stream = connection.accept(io, .bidirectional) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.ConnectionClosed => return,
        };
        defer stream.deinit(io);
        sendBack(io, stream) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => |other| std.log.debug("a stream ended early: {t}", .{other}),
        };
    }
}

fn sendBack(io: Io, stream: Stream) !void {
    var buffer: [64]u8 = undefined;
    while (true) {
        const count = try stream.read(io, &buffer);
        if (count == 0) return stream.finish(io);
        try stream.write(io, buffer[0..count]);
    }
}

/// To which socket what is no packet of QUIC's comes from `sender`.
fn home(io: Io, sender: *const Io.net.Socket, sockets: []const Io.net.Socket) !usize {
    var room: [64]u8 = undefined;
    try sender.send(io, &sockets[0].address, "\x00 a word of another protocol's");
    return socketWith(io, sockets, &room);
}

/// Which of the sockets has something. It is taken.
fn socketWith(io: Io, sockets: []const Io.net.Socket, room: []u8) !usize {
    for (0..200) |_| for (sockets, 0..) |*socket, number| {
        _ = socket.receiveTimeout(io, room, .{ .duration = .{ .raw = .fromMilliseconds(5), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => continue,
            else => |other| return other,
        };
        return number;
    };
    return error.NothingCame;
}
