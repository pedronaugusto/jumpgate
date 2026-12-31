//! How large packets become, on paths that carry them, that do not, and that change their mind.
const std = @import("std");
const expect = @import("shakedown").expect;
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Cubic = @import("Cubic.zig");
const PacketSize = @import("PacketSize.zig");
const Pair = @import("../testing/Pair.zig");
const Role = wire.Role;

const roles = std.enums.values(Role);

fn wide(weather: Pair.Weather) Pair.Setup {
    var setup: Pair.Setup = .{ .weather = weather };
    setup.client.packet_ceiling = PacketSize.most;
    setup.server.packet_ceiling = PacketSize.most;
    return setup;
}

fn sizeOf(pair: *Pair, role: Role) *PacketSize {
    return &pair.end(role).state.recovery.size;
}

/// A stream of the server's that is written and read as fast as it goes, `Pair.most_held` ahead of the client.
const Flow = struct {
    pair: *Pair,
    id: wire.StreamId,
    got: u64 = 0,

    fn begin(pair: *Pair) !Flow {
        return .{ .pair = pair, .id = try pair.server.open(.unidirectional) };
    }

    fn step(flow: *Flow) !void {
        const bytes: [16 * 1024]u8 = @splat(7);
        while (try flow.pair.server.held(flow.id) < Pair.most_held and try flow.pair.server.write(flow.id, &bytes) > 0) {}
        try flow.pair.step();
        var chunk: [16 * 1024]u8 = undefined;
        while (true) switch (flow.pair.client.read(flow.id, &chunk) catch |err| switch (err) {
            // Its first frame has not come.
            error.UnknownStream => return,
            else => |other| return other,
        }) {
            .data => |many| flow.got += many,
            else => return,
        };
    }

    fn run(flow: *Flow, span: time.Span) !void {
        const until = flow.pair.now.saturatingAdd(span);
        while (flow.pair.now.compare(until) == .lt) try flow.step();
    }
};

test "a path that carries the largest packets is known to after one more packet from each end" {
    var counts: [2]std.enums.EnumArray(Role, u64) = undefined;
    for (&counts, [_]Pair.Setup{ .{}, wide(.{}) }) |*count, setup| {
        var pair: Pair = undefined;
        try pair.init(setup);
        defer pair.deinit();
        try pair.handshake();
        try expect.equal(@as(usize, 1200), pair.client.sending().packet);
        // Each by its own peer's id, which is of another length.
        const least: std.enums.EnumArray(Role, usize) = .init(.{ .client = pair.client.maxDatagram(), .server = pair.server.maxDatagram() });
        try pair.pass(.literal("5s"));
        for (roles) |role| {
            const packet = pair.end(role).sending().packet;
            try expect.equal(@as(usize, setup.client.packet_ceiling), packet);
            try expect.equal(least.get(role) + packet - 1200, pair.end(role).maxDatagram());
        }
        count.* = pair.datagrams;
    }
    // The packet that asked, and the ACK of the other end's.
    for (roles) |role| try std.testing.expect(counts[1].get(role) <= counts[0].get(role) + 2);
}

test "packets become as large as the path carries, within 32 bytes, and what the search loses is no congestion" {
    var widest: usize = 1200;
    while (widest <= PacketSize.most) : (widest += 12) {
        var pair: Pair = undefined;
        try pair.init(wide(.{ .widest = widest }));
        defer pair.deinit();
        try pair.handshake();
        try pair.pass(.literal("10s"));
        for (roles) |role| {
            const recovery = &pair.end(role).state.recovery;
            try std.testing.expect(recovery.size.proven <= widest and recovery.size.proven + 32 > widest);
            // Five sizes at most are found too large, each by three packets.
            try std.testing.expect(pair.swallowed.get(role) <= 15);
            try expect.equal(@as(f64, 0), recovery.loss);
            try expect.equal(Cubic.init(recovery.size.proven).window, recovery.congestion.window);
        }
        // Nothing more is asked for ten minutes.
        const before = pair.datagrams;
        try pair.pass(.literal("5s"));
        for (roles) |role| try expect.equal(before.get(role), pair.datagrams.get(role));
    }
}

test "a path that begins to swallow large packets is noticed within two seconds, and asked again later" {
    var pair: Pair = undefined;
    try pair.init(wide(.{ .rate = 2_000_000 }));
    defer pair.deinit();
    try pair.handshake();
    var flow: Flow = try .begin(&pair);
    try flow.run(.literal("1s"));
    const size = sizeOf(&pair, .server);
    try expect.equal(@as(u16, PacketSize.most), size.proven);
    pair.weather.widest = 1300;
    const since = pair.now;
    while (size.proven > 1300) try flow.step();
    try expect.equal(@as(u16, 1200), size.proven);
    try std.testing.expect(time.between(since, pair.now).compare(.literal("2s")) == .lt);
    // The stream goes on, and nothing larger is sent for five seconds.
    const before = flow.got;
    pair.swallowed = .initFill(0);
    try flow.run(.literal("4s"));
    try std.testing.expect(flow.got > before + 100_000);
    try expect.equal(@as(u64, 0), pair.swallowed.get(.server));
    try flow.run(.literal("6s"));
    try std.testing.expect(size.proven > 1300 - 32 and size.proven <= 1300);
    // Once the path carries all of them again, it is known after ten minutes, which the test does not wait for.
    pair.weather.widest = PacketSize.most;
    size.next_at = pair.now;
    try flow.run(.literal("1s"));
    try expect.equal(@as(u16, PacketSize.most), size.proven);
}

test "a game's datagrams that a path swallows are told of as lost, and the largest it may send gets smaller" {
    var pair: Pair = undefined;
    try pair.init(wide(.{}));
    defer pair.deinit();
    try pair.handshake();
    const least = pair.server.maxDatagram();
    try pair.pass(.literal("1s"));
    const bytes: [PacketSize.most]u8 = @splat(7);
    pair.weather.widest = 1250;
    var ticks: usize = 0;
    while (pair.server.maxDatagram() > least) : (ticks += 1) {
        try pair.server.sendDatagram(pair.now, bytes[0..pair.server.maxDatagram()], .{ .report = ticks, .expires = .literal("50ms") });
        try pair.pass(.literal("16ms"));
        if (ticks > 60) return error.NotNoticed;
    }
    try expect.equal(least, pair.server.maxDatagram());
    var reports: [100]@import("Datagrams.zig").Report = undefined;
    const many = pair.server.readReports(&reports);
    try std.testing.expect(many > 0);
    for (reports[0..many]) |report| try std.testing.expect(report.outcome != .received);
    try std.testing.expect(for (reports[0..many]) |report| {
        if (report.outcome == .lost) break true;
    } else false);
    // Once the last of the large ones are gone, those of the new size arrive.
    try pair.pass(.literal("1s"));
    try pair.server.sendDatagram(pair.now, bytes[0..least], .{});
    try pair.pass(.literal("30ms"));
    try expect.equal(least, pair.client.readDatagram().?.bytes.len);
}

test "a datagram that was accepted goes, though packets have become smaller since" {
    var pair: Pair = undefined;
    try pair.init(wide(.{}));
    defer pair.deinit();
    try pair.handshake();
    try pair.pass(.literal("1s"));
    const bytes: [PacketSize.most]u8 = @splat(7);
    const large = pair.server.maxDatagram();
    try pair.server.sendDatagram(pair.now, bytes[0..large], .{ .report = 1 });
    try pair.server.sendDatagram(pair.now, "small", .{ .report = 2 });
    const recovery = &pair.server.state.recovery;
    recovery.size.restart(recovery.number(.application).?.int());
    recovery.size.next_at = pair.now.saturatingAdd(.literal("1h"));
    try std.testing.expect(pair.server.maxDatagram() < large);
    try pair.pass(.literal("100ms"));
    try expect.equal(large, pair.client.readDatagram().?.bytes.len);
    try expect.equalSlices(u8, "small", pair.client.readDatagram().?.bytes);
    // It has shown what the path carries, but for the bytes a packet number may have more than its own had.
    try std.testing.expect(pair.server.maxDatagram() + 3 >= large);
}

test "losses that fall on small packets too do not make packets smaller" {
    for (1..6) |seed| {
        var pair: Pair = undefined;
        var setup = wide(.{ .lost = 5, .jitter = .literal("5ms"), .rate = 2_000_000 });
        setup.seed = seed;
        try pair.init(setup);
        defer pair.deinit();
        try pair.handshake();
        var flow: Flow = try .begin(&pair);
        const size = sizeOf(&pair, .server);
        while (size.proven < PacketSize.most) try flow.step();
        const until = pair.now.saturatingAdd(.literal("10s"));
        while (pair.now.compare(until) == .lt) {
            try flow.step();
            try expect.equal(@as(u16, PacketSize.most), size.proven);
        }
    }
}

test "on the way to another address packets begin small again" {
    var pair: Pair = undefined;
    try pair.init(wide(.{}));
    defer pair.deinit();
    try pair.handshake();
    try pair.pass(.literal("1s"));
    const elsewhere: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 198, 51, 100, 7 }, .port = 50_000 } };
    pair.addresses.set(.client, elsewhere);
    pair.weather.widest = 1300;
    pair.client.ping();
    while (!pair.server.peerAddress().eql(&elsewhere)) try pair.step();
    // Until the address is proven, and at first after it.
    try expect.equal(@as(usize, 1200), pair.server.sending().packet);
    while (!pair.server.isAddressProven()) try pair.step();
    try expect.equal(@as(usize, 1200), pair.server.sending().packet);
    try pair.pass(.literal("5s"));
    const packet = pair.server.sending().packet;
    try std.testing.expect(packet > 1300 - 32 and packet <= 1300);
}

test "a peer that takes no larger packets, and an address of IPv6, bound the search" {
    var size: PacketSize = .{};
    size.allow(1100);
    try std.testing.expect(size.wanted(.epoch) == null);
    size.allow(PacketSize.most_over_ip6);
    try expect.equal(@as(?u16, 1452), size.wanted(.epoch));
    // One at a time.
    size.asked(1, 1452);
    try std.testing.expect(size.wanted(.epoch) == null);
    try std.testing.expect(!size.acknowledged(.epoch, 1, 1000));
    try std.testing.expect(size.acknowledged(.epoch, 1, 1452));
    try std.testing.expect(size.wanted(.epoch) == null);
}

test "sizes are halved down to the one the path carries, and after ten minutes the search begins anew" {
    var size: PacketSize = .{};
    size.allow(PacketSize.most);
    var number: u62 = 0;
    // Between 1200 and 1472, on a path that carries 1300: after 1285 there are less than 32 bytes to gain.
    for ([_]u16{ 1472, 1336, 1268, 1302, 1285 }) |len| {
        const tries: usize = if (len <= 1300) 1 else 3;
        for (0..tries) |_| {
            try expect.equal(@as(?u16, len), size.wanted(.epoch));
            number += 1;
            size.asked(number, len);
            if (len <= 1300) {
                try std.testing.expect(size.acknowledged(.epoch, number, len));
            } else try std.testing.expect(!size.lost(.epoch, number, len, true, number + 1));
        }
    }
    try expect.equal(@as(u16, 1285), size.proven);
    const before: time.Instant = time.Instant.epoch.saturatingAdd(.literal("599s"));
    try std.testing.expect(size.wanted(before) == null);
    try expect.equal(@as(?u16, 1472), size.wanted(before.saturatingAdd(.literal("1s"))));
}
