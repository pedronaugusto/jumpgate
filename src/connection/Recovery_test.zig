const std = @import("std");
const expect = @import("shakedown").expect;
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Missing = @import("Missing.zig");
const Recovery = @import("Recovery.zig");
const Instant = time.Instant;
const Record = Recovery.Record;

const gpa = std.testing.allocator;

const situation: Recovery.Situation = .{
    .peer_delay = .literal("25ms"),
    .is_confirmed = true,
    .is_validated = true,
    .is_held = false,
    .has_handshake_keys = true,
    .spare = 0,
};

fn at(milliseconds: i64) Instant {
    return Instant.epoch.saturatingAdd(time.Span.literal("1ms").saturatingMul(milliseconds));
}

/// Hears what becomes of datagrams numbered as their packets are counted, from 0.
const Owner = struct {
    acknowledged: std.ArrayList(u64) = .empty,
    lost: std.ArrayList(u64) = .empty,
    probed: usize = 0,
    overdue: std.ArrayList(u64) = .empty,
    /// Whether what is overdue has to wait for something else to go.
    is_busy: bool = false,

    fn deinit(owner: *Owner) void {
        owner.acknowledged.deinit(gpa);
        owner.lost.deinit(gpa);
        owner.overdue.deinit(gpa);
    }

    pub fn onAcknowledged(owner: *Owner, _: wire.packet_number.Space, _: Instant, record: Record) !void {
        try owner.acknowledged.append(gpa, record.datagram);
    }

    pub fn onLost(owner: *Owner, _: wire.packet_number.Space, _: Instant, record: Record) !void {
        try owner.lost.append(gpa, record.datagram);
    }

    pub fn onProbe(owner: *Owner, _: wire.packet_number.Space, _: Record) !void {
        owner.probed += 1;
    }

    pub fn onOverdue(owner: *Owner, _: wire.packet_number.Space, record: Record) !bool {
        try owner.overdue.append(gpa, record.datagram);
        return !owner.is_busy;
    }
};

const Bench = struct {
    generator: std.Random.DefaultPrng = .init(1),
    recovery: Recovery,
    owner: Owner = .{},
    /// The number each packet had.
    numbers: std.ArrayList(u62) = .empty,

    fn init() Bench {
        var bench: Bench = .{ .recovery = undefined };
        bench.recovery = .init(at(0), bench.generator.random());
        return bench;
    }

    fn deinit(bench: *Bench) void {
        bench.recovery.deinit(gpa);
        bench.owner.deinit();
        bench.numbers.deinit(gpa);
    }

    fn send(bench: *Bench, now: Instant) !void {
        const number = bench.recovery.number(.application).?;
        try bench.recovery.reserve(gpa, .application);
        const records = [_]Record{.{ .datagram = bench.numbers.items.len }};
        bench.recovery.sent(now, .application, .{ .size = 1200, .eliciting = true, .in_flight = true, .records = &records }, bench.generator.random());
        try bench.numbers.append(gpa, number.int());
    }

    fn acknowledge(bench: *Bench, now: Instant, ranges: []const wire.ack.Range) !void {
        var buffer: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buffer);
        try (wire.ack.Report{ .ranges = ranges }).write(&w);
        var frames: wire.Frames = .init(w.buffered(), .{ .in = .one_rtt, .receiver = .client });
        const frame = (try frames.next()).?;
        try bench.recovery.acknowledge(gpa, now, .application, &frame.ack, time.zero, situation, &bench.owner);
    }

    /// Acknowledges the packets by their places, one range for each, given largest first.
    fn acknowledgeEach(bench: *Bench, now: Instant, places: []const usize) !void {
        for (places) |place| {
            const number: wire.PacketNumber = .fromInt(bench.numbers.items[place]);
            try bench.acknowledge(now, &.{.{ .smallest = number, .largest = number }});
        }
    }
};

test "a packet is lost once one three numbers later was acknowledged" {
    var bench: Bench = .init();
    defer bench.deinit();
    // No number is left out here, so that three apart is three apart.
    bench.recovery.spaces.getPtr(.application).skip_at = std.math.maxInt(u62);
    for (0..5) |_| try bench.send(at(0));
    try bench.acknowledgeEach(at(50), &.{3});
    try expect.equalSlices(u64, &.{3}, bench.owner.acknowledged.items);
    try expect.equalSlices(u64, &.{0}, bench.owner.lost.items);
    try expect.equal(@as(u64, 3 * 1200), bench.recovery.in_flight);
    // The two that are not lost by their number are by their age: nine eighths of the round trip of 50 ms.
    const due = bench.recovery.deadline(situation).?;
    try expect.equal(Instant.epoch.saturatingAdd(.literal("56250us")), due);
    try bench.recovery.expire(gpa, due, situation, &bench.owner);
    try expect.equalSlices(u64, &.{ 0, 1, 2 }, bench.owner.lost.items);
    // An ACK that comes after all says nothing to whoever filled the packet.
    try bench.acknowledgeEach(at(60), &.{1});
    try expect.equalSlices(u64, &.{3}, bench.owner.acknowledged.items);
}

test "an ACK of a packet that held only an ACK measures a round trip too, once" {
    var bench: Bench = .init();
    defer bench.deinit();
    const recovery = &bench.recovery;
    recovery.spaces.getPtr(.application).skip_at = std.math.maxInt(u62);
    try bench.send(at(0));
    recovery.sent(at(10), .application, .{ .size = 40, .eliciting = false, .in_flight = false, .records = &.{} }, bench.generator.random());
    try bench.acknowledge(at(50), &.{.{ .smallest = .fromInt(0), .largest = .fromInt(1) }});
    try expect.equal(@as(time.Span, .literal("40ms")), recovery.rtt.latest);
    // Of a second ACK with the same largest number nothing is measured.
    try bench.send(at(50));
    try bench.acknowledge(at(90), &.{.{ .smallest = .fromInt(0), .largest = .fromInt(1) }});
    try expect.equal(@as(time.Span, .literal("40ms")), recovery.rtt.latest);
}

test "a probe goes when nothing is heard, and waits twice as long each time" {
    var bench: Bench = .init();
    defer bench.deinit();
    try bench.send(at(0));
    // Before a round trip was measured: 333 + 4 * 166.5 ms, and the 25 the peer may take.
    try expect.equal(at(1024), bench.recovery.deadline(situation).?);
    try bench.recovery.expire(gpa, at(1024), situation, &bench.owner);
    try std.testing.expect(bench.recovery.isProbing(.application));
    try expect.equal(@as(usize, 1), bench.owner.probed);
    try expect.equal(@as(usize, 0), bench.owner.lost.items.len);
    try expect.equal(at(2048), bench.recovery.deadline(situation).?);
    try bench.send(at(1024));
    try bench.send(at(1024));
    try std.testing.expect(!bench.recovery.isProbing(.application));
    try expect.equal(at(3072), bench.recovery.deadline(situation).?);
}

test "a client whose packets are all answered still probes until the server knows its address" {
    var generator: std.Random.DefaultPrng = .init(1);
    var recovery: Recovery = .init(at(10), generator.random());
    defer recovery.deinit(gpa);
    var waiting = situation;
    waiting.is_confirmed = false;
    waiting.is_validated = false;
    waiting.has_handshake_keys = false;
    try expect.equal(at(10 + 999), recovery.deadline(waiting).?);
    var owner: Owner = .{};
    defer owner.deinit();
    try recovery.expire(gpa, at(1009), waiting, &owner);
    try std.testing.expect(recovery.isProbing(.initial));
    // A server that may send nothing more sets no timer.
    waiting.is_held = true;
    try expect.equal(@as(?Instant, null), recovery.deadline(waiting));
}

test "an ACK of a number that was left out, or not sent yet, is refused" {
    var bench: Bench = .init();
    defer bench.deinit();
    while (bench.recovery.spaces.getPtr(.application).skipped == null) try bench.send(at(0));
    const skipped: wire.PacketNumber = .fromInt(bench.recovery.spaces.getPtr(.application).skipped.?);
    for (bench.numbers.items) |number| try std.testing.expect(number != skipped.int());
    try expect.failure(error.AcknowledgedUnsent, bench.acknowledge(at(1), &.{.{ .smallest = .fromInt(0), .largest = .fromInt(skipped.int() + 1) }}));
    try bench.send(at(2));
    try expect.failure(error.AcknowledgedUnsent, bench.acknowledge(at(3), &.{.{ .smallest = .fromInt(0), .largest = .fromInt(skipped.int() + 1) }}));
    // Both sides of it are fine.
    try bench.acknowledge(at(3), &.{
        .{ .smallest = .fromInt(skipped.int() + 1), .largest = .fromInt(skipped.int() + 1) },
        .{ .smallest = .fromInt(0), .largest = .fromInt(skipped.int() - 1) },
    });
    try expect.equal(@as(u64, 0), bench.recovery.in_flight);
}

test "a path that was dead for three probe timeouts begins with two packets again" {
    var bench: Bench = .init();
    defer bench.deinit();
    try bench.send(at(0));
    try bench.acknowledgeEach(at(100), &.{0});
    // smoothed 100, variation 50: three times 100 + 200 + 25 ms is 975.
    for (0..12) |i| try bench.send(at(110 + 100 * @as(i64, @intCast(i))));
    try bench.acknowledgeEach(at(1300), &.{12});
    try expect.equal(@as(usize, 11), bench.owner.lost.items.len);
    try expect.equal(@as(u64, 2 * 1200), bench.recovery.congestion.window);
}

test "a dead path is seen though its losses are found one after the other" {
    var bench: Bench = .init();
    defer bench.deinit();
    bench.recovery.spaces.getPtr(.application).skip_at = std.math.maxInt(u62);
    try bench.send(at(0));
    try bench.acknowledgeEach(at(100), &.{0});
    for ([_]i64{ 110, 1150, 1150, 1151, 1152 }) |sent_at| try bench.send(at(sent_at));
    // The fifth packet tells of the second alone, and the sixth of the third: 1040 ms lie between them, and three probe
    // timeouts are 926 by now.
    try bench.acknowledgeEach(at(1200), &.{4});
    try expect.equalSlices(u64, &.{1}, bench.owner.lost.items);
    try std.testing.expect(bench.recovery.congestion.window > 2 * 1200);
    try bench.acknowledgeEach(at(1201), &.{5});
    try expect.equalSlices(u64, &.{ 1, 2 }, bench.owner.lost.items);
    try expect.equal(@as(u64, 2 * 1200), bench.recovery.congestion.window);
}

test "the window holds packets back, and a loss lets one go past it" {
    var bench: Bench = .init();
    defer bench.deinit();
    for (0..10) |_| {
        try expect.equal(.granted, bench.recovery.permit(at(0), 1200, 0));
        try bench.send(at(0));
    }
    try expect.equal(.window, bench.recovery.permit(at(1000), 1200, 0));
    bench.recovery.relief = 1200;
    try expect.equal(.granted, bench.recovery.permit(at(1000), 1200, 0));
    try expect.equal(.window, bench.recovery.permit(at(1000), 1200, 1200));
}

test "after a loss seven tenths of what arrives may go, before the window has room again" {
    var bench: Bench = .init();
    defer bench.deinit();
    const recovery = &bench.recovery;
    recovery.spaces.getPtr(.application).skip_at = std.math.maxInt(u62);
    for (0..10) |_| try bench.send(at(0));
    // The first is lost by the fourth. The window was 11 packets by then and falls to 7.7, with 8 in flight.
    try bench.acknowledgeEach(at(50), &.{3});
    try expect.equal(@as(u64, 8 * 1200), recovery.in_flight);
    try expect.equal(@as(u64, 9240), recovery.congestion.window);
    try expect.equal(@as(u64, 1200), recovery.allowance(at(50)));
    try bench.send(at(50));
    try expect.equal(@as(u64, 0), recovery.allowance(at(50)));
    // Of a packet that arrives while there is no room, 840 bytes may go.
    recovery.congestion.window = 6 * 1200;
    try bench.acknowledgeEach(at(51), &.{2});
    try expect.equal(@as(u64, 8 * 1200), recovery.in_flight);
    try expect.equal(@as(u64, 840), recovery.allowance(at(100)));
    // Once the window has as much room by itself, it alone counts.
    recovery.congestion.window = 9 * 1200;
    try bench.acknowledgeEach(at(52), &.{1});
    try expect.equal(@as(u64, 0), recovery.relief);
    try expect.equal(@as(u64, 2 * 1200), recovery.allowance(at(100)));
}

test "a loss that was none gives the window back what it took, once all its packets came after all" {
    var bench: Bench = .init();
    defer bench.deinit();
    const recovery = &bench.recovery;
    recovery.spaces.getPtr(.application).skip_at = std.math.maxInt(u62);
    for (0..10) |_| try bench.send(at(0));
    try bench.acknowledgeEach(at(50), &.{4});
    try expect.equalSlices(u64, &.{ 0, 1 }, bench.owner.lost.items);
    try expect.equal(@as(u64, 9240), recovery.congestion.window);
    try bench.acknowledgeEach(at(52), &.{1});
    try expect.equal(@as(u64, 9240), recovery.congestion.window);
    try bench.acknowledgeEach(at(53), &.{0});
    try expect.equal(@as(u64, 11 * 1200), recovery.congestion.window);
    try std.testing.expect(recovery.congestion.isInSlowStart());
    try expect.equal(@as(u64, 2), recovery.missing.returned);
    // From here on one may come four numbers late: the third waits for the seventh, and is lost by the eighth.
    try bench.acknowledgeEach(at(54), &.{6});
    try expect.equal(@as(usize, 2), bench.owner.lost.items.len);
    try bench.acknowledgeEach(at(54), &.{7});
    try expect.equalSlices(u64, &.{ 0, 1, 2 }, bench.owner.lost.items);
}

/// A path with round trips of 30 and 50 ms by turns, that was found to need `stretch` more. Of two packets that went at
/// 1000 and 1001 ms the second is acknowledged at 1041.
fn leaveOneOpen(bench: *Bench, stretch: time.Span) !void {
    const recovery = &bench.recovery;
    recovery.spaces.getPtr(.application).skip_at = std.math.maxInt(u62);
    for (0..10) |turn| {
        const begins: i64 = @intCast(100 * turn); // safe: below 1000
        try bench.send(at(begins));
        try bench.acknowledgeEach(at(begins + if (turn % 2 == 0) @as(i64, 30) else 50), &.{turn});
    }
    recovery.missing.need = .{ .apart = 1000, .stretch = stretch };
    try bench.send(at(1000));
    try bench.send(at(1001));
    try bench.acknowledgeEach(at(1041), &.{11});
}

test "a packet is lost as late as the path was found to need, and what it held goes once more when a probe would go" {
    var bench: Bench = .init();
    defer bench.deinit();
    const recovery = &bench.recovery;
    // The smoothed round trip is 38 ms by then, the newest 40, and a probe would go after 75.
    try leaveOneOpen(&bench, .literal("50ms"));
    const window = recovery.congestion.window;
    const overdue = recovery.deadline(situation).?;
    try expect.equal(at(1000).saturatingAdd(recovery.rtt.probeTimeout()), overdue);
    try recovery.expire(gpa, overdue, situation, &bench.owner);
    try expect.equalSlices(u64, &.{10}, bench.owner.overdue.items);
    // It is not lost, and nothing was made of it.
    try expect.equal(@as(usize, 0), bench.owner.lost.items.len + bench.owner.probed);
    try expect.equal(window, recovery.congestion.window);
    try expect.equal(@as(u64, 1200), recovery.in_flight);
    try expect.equal(@as(u6, 0), recovery.backoff);
    try std.testing.expect(!recovery.isProbing(.application));
    // Once: next it is lost, a round trip of 40 ms and 50 after it went.
    try expect.equal(at(1090), recovery.deadline(situation).?);
    try recovery.expire(gpa, at(1090), situation, &bench.owner);
    try expect.equalSlices(u64, &.{10}, bench.owner.overdue.items);
    try expect.equalSlices(u64, &.{10}, bench.owner.lost.items);
    try std.testing.expect(recovery.congestion.window < window);
}

test "a packet that is lost before a probe would go is not overdue first" {
    var bench: Bench = .init();
    defer bench.deinit();
    try leaveOneOpen(&bench, .literal("20ms"));
    try expect.equal(at(1060), bench.recovery.deadline(situation).?);
    try bench.recovery.expire(gpa, at(1060), situation, &bench.owner);
    try expect.equal(@as(usize, 0), bench.owner.overdue.items.len);
    try expect.equalSlices(u64, &.{10}, bench.owner.lost.items);
}

test "a packet is lost three probe timeouts after it went at the latest, and the last ones are asked for before that" {
    var bench: Bench = .init();
    defer bench.deinit();
    const recovery = &bench.recovery;
    try leaveOneOpen(&bench, .literal("1s"));
    const wait = recovery.rtt.probeTimeout();
    // The last packet of all, which nothing after it can tell of.
    try bench.send(at(1042));
    try recovery.expire(gpa, at(1000).saturatingAdd(wait), situation, &bench.owner);
    try expect.equalSlices(u64, &.{10}, bench.owner.overdue.items);
    // The peer may hold an ACK back for 25 ms.
    const asked = at(1042 + 25).saturatingAdd(wait);
    try expect.equal(asked, recovery.deadline(situation).?);
    try recovery.expire(gpa, asked, situation, &bench.owner);
    try std.testing.expect(recovery.isProbing(.application));
    // Of the two in flight only that one: the other's content went.
    try expect.equal(@as(usize, 1), bench.owner.probed);
    for (0..2) |_| try bench.send(asked);
    const lost_at = at(1000).saturatingAdd(wait.saturatingMul(3));
    try expect.equal(lost_at, recovery.deadline(situation).?);
    const window = recovery.congestion.window;
    try recovery.expire(gpa, lost_at, situation, &bench.owner);
    try expect.equalSlices(u64, &.{10}, bench.owner.lost.items);
    try std.testing.expect(recovery.congestion.window < window);
}

test "a probe has an overdue packet's content go where that had to wait, and is offered it once" {
    var bench: Bench = .init();
    defer bench.deinit();
    const recovery = &bench.recovery;
    try leaveOneOpen(&bench, .literal("1s"));
    bench.owner.is_busy = true;
    const wait = recovery.rtt.probeTimeout();
    try recovery.expire(gpa, at(1000).saturatingAdd(wait), situation, &bench.owner);
    try expect.equalSlices(u64, &.{10}, bench.owner.overdue.items);
    // The last packet went at 1001, so the probe counts from there.
    const asked = recovery.deadline(situation).?;
    try std.testing.expect(asked.compare(at(1000).saturatingAdd(wait.saturatingMul(3))) == .lt);
    try recovery.expire(gpa, asked, situation, &bench.owner);
    try std.testing.expect(recovery.isProbing(.application));
    try expect.equal(@as(usize, 1), bench.owner.probed);
    try expect.equalSlices(u64, &.{10}, bench.owner.overdue.items);
    try expect.equal(@as(usize, 0), bench.owner.lost.items.len);
}

test "a packet that comes late has the path given as much, also where it was not called lost" {
    var bench: Bench = .init();
    defer bench.deinit();
    const recovery = &bench.recovery;
    recovery.spaces.getPtr(.application).skip_at = std.math.maxInt(u62);
    for (0..3) |_| try bench.send(at(0));
    try bench.acknowledgeEach(at(50), &.{2});
    try bench.acknowledgeEach(at(55), &.{0});
    try expect.equal(@as(usize, 0), bench.owner.lost.items.len);
    try expect.equal(@as(u62, 3), recovery.missing.need.apart);
    try expect.equal(@as(time.Span, .literal("5ms")), recovery.missing.need.stretch);
    // One that is acknowledged in its turn needs nothing, whatever its round trip.
    try bench.send(at(60));
    try bench.acknowledgeEach(at(200), &.{3});
    try expect.equal(@as(time.Span, .literal("5ms")), recovery.missing.need.stretch);
}

test "a peer that holds an ACK back has its own losses found later, and pays for each as anybody does" {
    var bench: Bench = .init();
    defer bench.deinit();
    const recovery = &bench.recovery;
    try leaveOneOpen(&bench, time.zero);
    recovery.missing.need = .{};
    // It has the first, and says so a moment before nobody would hear it any more.
    const wait = recovery.rtt.probeTimeout();
    try recovery.expire(gpa, recovery.deadline(situation).?, situation, &bench.owner);
    try expect.equalSlices(u64, &.{10}, bench.owner.lost.items);
    try bench.acknowledgeEach(at(999).saturatingAdd(wait.saturatingMul(3)), &.{10});
    try expect.equal(@as(u64, 1), recovery.missing.returned);
    try std.testing.expect(recovery.missing.delay(&recovery.rtt).compare(wait.saturatingMul(3)) != .gt);
    // A packet that is lost keeps its place in the window until it is found, and takes its part of it then.
    try bench.send(at(2000));
    try bench.send(at(2001));
    try bench.acknowledgeEach(at(2041), &.{13});
    try expect.equal(@as(u64, 1200), recovery.in_flight);
    const window = recovery.congestion.window;
    var found = at(2041);
    while (bench.owner.lost.items.len == 1) {
        found = recovery.deadline(situation).?;
        try recovery.expire(gpa, found, situation, &bench.owner);
    }
    try expect.equalSlices(u64, &.{ 10, 12 }, bench.owner.lost.items);
    try expect.equal(at(2000).saturatingAdd(recovery.rtt.probeTimeout().saturatingMul(3)), found);
    try std.testing.expect(recovery.congestion.window < window);
}

/// Sends so many packets at 1000 ms on a path of one second that is found to need all the time there is.
fn sendBehind(bench: *Bench, many: usize) !void {
    const recovery = &bench.recovery;
    recovery.spaces.getPtr(.application).skip_at = std.math.maxInt(u62);
    try bench.send(at(0));
    try bench.acknowledgeEach(at(1000), &.{0});
    recovery.missing.need = .{ .apart = std.math.maxInt(u62), .stretch = .literal("1h") };
    for (0..many) |_| try bench.send(at(1000));
}

/// The packets from the place `from` up to `to`, both among them.
fn between(bench: *const Bench, from: usize, to: usize) wire.ack.Range {
    return .{ .smallest = .fromInt(bench.numbers.items[from]), .largest = .fromInt(bench.numbers.items[to]) };
}

test "an ACK that says nothing new costs its ranges, however many settled packets it names" {
    const many = 30_000;
    // As many as fit a datagram.
    const frames = 120;
    var bench: Bench = .init();
    defer bench.deinit();
    try sendBehind(&bench, many);
    const sent = &bench.recovery.spaces.getPtr(.application).sent;
    // The first of them is waited for, so all others stay.
    try bench.acknowledge(at(2000), &.{between(&bench, 2, many)});
    try expect.equal(@as(usize, many), sent.count());
    try expect.equal(@as(u64, 1200), bench.recovery.in_flight);
    sent.looks = 0;
    for (0..frames) |_| try bench.acknowledge(at(2000), &.{between(&bench, 2, many)});
    // All together look at each packet once, and at a few more.
    try std.testing.expect(sent.looks < many + 10 * frames);
    // Wherever a frame begins, it finds the way the others made.
    sent.looks = 0;
    for (0..frames) |i| try bench.acknowledge(at(2000), &.{between(&bench, 2 + i * (many / frames - 1), many)});
    try std.testing.expect(sent.looks < 40 * frames);
    try expect.equal(@as(usize, many), bench.owner.acknowledged.items.len);
}

test "each of many ACKs behind a packet that is waited for costs what it says that is new" {
    const many = 10_000;
    var bench: Bench = .init();
    defer bench.deinit();
    try sendBehind(&bench, many);
    const sent = &bench.recovery.spaces.getPtr(.application).sent;
    for (2..many + 1) |place| {
        sent.looks = 0;
        try bench.acknowledge(at(2000), &.{between(&bench, 2, place)});
        try std.testing.expect(sent.looks < 12);
    }
    try expect.equal(@as(usize, many), sent.count());
    // It comes, and nothing is kept.
    try bench.acknowledge(at(2000), &.{between(&bench, 1, 1)});
    try expect.equal(@as(usize, 0), sent.count());
    try expect.equal(@as(usize, 0), sent.records.len);
}

test "a bounded number of packets is kept behind one that is waited for, whatever the path was found to need" {
    var bench: Bench = .init();
    defer bench.deinit();
    try sendBehind(&bench, Missing.most_apart + 1);
    const recovery = &bench.recovery;
    recovery.missing.need = .{};
    recovery.missing.cameLate(at(9000), 1, at(0), 1_000_000, &recovery.rtt);
    const sent = &recovery.spaces.getPtr(.application).sent;
    try bench.acknowledge(at(2000), &.{between(&bench, 2, Missing.most_apart)});
    try expect.equal(@as(usize, 0), bench.owner.lost.items.len);
    try expect.equal(@as(usize, Missing.most_apart + 1), sent.count());
    try bench.acknowledge(at(2000), &.{between(&bench, Missing.most_apart + 1, Missing.most_apart + 1)});
    try expect.equalSlices(u64, &.{1}, bench.owner.lost.items);
    try expect.equal(@as(usize, 0), sent.count());
}

test "a packet whose ACK comes after three probe timeouts was lost" {
    var bench: Bench = .init();
    defer bench.deinit();
    const recovery = &bench.recovery;
    recovery.spaces.getPtr(.application).skip_at = std.math.maxInt(u62);
    for (0..10) |_| try bench.send(at(0));
    try bench.acknowledgeEach(at(50), &.{3});
    // Three times 50 and four times 25 ms.
    try bench.acknowledgeEach(at(451), &.{0});
    try expect.equal(@as(u64, 9240), recovery.congestion.window);
    try expect.equal(@as(u64, 0), recovery.missing.returned);
}

test "a packet that comes after all does not give back what a router's mark took" {
    var bench: Bench = .init();
    defer bench.deinit();
    const recovery = &bench.recovery;
    recovery.spaces.getPtr(.application).skip_at = std.math.maxInt(u62);
    for (0..10) |_| try bench.send(at(0));
    try bench.acknowledgeEach(at(50), &.{3});
    recovery.missing.keepCut();
    try bench.acknowledgeEach(at(52), &.{0});
    try expect.equal(@as(u64, 9240), recovery.congestion.window);
    try expect.equal(@as(u64, 1), recovery.missing.returned);
}
