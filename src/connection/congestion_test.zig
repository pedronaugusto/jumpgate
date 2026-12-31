//! The round trip, the window and the pacer, each by itself. Expected numbers are worked out beside them from the RFCs'
//! formulas.
const std = @import("std");
const expect = @import("shakedown").expect;
const time = @import("time.zig");
const Rtt = @import("Rtt.zig");
const HyStart = @import("HyStart.zig");
const Cubic = @import("Cubic.zig");
const Pacer = @import("Pacer.zig");
const NewReno = @import("../testing/NewReno.zig");
const Instant = time.Instant;
const Span = time.Span;

const millisecond: Span = .literal("1ms");
const packet = 1200;

fn milliseconds(count: i64) Span {
    return millisecond.saturatingMul(count);
}

fn at(count: i64) Instant {
    return Instant.epoch.saturatingAdd(milliseconds(count));
}

test "the first round trip is taken whole, the next by an eighth, its variation by a quarter" {
    var rtt: Rtt = .{};
    // Before the first: 333 ms and four times half of it (RFC 9002 §6.2.2).
    try expect.equal(milliseconds(999), rtt.probeTimeout());
    rtt.sample(at(0), milliseconds(80), time.zero);
    try expect.equal(milliseconds(80), rtt.smoothed);
    try expect.equal(milliseconds(40), rtt.variation);
    // 120 ms of which the peer held 16: adjusted 104, 24 from the smoothed one as it was (erratum 7539).
    // variation = (3 * 40 + 24) / 4 = 36, smoothed = (7 * 80 + 104) / 8 = 83.
    rtt.sample(at(100), milliseconds(120), milliseconds(16));
    try expect.equal(milliseconds(36), rtt.variation);
    try expect.equal(milliseconds(83), rtt.smoothed);
    try expect.equal(milliseconds(120), rtt.latest);
    try expect.equal(milliseconds(80), rtt.least);
    try expect.equal(milliseconds(83 + 4 * 36), rtt.probeTimeout());
    // Nine eighths of the longer one.
    try expect.equal(milliseconds(135), rtt.lossDelay());
}

test "a delay that would take the round trip below the least is not believed" {
    var rtt: Rtt = .{};
    rtt.sample(at(0), milliseconds(80), time.zero);
    // 88 with 16 held would be 72, less than 80: taken as 88. smoothed = (7 * 80 + 88) / 8 = 81.
    rtt.sample(at(100), milliseconds(88), milliseconds(16));
    try expect.equal(milliseconds(81), rtt.smoothed);
}

test "after a dead path the least round trip is the next one" {
    var rtt: Rtt = .{};
    rtt.sample(at(0), milliseconds(80), time.zero);
    rtt.forgetLeast();
    rtt.sample(at(100), milliseconds(120), time.zero);
    try expect.equal(milliseconds(120), rtt.least);
    rtt.sample(at(200), milliseconds(130), time.zero);
    try expect.equal(milliseconds(120), rtt.least);
}

/// One round: eight ACKs of one round trip each. Returns whether slow start ended.
fn round(hystart: *HyStart, next: *u62, measured: Span) bool {
    var is_over = false;
    const end = next.* + 8;
    while (next.* < end) : (next.* += 1) is_over = hystart.sample(next.*, end, measured) or is_over;
    return is_over;
}

test "slow start ends after five rounds of longer round trips" {
    var hystart: HyStart = .{};
    var next: u62 = 0;
    for (0..3) |_| try std.testing.expect(!round(&hystart, &next, milliseconds(40)));
    try expect.equal(.standard, hystart.phase);
    // An eighth of 40 ms is 5: 44 is not longer enough, 45 is.
    try std.testing.expect(!round(&hystart, &next, milliseconds(44)));
    try expect.equal(.standard, hystart.phase);
    // An eighth of 44 is 5.5.
    var rounds: usize = 1;
    while (!round(&hystart, &next, milliseconds(50))) rounds += 1;
    try expect.equal(.conservative, hystart.phase);
    try std.testing.expect(rounds >= 5 and rounds <= 6);
}

test "slow start goes on where the round trips get shorter again" {
    var hystart: HyStart = .{};
    var next: u62 = 0;
    for (0..2) |_| _ = round(&hystart, &next, milliseconds(40));
    // The first ACK of a round still belongs to the one before, so the second of these finds the first long enough.
    for (0..2) |_| _ = round(&hystart, &next, milliseconds(60));
    try expect.equal(.conservative, hystart.phase);
    try std.testing.expect(!round(&hystart, &next, milliseconds(42)));
    try expect.equal(.standard, hystart.phase);
}

test "the first window is ten packets, and an ACK of a full one doubles it" {
    var cubic: Cubic = .init(packet);
    try expect.equal(@as(u64, 12_000), cubic.window);
    for (0..10) |_| cubic.acknowledged(at(50), at(0), packet, milliseconds(50), true);
    try expect.equal(@as(u64, 24_000), cubic.window);
    // A window nobody fills says nothing about the path.
    cubic.acknowledged(at(60), at(1), packet, milliseconds(50), false);
    try expect.equal(@as(u64, 24_000), cubic.window);
}

test "a loss takes three tenths of the window, once for all that was in flight" {
    var cubic: Cubic = .init(packet);
    cubic.window = 100 * packet;
    try std.testing.expect(cubic.lost(at(100), at(90)));
    try expect.equal(@as(u64, 70 * packet), cubic.window);
    try std.testing.expect(!cubic.lost(at(110), at(95)));
    try expect.equal(@as(u64, 70 * packet), cubic.window);
    // The top was 100 and 70 was not back there: the next curve makes for 70 * 0.85.
    try std.testing.expect(cubic.lost(at(200), at(190)));
    try expect.equal(@as(u64, 49 * packet), cubic.window);
    try std.testing.expect(@abs(cubic.curve.top.? - 59.5) < 1e-9);
    cubic.collapse();
    try expect.equal(@as(u64, 2 * packet), cubic.window);
}

/// Runs a window over a path of 100 ms for `rounds` round trips from its loss at time 0, each round's ACKs in one.
fn afterLoss(comptime Window: type, from: u64, rounds: i64) u64 {
    var window: Window = .init(packet);
    window.window = from;
    _ = window.lost(at(0), at(0));
    for (1..@intCast(rounds + 1)) |i| {
        const now = at(100 * @as(i64, @intCast(i)));
        const packets: usize = @intCast(window.window / packet);
        for (0..packets) |_| window.acknowledged(now, now, packet, milliseconds(100), true);
    }
    return window.window;
}

test "the curve is back at the window before the loss when the RFC says" {
    // From 700 packets back to 1000: K = cbrt(1000 * 0.3 / 0.4) = 9.09 seconds (RFC 9438 §4.2), counted from the first
    // ACK after the loss, so at 9.19 on this clock. At 10 the curve is at 1000 + 0.4 * (10 - 9.09)^3 = 1000.3.
    const at_eight = afterLoss(Cubic, 1000 * packet, 80);
    const at_ten = afterLoss(Cubic, 1000 * packet, 100);
    try std.testing.expect(at_eight < 1000 * packet);
    try std.testing.expect(at_eight > 980 * packet);
    try std.testing.expect(at_ten >= 1000 * packet);
    try std.testing.expect(at_ten < 1010 * packet);
}

test "beside NewReno the window never comes out much smaller, and on a long path far larger" {
    // A small window: the part of CUBIC that follows NewReno. On average over the time between two losses they are to be
    // alike, so CUBIC, which falls less, may be behind at the end by what it was ahead at the start.
    const small = afterLoss(Cubic, 20 * packet, 10);
    const small_reference = afterLoss(NewReno, 20 * packet, 10);
    try std.testing.expect(small + 2 * packet >= small_reference);
    const large = afterLoss(Cubic, 1000 * packet, 100);
    const large_reference = afterLoss(NewReno, 1000 * packet, 100);
    // NewReno: 500 packets and one more for each round trip.
    try std.testing.expect(large_reference <= 601 * packet);
    try std.testing.expect(large > 3 * large_reference / 2);
}

test "ten packets go at once, the next when its bytes are saved up" {
    var pacer: Pacer = .{};
    // 1200 bytes each 10 ms.
    const pace: Pacer.Pace = .{ .rate = 120_000, .packet = packet };
    for (0..10) |_| {
        try std.testing.expect(pacer.has(at(0), packet, pace));
        pacer.spend(at(0), packet, pace);
    }
    try std.testing.expect(!pacer.has(at(0), packet, pace));
    const ready = pacer.readyAt(at(0), packet, pace);
    try expect.equal(at(10), ready);
    try std.testing.expect(pacer.has(ready, packet, pace));
    // A pause saves up one burst and no more.
    pacer.spend(at(1000), 10 * packet, pace);
    try std.testing.expect(!pacer.has(at(1000), packet, pace));
}
