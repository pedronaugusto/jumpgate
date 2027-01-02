const std = @import("std");
const expect = @import("shakedown").expect;
const time = @import("time.zig");
const Lifetime = @import("Lifetime.zig");
const Instant = time.Instant;

const probe_timeout: time.Span = .literal("100ms");

fn at(milliseconds: i64) Instant {
    return Instant.epoch.saturatingAdd(time.Span.literal("1ms").saturatingMul(milliseconds));
}

test "the shorter idle time counts, and from the last thing heard or first asked" {
    var life: Lifetime = .init(at(0), .literal("30s"), null);
    life.agree(.literal("10s"));
    life.heard(at(1000));
    try expect.equal(at(11_000), life.deadline(probe_timeout, true).?);
    life.asked(at(2000));
    try expect.equal(at(12_000), life.deadline(probe_timeout, true).?);
    // A second question before an answer changes nothing.
    life.asked(at(3000));
    try expect.equal(at(12_000), life.deadline(probe_timeout, true).?);
    life.expire(at(11_999), probe_timeout);
    try std.testing.expect(life.isAlive());
    life.expire(at(12_000), probe_timeout);
    try expect.equal(Lifetime.Phase.over, life.phase);
    try std.testing.expect(life.ending.? == .idle);
}

test "the idle time is never below three probe timeouts" {
    var life: Lifetime = .init(at(0), .literal("1ms"), null);
    try expect.equal(at(300), life.deadline(probe_timeout, true).?);
    life = .init(at(0), null, null);
    try std.testing.expect(life.deadline(probe_timeout, true) == null);
}

test "a keep-alive is due after the quiet, and only where a PING may go" {
    var life: Lifetime = .init(at(0), .literal("30s"), .literal("5s"));
    try expect.equal(at(5000), life.deadline(probe_timeout, true).?);
    try expect.equal(at(30_000), life.deadline(probe_timeout, false).?);
    try std.testing.expect(!life.isKeepAliveDue(at(4999)));
    try std.testing.expect(life.isKeepAliveDue(at(5000)));
    life.asked(at(5000));
    try std.testing.expect(!life.isKeepAliveDue(at(5000)));
}

test "a closed connection answers the first datagram, then the second after it, then the fourth" {
    var life: Lifetime = .init(at(0), .literal("30s"), null);
    life.close(at(0), .{ .here = .{ .application = 7 } }, "done", probe_timeout);
    try expect.equalSlices(u8, "done", life.words());
    var answers: [8]bool = undefined;
    life.is_farewell_due = false;
    for (&answers) |*answer| {
        life.heardLate(1200);
        answer.* = life.is_farewell_due;
        life.is_farewell_due = false;
    }
    try expect.equalSlices(bool, &.{ true, false, true, false, false, false, true, false }, &answers);
    try expect.equal(at(300), life.deadline(probe_timeout, true).?);
    life.expire(at(300), probe_timeout);
    try expect.equal(Lifetime.Phase.over, life.phase);
}

test "a closed connection's answers have three times the bytes that came since" {
    var life: Lifetime = .init(at(0), .literal("30s"), null);
    life.close(at(0), .{ .here = .{ .application = 7 } }, "", probe_timeout);
    // The first answers nobody.
    try expect.equal(@as(u64, std.math.maxInt(u64)), life.farewellRoom());
    life.told(1200);
    try expect.equal(@as(u64, 0), life.farewellRoom());
    life.heardLate(21);
    try expect.equal(@as(u64, 63), life.farewellRoom());
    life.told(40);
    try expect.equal(@as(u64, 23), life.farewellRoom());
    life.heardLate(21);
    try expect.equal(@as(u64, 86), life.farewellRoom());
}

test "words are cut to what is kept, and the first ending stays" {
    var life: Lifetime = .init(at(0), .literal("30s"), null);
    const long: [500]u8 = @splat('x');
    life.drain(at(0), .{ .peer = .{ .application = 1 } }, &long, probe_timeout);
    try expect.equal(@as(usize, Lifetime.max_reason), life.words().len);
    life.close(at(1), .idle, "no", probe_timeout);
    try std.testing.expect(life.ending.? == .peer);
    try expect.equal(Lifetime.Phase.draining, life.phase);
}
