//! ECN as RFC 9000 §13.4.2 has it: a router whose row grows long marks a packet instead of dropping it, and the peer counts
//! the marks that come. That is a loss told of without one.
//!
//! Some networks take the marks off, set them all, or drop what has one. So the first packets on a path are a test, and what
//! the peer counts is checked against what went with every ACK. A path that fails is marked no more.
const wire = @import("../wire.zig");
const time = @import("time.zig");
const PacketSize = @import("PacketSize.zig");
const Strikes = @import("Strikes.zig");
const Instant = time.Instant;
const Span = time.Span;
const EcnCounts = wire.ack.EcnCounts;

/// How many packets the test has, and how many probe timeouts it lasts (§13.4.2).
const test_packets = 10;
const test_timeouts = 3;

pub const Phase = enum {
    /// The socket cannot, or nobody asked for it.
    off,
    /// The first packets went with a mark, or will, and the peer has not told of any.
    testing,
    /// Packets go marked, and what the peer counts of them agrees.
    capable,
    /// The path or the peer does not carry marks, or not truly: packets go without.
    failed,
};

phase: Phase = .off,
/// How many packets went with a mark, on any path.
total: u64 = 0,
/// What the peer told of last.
told: EcnCounts = .{ .ect0 = 0, .ect1 = 0, .ce = 0 },
/// The test's packets: how many went, came, and were lost, and when no more go.
tested: u32 = 0,
came: u32 = 0,
gone: u32 = 0,
until: Instant = .epoch,
/// How many packets a router marked, as far as the peer was believed.
congested: u64 = 0,
strikes: Strikes = .{},

const Marks = @This();

/// The path is another one: what the last did to marks says nothing of it. The peer's counts go on.
pub fn restart(marks: *Marks) void {
    if (marks.phase == .off) return;
    marks.* = .{ .phase = .testing, .total = marks.total, .told = marks.told, .congested = marks.congested };
}

/// Whether the next packet is to have a mark.
pub fn wants(marks: *Marks, now: Instant) bool {
    marks.judge(now);
    return switch (marks.phase) {
        .off, .failed => false,
        .testing => marks.isAsking(now),
        .capable => true,
    };
}

/// A packet went with one.
pub fn sent(marks: *Marks, now: Instant, probe_timeout: Span) void {
    marks.total += 1;
    if (marks.phase != .testing) return;
    if (marks.tested == 0) marks.until = now.saturatingAdd(probe_timeout.saturatingMul(test_timeouts));
    marks.tested += 1;
}

/// Whether the test still has packets to send.
fn isAsking(marks: *const Marks, now: Instant) bool {
    return marks.tested == 0 or (marks.tested < test_packets and !time.isDue(marks.until, now));
}

/// Ends a test all of whose packets were lost, or came with the mark of congestion.
fn judge(marks: *Marks, now: Instant) void {
    if (marks.phase != .testing or marks.isAsking(now)) return;
    if (marks.came + marks.gone >= marks.tested) marks.phase = .failed;
}

/// The marked packet `number` was acknowledged.
pub fn arrived(marks: *Marks, number: u62) void {
    marks.strikes.clear(number);
}

/// The marked packet `number` was called lost, and was acknowledged after all.
pub fn returned(marks: *Marks, number: u62) void {
    if (marks.phase == .testing) marks.gone -|= 1;
    marks.arrived(number);
}

/// An ACK that reached further than any before told of `counts`, and `many` marked packets were acknowledged with it for the
/// first time. Returns whether a router marked some of them: the window is to fall as for a loss (RFC 9002 §7.1).
///
/// One that reaches no further may be older than the last, with lower counts, and is not to be asked (§13.4.2.1).
pub fn heard(marks: *Marks, now: Instant, counts: ?EcnCounts, many: u32) bool {
    const before = marks.told;
    const after = counts orelse {
        // The peer does not say, or cannot see them.
        if (many > 0) marks.fail();
        return false;
    };
    marks.told = after;
    if (marks.phase != .testing and marks.phase != .capable) return false;
    // This end marks with ECT(0) alone, and no router takes a count back.
    const is_wrong = after.ect0 < before.ect0 or after.ce < before.ce or after.ect1 != before.ect1;
    if (is_wrong or @as(u64, after.ect0) + after.ce > marks.total) {
        marks.fail();
        return false;
    }
    const plain = after.ect0 - before.ect0;
    const full = after.ce - before.ce;
    // Somewhere the mark was taken off.
    if (@as(u64, plain) + full < many) {
        marks.fail();
        return false;
    }
    if (marks.phase == .testing) {
        marks.came += many;
        // Where all come with the mark of congestion, the path sets it on everything.
        if (many == 0 or plain == 0) {
            marks.judge(now);
            return false;
        }
        marks.phase = .capable;
    }
    marks.congested += full;
    return full > 0;
}

/// The marked packet `number` of `len` bytes was lost, and `next` is the number to be sent next. Rounds of them in which none
/// came through are the path's doing: it drops what is marked. Where the packet was a large one that may be its size, which
/// is asked first.
pub fn lost(marks: *Marks, now: Instant, number: u62, len: u32, next: u62) void {
    switch (marks.phase) {
        .off, .failed => {},
        .testing => {
            marks.gone += 1;
            marks.judge(now);
        },
        .capable => if (len <= PacketSize.least and marks.strikes.add(number, next)) marks.fail(),
    }
}

fn fail(marks: *Marks) void {
    if (marks.phase != .off) marks.phase = .failed;
}
