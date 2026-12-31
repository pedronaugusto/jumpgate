//! What one packet number space has received: which numbers, kept as ranges to tell a duplicate and to write an ACK
//! from, and when an ACK has to go (RFC 9000 §13.2).
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Instant = time.Instant;
const Span = time.Span;
const PacketNumber = wire.PacketNumber;
const AckRange = wire.ack.Range;

/// The most ranges kept. Past them the lowest goes.
pub const max_ranges = 64;
/// How many packets that ask for an ACK get one at once.
const eliciting_threshold = 2;
/// The most numbers kept of packets whose data did not all find room. Past them the lowest goes.
pub const max_withheld = 16;

/// Largest first.
ranges: aegis.bounded.Array(AckRange, max_ranges) = .init,
/// Every number below it is taken for received: its range was let go, or it was among the withheld.
floor: u62 = 0,
/// The packets that were read, and are not acknowledged. In no order.
withheld: aegis.bounded.Array(PacketNumber, max_withheld) = .init,
/// Ranges below it are not reported any more: the peer has seen an ACK of them.
reported: u62 = 0,
/// When the largest number came.
largest_at: Instant = .epoch,
/// How many packets that ask for an ACK have had none.
waiting: u32 = 0,
/// When the ACK has to go by itself. Null where none is owed.
due: ?Instant = null,
/// How many packets came with each ECN mark.
marks: wire.ack.EcnCounts = .{ .ect0 = 0, .ect1 = 0, .ce = 0 },

const Acks = @This();

/// The largest number received.
pub fn largest(acks: *const Acks) ?PacketNumber {
    const ranges = acks.ranges.constItems();
    return if (ranges.len == 0) null else ranges[0].largest;
}

/// Whether the number was read already, acknowledged or not, or is so old that nobody knows any more.
pub fn isDuplicate(acks: *const Acks, number: PacketNumber) bool {
    if (number.int() < acks.floor) return true;
    for (acks.withheld.constItems()) |withheld| if (number.order(withheld) == .eq) return true;
    for (acks.ranges.constItems()) |range| {
        if (number.order(range.largest) == .gt) return false;
        if (number.order(range.smallest) != .lt) return true;
    }
    return false;
}

/// Takes note of a packet that opened and is no duplicate. `delay` is how long its ACK may wait where nothing asks for
/// it at once.
pub fn record(acks: *Acks, number: PacketNumber, now: Instant, eliciting: bool, delay: Span) void {
    const before = acks.largest();
    // Out of order: below the largest, or past a number that has not come (§13.2.1).
    const in_order = if (before) |last| number.int() > last.int() and number.int() - last.int() == 1 else number.int() == 0;
    if (before == null or number.order(before.?) == .gt) acks.largest_at = now;
    acks.insert(number);
    // One that comes late was in no ACK yet.
    acks.reported = @min(acks.reported, number.int());
    if (!eliciting) return;
    acks.waiting +|= 1;
    const at = if (!in_order or acks.waiting >= eliciting_threshold) now else now.saturatingAdd(delay);
    acks.due = time.earliest(acks.due, at);
}

/// The packet of which note was just taken came with `mark`. That a router's row is long is told at once (§13.2.1).
pub fn noteMark(acks: *Acks, now: Instant, mark: wire.Mark) void {
    const count = switch (mark) {
        .none => return,
        .ect0 => &acks.marks.ect0,
        .ect1 => &acks.marks.ect1,
        .ce => &acks.marks.ce,
    };
    count.* +|= 1;
    if (mark == .ce and acks.due != null) acks.due = now;
}

/// Takes note of a packet that was read, and whose data did not all find room. No ACK tells of it, so the peer sends the
/// data again under a new number. What else it held has acted, so a copy of it is a duplicate like any other (§12.3).
pub fn withhold(acks: *Acks, number: PacketNumber) void {
    acks.withheld.append(number) catch |err| switch (err) {
        error.Full => {
            var lowest = number;
            for (acks.withheld.items()) |*kept| {
                if (lowest.order(kept.*) == .gt) std.mem.swap(PacketNumber, &lowest, kept);
            }
            acks.floor = @max(acks.floor, lowest.int() +| 1);
        },
    };
}

/// The packet `number` came at `at`, before it could be opened.
pub fn cameAt(acks: *Acks, number: PacketNumber, at: Instant) void {
    const last = acks.largest() orelse return;
    if (last.order(number) == .eq) acks.largest_at = at;
}

fn insert(acks: *Acks, number: PacketNumber) void {
    const ranges = acks.ranges.items();
    var at: usize = 0;
    while (at < ranges.len and ranges[at].smallest.order(number) == .gt) at += 1;
    // The range above ends one past the number, the range below one before it, or neither does.
    const joins_above = at > 0 and ranges[at - 1].smallest.int() - number.int() == 1;
    const joins_below = at < ranges.len and number.int() - ranges[at].largest.int() == 1;
    if (joins_above and joins_below) {
        ranges[at - 1].smallest = ranges[at].smallest;
        _ = acks.ranges.remove(at) catch aegis.assert.never("the range below was just read");
    } else if (joins_above) {
        ranges[at - 1].smallest = number;
    } else if (joins_below) {
        ranges[at].largest = number;
    } else acks.insertAlone(at, number);
}

fn insertAlone(acks: *Acks, at: usize, number: PacketNumber) void {
    if (acks.ranges.isFull()) {
        // The lowest goes, and with it what lies below: it may be the number itself.
        const lowest = acks.ranges.constItems()[max_ranges - 1].largest;
        const gone = if (at == max_ranges) number else lowest;
        acks.floor = @max(acks.floor, gone.int() +| 1);
        if (at == max_ranges) return;
        _ = acks.ranges.pop();
    }
    acks.ranges.insert(at, .{ .smallest = number, .largest = number }) catch aegis.assert.never("a place was made, and it is one of the ranges'");
}

/// Whether an ACK has to go now.
pub fn isDue(acks: *const Acks, now: Instant) bool {
    return time.isPast(acks.due, now);
}

/// Whether a packet that goes anyway should have an ACK: something came that has had none.
pub fn isWanted(acks: *const Acks) bool {
    return acks.due != null;
}

/// The ACK to send, null where nothing was received. `exponent` is the one this end's parameters gave.
pub fn report(acks: *const Acks, now: Instant, exponent: wire.ack.DelayExponent) ?wire.ack.Report {
    const ranges = acks.ranges.constItems();
    if (ranges.len == 0) return null;
    var many: usize = 1;
    while (many < ranges.len and ranges[many].largest.int() >= acks.reported) many += 1;
    const held = time.between(acks.largest_at, now).convertClamped(.microsecond, u64, .down);
    const has_marks = acks.marks.ect0 > 0 or acks.marks.ect1 > 0 or acks.marks.ce > 0;
    return .{ .scaled_delay = wire.ack.scaleDelay(held, exponent), .ranges = ranges[0..many], .ecn = if (has_marks) acks.marks else null };
}

/// An ACK went out. Another is owed only once another packet asks for it.
pub fn sent(acks: *Acks) void {
    acks.waiting = 0;
    acks.due = null;
}

/// The peer has the ACK whose largest number was `largest_reported`: what lies below needs no other (§13.2.4).
pub fn acknowledged(acks: *Acks, largest_reported: PacketNumber) void {
    acks.reported = @max(acks.reported, largest_reported.int());
}
