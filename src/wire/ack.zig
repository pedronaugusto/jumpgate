//! What an ACK frame holds (RFC 9000 §19.3): the ranges of packet numbers that were received, largest first, how
//! long the largest waited for its answer, and the counts of ECN's marks. A received frame's ranges are walked, never
//! put in a table: they lie in the packet, two numbers each, so a packet's size bounds the walk.
const std = @import("std");
const aegis = @import("aegis");
const varint = @import("varint.zig");
const Cursor = @import("Cursor.zig");
const PacketNumber = @import("packet/number.zig").PacketNumber;
const Io = std.Io;

/// Packet numbers in a row, both ends among them.
pub const Range = struct { smallest: PacketNumber, largest: PacketNumber };

/// What an IP header says of the routers on its way (RFC 3168): that nobody is to mark it, that they may, by either of two
/// codes, or that one of them did, as its row was long.
pub const Mark = enum(u2) { none = 0b00, ect1 = 0b01, ect0 = 0b10, ce = 0b11 };

/// How many packets came with each mark, since the space began.
pub const EcnCounts = struct { ect0: u62, ect1: u62, ce: u62 };

/// A time as an ACK frame's delay counts it.
pub const Microseconds = aegis.units.Duration(.microsecond, u64);

/// The exponent an endpoint's delays are cut by (`Parameters.ack_delay_exponent`).
pub const DelayExponent = aegis.int.Ranged(u8, 0, 20);

/// Why an ACK frame is refused.
pub const Error = Cursor.Error || error{
    /// A range reaches below packet 0.
    NegativePacketNumber,
};

/// An ACK frame as it was received.
pub const Ack = struct {
    /// The largest number acknowledged.
    largest: PacketNumber,
    /// As the frame has it: `delay` gives a time.
    scaled_delay: u62,
    /// How many packets in a row before the largest are acknowledged with it.
    first_range: u62,
    /// How many ranges follow, and their bytes, walked to their end once when the frame was read.
    range_count: u62,
    encoded: []const u8,
    ecn: ?EcnCounts,

    /// Reads what follows the frame's type.
    pub fn read(cursor: *Cursor, with_ecn: bool) Error!Ack {
        const largest = try cursor.number();
        const scaled_delay = try cursor.number();
        const range_count = try cursor.number();
        const first_range = try cursor.number();
        if (first_range > largest) return error.NegativePacketNumber;
        const from = cursor.rest;
        // Each range takes two bytes or more, so a count past that has no bytes to walk.
        if (range_count > from.len / 2) return error.Truncated;
        var smallest = largest - first_range;
        var left = range_count;
        while (left > 0) : (left -= 1) smallest = (try nextRange(cursor, smallest)).smallest.int();
        const encoded = from[0 .. from.len - cursor.rest.len];
        const ecn: ?EcnCounts = if (with_ecn)
            .{ .ect0 = try cursor.number(), .ect1 = try cursor.number(), .ce = try cursor.number() }
        else
            null;
        return .{ .largest = .fromInt(largest), .scaled_delay = scaled_delay, .first_range = first_range, .range_count = range_count, .encoded = encoded, .ecn = ecn };
    }

    /// Writes what follows the frame's type, byte for byte what `read` took where that was written shortest.
    pub fn write(ack: *const Ack, w: *Io.Writer) Io.Writer.Error!void {
        for ([_]u62{ ack.largest.int(), ack.scaled_delay, ack.range_count, ack.first_range }) |value| try varint.write(w, value);
        try w.writeAll(ack.encoded);
        if (ack.ecn) |counts| try writeEcn(w, counts);
    }

    /// The bytes `write` takes.
    pub fn encodedLen(ack: *const Ack) usize {
        var len = ack.encoded.len + ecnLen(ack.ecn);
        for ([_]u62{ ack.largest.int(), ack.scaled_delay, ack.range_count, ack.first_range }) |value| len += varint.encodedLen(value);
        return len;
    }

    /// The ranges, largest first, none touching the next.
    pub fn ranges(ack: *const Ack) Ranges {
        const smallest: PacketNumber = .fromInt(ack.largest.int() -| ack.first_range);
        return .{ .cursor = .init(ack.encoded), .following = .{ .smallest = smallest, .largest = ack.largest } };
    }

    /// How long the peer says it held the largest packet back, `exponent` being the one of its transport parameters. A
    /// delay past what 64 bits of microseconds hold is that most. The peer may say anything: cap it by its `max_ack_delay`.
    pub fn delay(ack: *const Ack, exponent: DelayExponent) Microseconds {
        return .fromRaw(@as(u64, ack.scaled_delay) <<| exponent.widen(u6));
    }
};

/// A walk over the ranges of an `Ack`.
pub const Ranges = struct {
    cursor: Cursor,
    following: ?Range,

    pub fn next(ranges: *Ranges) ?Range {
        const range = ranges.following orelse return null;
        // `Ack.read` took these bytes to their end, so they stop only where the last range does.
        ranges.following = nextRange(&ranges.cursor, range.smallest.int()) catch |err| switch (err) {
            error.Truncated, error.NegativePacketNumber => null,
        };
        return range;
    }
};

/// The range after one whose smallest number is `above`.
fn nextRange(cursor: *Cursor, above: u62) Error!Range {
    const gap = try cursor.number();
    const length = try cursor.number();
    // One number at least is not acknowledged between two ranges, and the gap counts the others.
    if (above < 2 or gap > above - 2) return error.NegativePacketNumber;
    const largest = above - 2 - gap;
    if (length > largest) return error.NegativePacketNumber;
    return .{ .smallest = .fromInt(largest - length), .largest = .fromInt(largest) };
}

/// An ACK frame to send, from a list of what was received.
pub const Report = struct {
    /// As the frame has it: `scaleDelay` makes it.
    scaled_delay: u62 = 0,
    /// At least one, the largest first, one number or more missing between any two.
    ranges: []const Range,
    ecn: ?EcnCounts = null,

    /// The ranges are none, or not in that order.
    pub const InvalidRanges = error{InvalidRanges};

    /// As many of the ranges as an ACK frame of `room` bytes, its type among them, holds, the largest first. Null where
    /// not even one fits.
    pub fn fitting(report: Report, room: usize) InvalidRanges!?Report {
        const first = try report.firstRange();
        const fixed = 1 + varint.encodedLen(first.largest.int()) + varint.encodedLen(report.scaled_delay) +
            varint.encodedLen(first.largest.int() - first.smallest.int()) + ecnLen(report.ecn);
        if (fixed + varint.encodedLen(0) > room) return null;
        var taken: usize = 1;
        var len = fixed;
        while (taken < report.ranges.len) : (taken += 1) {
            const step: Step = try .between(report.ranges[taken - 1], report.ranges[taken]);
            len += step.encodedLen();
            if (len + varint.encodedLen(count(taken)) > room) break;
        }
        return .{ .scaled_delay = report.scaled_delay, .ranges = report.ranges[0..taken], .ecn = report.ecn };
    }

    /// The bytes `write` takes.
    pub fn encodedLen(report: Report) InvalidRanges!usize {
        const first = try report.firstRange();
        var len = 1 + varint.encodedLen(first.largest.int()) + varint.encodedLen(report.scaled_delay) +
            varint.encodedLen(count(report.ranges.len - 1)) + varint.encodedLen(first.largest.int() - first.smallest.int()) + ecnLen(report.ecn);
        for (report.ranges[1..], report.ranges[0 .. report.ranges.len - 1]) |range, above| {
            const step: Step = try .between(above, range);
            len += step.encodedLen();
        }
        return len;
    }

    /// Writes the whole frame, its type first. The ranges are checked before a byte is written.
    pub fn write(report: Report, w: *Io.Writer) (Io.Writer.Error || InvalidRanges)!void {
        _ = try report.encodedLen();
        const first = report.ranges[0];
        try w.writeByte(if (report.ecn == null) 0x02 else 0x03);
        try varint.write(w, first.largest.int());
        try varint.write(w, report.scaled_delay);
        try varint.write(w, count(report.ranges.len - 1));
        try varint.write(w, first.largest.int() - first.smallest.int());
        for (report.ranges[1..], report.ranges[0 .. report.ranges.len - 1]) |range, above| {
            const step: Step = try .between(above, range);
            try varint.write(w, step.gap);
            try varint.write(w, step.length);
        }
        if (report.ecn) |counts| try writeEcn(w, counts);
    }

    fn firstRange(report: Report) InvalidRanges!Range {
        if (report.ranges.len == 0) return error.InvalidRanges;
        const first = report.ranges[0];
        if (first.smallest.order(first.largest) == .gt) return error.InvalidRanges;
        return first;
    }
};

/// A delay as a frame has it, cut by this endpoint's own exponent. One too long to be written is the longest there is.
pub fn scaleDelay(delay: Microseconds, exponent: DelayExponent) u62 {
    return @min(delay.raw() >> exponent.widen(u6), std.math.maxInt(u62));
}

/// A range as the frame has it, by its distance from the one above.
const Step = struct {
    gap: u62,
    length: u62,

    fn between(above: Range, range: Range) Report.InvalidRanges!Step {
        const from = above.smallest.int();
        const largest = range.largest.int();
        const smallest = range.smallest.int();
        if (smallest > largest or from < 2 or largest > from - 2) return error.InvalidRanges;
        return .{ .gap = from - 2 - largest, .length = largest - smallest };
    }

    fn encodedLen(step: Step) usize {
        return varint.encodedLen(step.gap) + varint.encodedLen(step.length);
    }
};

/// A length of a slice as a number on the wire.
fn count(items: usize) u62 {
    return @intCast(items); // safe: no slice has 2^62 items
}

fn ecnLen(ecn: ?EcnCounts) usize {
    const counts = ecn orelse return 0;
    return varint.encodedLen(counts.ect0) + varint.encodedLen(counts.ect1) + varint.encodedLen(counts.ce);
}

fn writeEcn(w: *Io.Writer, counts: EcnCounts) Io.Writer.Error!void {
    try varint.write(w, counts.ect0);
    try varint.write(w, counts.ect1);
    try varint.write(w, counts.ce);
}
