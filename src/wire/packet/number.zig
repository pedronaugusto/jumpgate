//! Packet numbers (RFC 9000 §12.3, §17.1 and appendix A): counted up to 2^62-1 in each of three spaces, sent as
//! their last 1 to 4 bytes, and restored from those by the number that is expected next.
const std = @import("std");

/// The number of a packet in its space.
pub const PacketNumber = enum(u62) {
    _,

    pub fn fromInt(value: u62) PacketNumber {
        return @fromBackingInt(value);
    }

    pub fn int(number: PacketNumber) u62 {
        return @backingInt(number);
    }

    /// The number after this one, null past 2^62-1: a connection that gets there ends, without a word.
    pub fn next(number: PacketNumber) ?PacketNumber {
        const after = std.math.add(u62, @backingInt(number), 1) catch |err| switch (err) {
            error.Overflow => return null,
        };
        return @fromBackingInt(after);
    }

    pub fn order(number: PacketNumber, other: PacketNumber) std.math.Order {
        return std.math.order(@backingInt(number), @backingInt(other));
    }
};

/// The three spaces, each counting from 0. A packet is acknowledged in its own.
pub const Space = enum { initial, handshake, application };

/// How many bytes of a number are sent, as the last two bits of a packet's first byte say it.
pub const Len = enum(u2) {
    one,
    two,
    three,
    four,

    /// 1 to 4.
    pub fn bytes(len: Len) usize {
        return @as(usize, @backingInt(len)) + 1;
    }

    /// How many numbers that many bytes tell apart.
    fn window(len: Len) u64 {
        return @as(u64, 1) << @intCast(8 * len.bytes()); // safe: 8 to 32
    }
};

/// The last bytes of a number, as a header has them.
pub const Truncated = struct { value: u32, len: Len };

/// `number` cut to the fewest bytes the peer restores it from. `acknowledged` is the largest number of its
/// space the peer has acknowledged, null before the first; then the number is sent whole.
///
/// An encoding of n bits has to tell more than twice as many numbers apart as lie between the two (§17.1). The
/// algorithm of appendix A.2 misses that by one where the distance is 2^7, 2^15 or 2^23; this is the
/// algorithm as erratum 9281 corrects it. `TooFarAhead` where four bytes are not enough: 2^31 packets are
/// unacknowledged, and no more can be sent.
pub fn truncate(number: PacketNumber, acknowledged: ?PacketNumber) error{ TooFarAhead, AlreadyAcknowledged }!Truncated {
    const full: u64 = @backingInt(number);
    const distance = if (acknowledged) |largest| blk: {
        if (full <= @backingInt(largest)) return error.AlreadyAcknowledged;
        break :blk full - @backingInt(largest);
    } else full + 1;
    for ([_]Len{ .one, .two, .three, .four }) |len| {
        if (len.window() > 2 * distance) return .{ .value = @truncate(full & (len.window() - 1)), .len = len };
    }
    return error.TooFarAhead;
}

/// The full number of a packet: of those that end in `truncated`, the nearest to the one expected next.
/// `largest` is the largest number of the space that was read in a packet that opened, null before the first.
///
/// Appendix A.3's algorithm, and where that would give a number past 2^62-1, which no packet has, the one a
/// window below it. A number restored wrongly is found out when the packet is opened, as it is part of the nonce.
pub fn restore(truncated: Truncated, largest: ?PacketNumber) PacketNumber {
    const limit: u64 = 1 << 62;
    const expected: u64 = if (largest) |number| @as(u64, @backingInt(number)) + 1 else 0;
    const window = truncated.len.window();
    const half = window / 2;
    const candidate = (expected & ~(window - 1)) | (truncated.value & (window - 1));
    const restored = if (candidate + half <= expected and candidate + window < limit)
        candidate + window
    else if ((candidate > expected + half or candidate >= limit) and candidate >= window)
        candidate - window
    else
        candidate;
    return @fromBackingInt(@as(u62, @intCast(restored))); // safe: below 2^62, as a candidate past it was moved down
}
