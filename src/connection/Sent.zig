//! The packets of one space that are in flight, in the order they went, and what each held, so that it can be sent
//! anew where one is lost. A packet leaves once it and all before it were acknowledged or lost.
//!
//! Behind one that is waited for many lie that are settled. A walk steps over those: each knows how far on the next is that
//! may still fly, and learns more of it with each walk that comes by, so that what n of them cost all walks together is some
//! n log n steps, and a walk that comes again takes a few.
const std = @import("std");
const builtin = @import("builtin");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const AddressToken = @import("AddressToken.zig");
const LocalIds = @import("LocalIds.zig");
const PeerIds = @import("PeerIds.zig");
const Range = @import("Ranges.zig").Range;
const Allocator = std.mem.Allocator;

/// Something a packet held that somebody has to hear the fate of.
pub const Record = union(enum) {
    /// The largest number of the ACK in it.
    ack: wire.PacketNumber,
    /// Bytes of the handshake, of the packet's own level.
    crypto: Range,
    stream: StreamBytes,
    reset_stream: wire.StreamId,
    reset_stream_at: ResetAt,
    stop_sending: wire.StreamId,
    max_data,
    max_stream_data: wire.StreamId,
    max_streams: wire.Direction,
    /// The id of the peer's that is given up.
    retire_connection_id: PeerIds.Number,
    /// The id of this end's that the peer is told of.
    new_connection_id: LocalIds.Number,
    new_token: AddressToken.Number,
    handshake_done,
    /// The caller's number for a datagram it wants to hear of.
    datagram: u64,

    pub const StreamBytes = struct { id: wire.StreamId, range: Range, fin: bool };
    /// A later frame may promise less, so the size tells which one it was.
    pub const ResetAt = struct { id: wire.StreamId, reliable_size: u62 };
};

/// The most records of one packet.
pub const max_records = 64;

pub const Fate = enum { flying, acknowledged, lost };

pub const Packet = struct {
    number: u62,
    at: time.Instant,
    /// 0 for one that went another way than packets go now.
    size: u32,
    /// Whether it asks for an ACK. One that does not is padding alone.
    eliciting: bool,
    /// Whether it was larger than what the path was known to carry: its loss may be the path's size, and is no sign of
    /// congestion (RFC 9000 §14.4).
    is_beyond: bool = false,
    /// Whether it went with an ECN mark.
    is_marked: bool = false,
    fate: Fate = .flying,
    /// How many places on the next is that may still fly, once this one is settled. All between them are settled too.
    skip: u32 = 1,
    /// Whether all it held was given to go once more, though it may still come.
    is_overdue: bool = false,
    /// Where its records begin, counted from the first the space ever had, and how many they are.
    first_record: u64 = 0,
    record_count: u8 = 0,

    pub fn isElsewhere(packet: *const Packet) bool {
        return packet.size == 0;
    }
};

/// What was known of the path as a packet went, for the rate at which it delivers (draft-ietf-ccwg-bbr-07 §4.1.2.2).
pub const Snapshot = struct {
    /// Bytes acknowledged and lost until then.
    delivered: u64,
    lost: u64,
    /// Bytes in flight, with the packet.
    in_flight: u64,
    /// How long before it the last ACK came, and the packet went that this one's sample is reckoned from: in 64 ns each, and
    /// four and a half minutes at most.
    since_delivered: u32,
    since_first: u32,
    /// Whether the program was what limited how fast packets go.
    is_limited: bool,

    /// Of a packet that measures nothing.
    pub const none: Snapshot = .{ .delivered = 0, .lost = 0, .in_flight = 0, .since_delivered = 0, .since_first = 0, .is_limited = false };
};

packets: std.Deque(Packet) = .empty,
/// One for each packet where the window is BBR's. Empty where it is CUBIC's, which asks for none.
snapshots: std.Deque(Snapshot) = .empty,
records: std.Deque(Record) = .empty,
/// How many records have left.
records_gone: u64 = 0,
/// How many packets the walks looked at, which a test asks.
looks: if (builtin.is_test) u64 else void = if (builtin.is_test) 0 else {},

const Sent = @This();

pub fn deinit(sent: *Sent, gpa: Allocator) void {
    sent.packets.deinit(gpa);
    sent.snapshots.deinit(gpa);
    sent.records.deinit(gpa);
    sent.* = undefined;
}

/// Makes room for one packet and its records.
pub fn reserve(sent: *Sent, gpa: Allocator) Allocator.Error!void {
    try sent.packets.ensureUnusedCapacity(gpa, 1);
    try sent.records.ensureUnusedCapacity(gpa, max_records);
}

/// Makes room for one snapshot.
pub fn reserveSnapshot(sent: *Sent, gpa: Allocator) Allocator.Error!void {
    try sent.snapshots.ensureUnusedCapacity(gpa, 1);
}

/// Keeps what was known as the packet went that was added last: of each, or of none. Room was reserved.
pub fn keep(sent: *Sent, snapshot: Snapshot) void {
    sent.snapshots.pushBackAssumeCapacity(snapshot);
}

/// What was known as a packet went, by its place.
pub fn snapshotAt(sent: *const Sent, index: usize) *const Snapshot {
    return sent.snapshots.atPtr(index);
}

/// Adds a packet that left. Room was reserved, and its number is above all before it.
pub fn add(sent: *Sent, packet: Packet, records: []const Record) void {
    var added = packet;
    added.first_record = sent.records_gone + sent.records.len;
    added.record_count = @intCast(records.len); // safe: at most `max_records`
    sent.records.pushBackSliceAssumeCapacity(records);
    sent.packets.pushBackAssumeCapacity(added);
}

pub fn count(sent: *const Sent) usize {
    return sent.packets.len;
}

pub fn at(sent: *const Sent, index: usize) *Packet {
    return sent.packets.atPtr(index);
}

/// The first packet numbered `number` or above.
pub fn find(sent: *const Sent, number: u62) usize {
    var low: usize = 0;
    var high = sent.packets.len;
    while (low < high) {
        const middle = low + (high - low) / 2;
        if (sent.packets.atPtr(middle).number < number) low = middle + 1 else high = middle;
    }
    return low;
}

/// The place of the first packet from `index` on that still flies, `count` where none does.
pub fn flying(sent: *Sent, index: usize) usize {
    var place = index;
    while (place < sent.packets.len) {
        if (builtin.is_test) sent.looks += 1;
        const packet = sent.packets.atPtr(place);
        if (packet.fate == .flying) return place;
        const next = place + packet.skip;
        if (next == sent.packets.len) return next;
        // From here on this one leads past the next as well.
        const following = sent.packets.atPtr(next);
        if (following.fate != .flying) packet.skip += following.skip;
        place += packet.skip;
    }
    return place;
}

/// The packets that still fly, from the place `index` on. Of those that are given any may be settled meanwhile.
pub fn walk(sent: *Sent, index: usize) Walk {
    return .{ .sent = sent, .place = index };
}

pub const Walk = struct {
    sent: *Sent,
    place: usize,

    pub fn next(all: *Walk) ?*Packet {
        const index = all.sent.flying(all.place);
        if (index == all.sent.count()) return null;
        all.place = index + 1;
        return all.sent.at(index);
    }
};

/// One of a packet's records, by its place among them.
pub fn record(sent: *const Sent, packet: *const Packet, index: u32) Record {
    return sent.records.at(@intCast(packet.first_record - sent.records_gone + index)); // safe: it lies in the queue
}

/// Lets go of the packets at the front whose fate is known: each once.
pub fn settle(sent: *Sent) void {
    while (sent.packets.frontPtr()) |packet| {
        if (packet.fate == .flying) return;
        for (0..packet.record_count) |_| _ = sent.records.popFront();
        sent.records_gone += packet.record_count;
        _ = sent.packets.popFront();
        _ = sent.snapshots.popFront();
    }
}
