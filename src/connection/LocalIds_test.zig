const std = @import("std");
const expect = @import("shakedown").expect;
const wire = @import("../wire.zig");
const time = @import("time.zig");
const LocalIds = @import("LocalIds.zig");
const Instant = time.Instant;

const keep: time.Span = .literal("300ms");

fn idOf(byte: u8) wire.ConnectionId {
    return wire.ConnectionId.init(&@as([8]u8, @splat(byte))) catch |err| switch (err) {
        error.ConnectionIdTooLong => @panic("eight bytes are not too many"),
    };
}

fn no(number: u62) LocalIds.Number {
    return @fromBackingInt(number);
}

/// The byte the next one is made of.
fn byteOf(ids: *const LocalIds) u8 {
    return @intCast(@backingInt(ids.next)); // safe: a test gives a few
}

/// Gives as many as are wanted, and tells the peer of them. Returns how many.
fn fill(ids: *LocalIds) usize {
    var many: usize = 0;
    while (ids.isWanted()) : (many += 1) ids.add(&idOf(byteOf(ids)), &.{ .bytes = @splat(byteOf(ids)) });
    while (ids.due()) |new| ids.sent(no(new.sequence));
    return many;
}

test "the peer has as many ids as it keeps, and four at most" {
    for ([_]struct { u64, usize }{ .{ 2, 1 }, .{ 3, 2 }, .{ 4, 3 }, .{ 1 << 40, 3 } }) |case| {
        const limit, const wanted = case;
        var ids: LocalIds = .init(idOf(0));
        // Its limit is not known yet.
        try std.testing.expect(!ids.isWanted());
        ids.allow(limit);
        try expect.equal(wanted, fill(&ids));
    }
}

test "the id of a server's other address is number 1, which the peer has from the handshake" {
    var ids: LocalIds = .init(idOf(0));
    ids.addInHandshake(&idOf(1), &.{ .bytes = @splat(1) });
    ids.allow(2);
    // It counts among those the peer keeps (RFC 9000 §5.1.1), and is not told of again.
    try std.testing.expect(!ids.isWanted() and ids.due() == null and ids.unknown(no(0)) == null);
    try expect.equal(no(1), ids.numberOf(&idOf(1)).?);
    ids.allow(4);
    try expect.equal(@as(usize, 2), fill(&ids));
    try expect.equal(no(3), ids.numberOf(&idOf(3)).?);
}

test "an end that is sent to without an id gives none" {
    var ids: LocalIds = .init(.empty);
    ids.allow(8);
    try std.testing.expect(!ids.isWanted());
    // And whoever gives up what it never had is at fault.
    try expect.failure(error.UnknownConnectionId, ids.giveUp(.epoch, no(0), no(0), keep));
}

test "an id is told of until the peer has it, each time with the same token" {
    var ids: LocalIds = .init(idOf(0));
    ids.allow(2);
    ids.add(&idOf(1), &.{ .bytes = @splat(9) });
    const told = ids.due().?;
    try expect.equal(@as(u62, 1), told.sequence);
    ids.sent(no(1));
    try std.testing.expect(ids.due() == null);
    ids.lost(no(1));
    try expect.equalDeep(told, ids.due().?);
    ids.sent(no(1));
    ids.acknowledged(no(1));
    // An older copy of the frame is lost, and it does not matter.
    ids.lost(no(1));
    try std.testing.expect(ids.due() == null);
}

test "a packet that tries a way tells of every id the peer has not said it has" {
    var ids: LocalIds = .init(idOf(0));
    ids.allow(4);
    for (1..4) |number| ids.add(&idOf(@intCast(number)), &.{ .bytes = @splat(9) });
    ids.sent(no(1));
    ids.sent(no(2));
    ids.acknowledged(no(1));
    try expect.equal(@as(u62, 2), ids.unknown(.first).?.sequence);
    try expect.equal(@as(u62, 3), ids.unknown(no(2)).?.sequence);
    try std.testing.expect(ids.unknown(no(3)) == null);
    // It went, so the peer may give it up; but nobody hears whether it came, so it is told of as before.
    try expect.failure(error.UnknownConnectionId, ids.giveUp(.epoch, no(3), no(0), keep));
    ids.told(no(3));
    try expect.equal(@as(u62, 3), ids.due().?.sequence);
    try ids.giveUp(.epoch, no(3), no(0), keep);
    try std.testing.expect(ids.unknown(no(2)) == null);
}

test "an id that is given up has another in its place at once, is found for a while, and is gone then" {
    var ids: LocalIds = .init(idOf(0));
    ids.allow(4);
    _ = fill(&ids);
    const now: Instant = .epoch;
    try ids.giveUp(now, no(0), no(1), keep);
    try std.testing.expect(ids.isWanted());
    try expect.equal(@as(usize, 1), fill(&ids));
    try expect.equal(@as(?LocalIds.Number, .first), ids.numberOf(&idOf(0)));
    // The frame comes again, and later: nothing begins anew.
    try ids.giveUp(now.saturatingAdd(.literal("200ms")), no(0), no(1), keep);
    try std.testing.expect(ids.takeGone(now.saturatingAdd(.literal("299ms"))) == null);
    try std.testing.expect(ids.takeGone(now.saturatingAdd(keep)).?.eql(&idOf(0)));
    try std.testing.expect(ids.numberOf(&idOf(0)) == null and !ids.hasGone(now.saturatingAdd(keep)));
    try ids.giveUp(now.saturatingAdd(keep), no(0), no(1), keep);
}

test "a peer that gives up ids as fast as it gets them has eight in all until the first are gone" {
    var ids: LocalIds = .init(idOf(0));
    ids.allow(4);
    var many = fill(&ids);
    var sequence: u62 = 0;
    while (sequence < 100) : (sequence += 1) {
        ids.giveUp(.epoch, no(sequence), no(@backingInt(ids.next) - 1), keep) catch |err| {
            // It came to the one that is left.
            try expect.equal(error.UnknownConnectionId, err);
            break;
        };
        many += fill(&ids);
    }
    try expect.equal(@as(usize, LocalIds.max_held - 1), many);
    const later = Instant.epoch.saturatingAdd(keep);
    while (ids.takeGone(later) != null) {}
    try expect.equal(@as(usize, 3), fill(&ids));
}

test "an id the peer was not told of cannot be given up" {
    var ids: LocalIds = .init(idOf(0));
    ids.allow(4);
    ids.add(&idOf(1), &.{ .bytes = @splat(1) });
    try expect.failure(error.UnknownConnectionId, ids.giveUp(.epoch, no(1), no(0), keep));
    try expect.failure(error.UnknownConnectionId, ids.giveUp(.epoch, no(2), no(0), keep));
}
