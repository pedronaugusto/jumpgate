const std = @import("std");
const expect = @import("shakedown").expect;
const wire = @import("../wire.zig");
const PeerIds = @import("PeerIds.zig");

fn idOf(byte: u8) wire.ConnectionId {
    return wire.ConnectionId.init(&@as([8]u8, @splat(byte))) catch |err| switch (err) {
        error.ConnectionIdTooLong => @panic("eight bytes are not too many"),
    };
}

fn no(number: u62) PeerIds.Number {
    return @fromBackingInt(number);
}

fn new(sequence: u62, retire_prior_to: u62) wire.frame.NewConnectionId {
    const byte: u8 = @intCast(sequence);
    return .{ .sequence = sequence, .retire_prior_to = retire_prior_to, .connection_id = idOf(byte), .reset_token = .{ .bytes = @splat(byte) } };
}

test "ids are kept up to the limit this end gave, and one more is refused" {
    var ids: PeerIds = .init(idOf(0));
    for (1..PeerIds.max_ids) |sequence| try ids.add(&new(@intCast(sequence), 0));
    // The same frame again is no fault.
    try ids.add(&new(1, 0));
    try expect.failure(error.TooManyConnectionIds, ids.add(&new(PeerIds.max_ids, 0)));
    try std.testing.expect(ids.get(no(0)).eql(&idOf(0)));
}

test "ids the peer takes back are told of, and others are there for the paths that had them" {
    var ids: PeerIds = .init(idOf(0));
    try ids.add(&new(1, 0));
    try ids.add(&new(2, 2));
    try std.testing.expect(!ids.has(no(0)) and !ids.has(no(1)));
    try expect.equal(@as(?PeerIds.Number, no(2)), ids.take());
    try std.testing.expect(ids.get(no(2)).eql(&idOf(2)));
    var seen: [2]u62 = undefined;
    for (&seen) |*sequence| {
        sequence.* = @backingInt(ids.toRetire().?);
        ids.retireSent();
    }
    std.mem.sort(u62, &seen, {}, std.sort.asc(u62));
    try expect.equalSlices(u62, &.{ 0, 1 }, &seen);
    try std.testing.expect(ids.toRetire() == null);
    ids.retireLost(no(1));
    try expect.equal(@as(?PeerIds.Number, no(1)), ids.toRetire());
    ids.retireSent();
    ids.retireAcknowledged();
    ids.retireAcknowledged();
    // One that comes with a number already given up is given up at once.
    var late = new(9, 0);
    late.sequence = 1;
    try ids.add(&late);
    try expect.equal(@as(?PeerIds.Number, no(1)), ids.toRetire());
}

test "an id with two numbers, and a number with two ids, are refused" {
    var ids: PeerIds = .init(idOf(0));
    try ids.add(&new(1, 0));
    var other = new(1, 0);
    other.connection_id = idOf(7);
    try expect.failure(error.ConnectionIdReused, ids.add(&other));
    other = new(1, 0);
    other.sequence = 2;
    try expect.failure(error.ConnectionIdReused, ids.add(&other));
    other = new(1, 0);
    other.reset_token = .{ .bytes = @splat(0) };
    try expect.failure(error.ConnectionIdReused, ids.add(&other));
}

test "a flood of ids to give up ends once too many are not acknowledged" {
    var ids: PeerIds = .init(idOf(0));
    var sequence: u62 = 1;
    const refused = while (sequence < 200) : (sequence += 1) {
        ids.add(&new(sequence, sequence)) catch |err| break err;
        if (ids.toRetire() != null) ids.retireSent();
    } else error.NoLimit;
    try expect.equal(@as(anyerror, error.TooManyConnectionIds), refused);
    try std.testing.expect(sequence <= 17);
}

test "a reset is told by the token of an id in use alone" {
    var ids: PeerIds = .init(idOf(0));
    ids.setFirstToken(.{ .bytes = @splat(0x55) });
    try std.testing.expect(ids.isReset(&@splat(0x55)));
    try std.testing.expect(!ids.isReset(&@splat(0x56)));
    try ids.add(&new(3, 3));
    try std.testing.expect(!ids.isReset(&@splat(0x55)));
    try expect.equal(@as(?PeerIds.Number, no(3)), ids.take());
    try std.testing.expect(ids.isReset(&@splat(3)));
    try expect.equalSlices(u8, &@as([16]u8, @splat(3)), &ids.tokenOf(no(3)).?.bytes);
    // An id nothing was sent to yet has a token that says nothing.
    try ids.add(&new(4, 3));
    try std.testing.expect(!ids.isReset(&@splat(4)));
}

test "each path has an id of its own, and it is told of once the path is gone" {
    var ids: PeerIds = .init(idOf(0));
    try std.testing.expect(!ids.hasSpare() and ids.take() == null);
    try ids.add(&new(1, 0));
    try ids.add(&new(2, 0));
    try expect.equal(@as(?PeerIds.Number, no(1)), ids.take());
    // Both are sent to, so a reset may come for either.
    try std.testing.expect(ids.isReset(&@splat(1)) and !ids.isReset(&@splat(2)));
    try std.testing.expect(ids.toRetire() == null);
    try ids.giveUp(no(0));
    try expect.equal(@as(?PeerIds.Number, no(0)), ids.toRetire());
    ids.retireSent();
    try expect.equal(@as(?PeerIds.Number, no(2)), ids.take());
    try std.testing.expect(!ids.hasSpare());
}

test "an id that was given up is not taken again when its frame comes once more" {
    var ids: PeerIds = .init(idOf(0));
    for (1..4) |sequence| try ids.add(&new(@intCast(sequence), 0));
    // To the id 1, and from there to 2.
    for (0..2) |last| {
        try expect.equal(@as(?PeerIds.Number, no(@intCast(last + 1))), ids.take());
        try ids.giveUp(no(@intCast(last)));
    }
    try ids.add(&new(1, 0));
    // There is room for the two the peer gives in their place, and 1 is not used for the next path.
    try ids.add(&new(4, 0));
    try ids.add(&new(5, 0));
    try expect.equal(@as(?PeerIds.Number, no(3)), ids.take());
}

test "an end that is sent to without an id has the same everywhere, and none to give up" {
    var ids: PeerIds = .init(.empty);
    try std.testing.expect(ids.hasSpare());
    try expect.equal(@as(?PeerIds.Number, no(0)), ids.take());
    try ids.giveUp(no(0));
    try std.testing.expect(ids.toRetire() == null and ids.has(no(0)));
    try expect.failure(error.ConnectionIdReused, ids.add(&new(1, 0)));
}

test "the last id is not given up, as something has to be sent to" {
    var ids: PeerIds = .init(idOf(0));
    try ids.giveUp(no(0));
    try std.testing.expect(ids.has(no(0)) and ids.toRetire() == null);
    try expect.equal(PeerIds.Number.first, ids.first());
}
