//! A match between the two ends of a `Pair`: a datagram each way at 60 Hz.
const std = @import("std");
const time = @import("../connection/time.zig");
const Role = @import("../wire.zig").Role;
const Pair = @import("Pair.zig");

const payload: [100]u8 = @splat(7);

/// How many came to each end, and the longest it waited for one.
came: std.enums.EnumArray(Role, usize) = .initFill(0),
last: std.enums.EnumArray(Role, ?time.Instant) = .initFill(null),
pause: std.enums.EnumArray(Role, time.Span) = .initFill(time.zero),

const Match = @This();

pub fn play(match: *Match, pair: *Pair, ticks: usize) !void {
    for (0..ticks) |_| {
        for (std.enums.values(Role)) |role| {
            try pair.end(role).sendDatagram(pair.now, &payload, .{ .expires = .literal("100ms") });
        }
        try pair.pass(.literal("16ms"));
        for (std.enums.values(Role)) |role| while (pair.end(role).readDatagram()) |got| {
            match.came.getPtr(role).* += 1;
            const last = match.last.getPtr(role);
            const waited = if (last.*) |before| time.between(before, got.at) else time.zero;
            match.pause.set(role, time.longer(match.pause.get(role), waited));
            last.* = got.at;
        };
    }
}
