//! The two clocks of an `Io`, as the connections take them.
const std = @import("std");
const time = @import("../connection/time.zig");
const Io = std.Io;

pub fn now(io: Io) time.Instant {
    return .fromTimestampClamped(Io.Clock.awake.now(io), .exact);
}

/// The calendar's.
pub fn wall(io: Io) Io.Timestamp {
    return Io.Clock.real.now(io);
}

/// A wait that ends at `at`, or never for null.
pub fn until(at: ?time.Instant) Io.Timeout {
    return if (at) |moment| .{ .deadline = moment.toIoTimestamp() } else .none;
}
