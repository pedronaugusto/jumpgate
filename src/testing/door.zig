//! An endpoint's socket without an endpoint, for the tests of what sends by one.
const std = @import("std");
const aegis = @import("aegis");
const Door = @import("../endpoint/Door.zig");
const Socket = std.Io.net.Socket;

/// Nobody reads it.
var note: aegis.Atomic(Door.Note) = .init(.none);

/// It cuts one send into 64 datagrams, as far as a batch is concerned. The socket stays the caller's.
pub fn around(socket: Socket) Door {
    return .{
        .socket = socket,
        .asked = .{ .abilities = .{ .segments = 64 } },
        .opened_at = .epoch,
        .is_common = true,
        .health = .init(.proven),
        .note = &note,
    };
}

/// One that nothing is sent by.
pub fn closed() Door {
    return around(.{ .handle = undefined, .address = .{ .ip4 = .unspecified(0) } });
}
