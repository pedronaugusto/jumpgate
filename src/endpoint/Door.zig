//! One socket of an endpoint. Most have one for as long as they live. A client's whose connections go over to another
//! network has two for a moment, and closes the old one when the last connection has left it.
//!
//! It is counted: the endpoint has a share, each connection that uses it, and each batch with datagrams for it. Once only
//! the endpoint's is left nobody sends by it or can come to, as shares are taken from one that is held, or behind the lock
//! of the endpoint's table.
const std = @import("std");
const aegis = @import("aegis");
const system = @import("system.zig");
const time = @import("../connection/time.zig");
const control = @import("control.zig");
const Io = std.Io;
const IpAddress = Io.net.IpAddress;

pub const Health = enum(u8) {
    /// No connection has come through by it.
    untried,
    /// One has. A new connection begins by the last of the common ones that are.
    proven,
    /// The system said that it is no good any more.
    broken,
};

/// Whether one of the endpoint's doors may be nobody's.
pub const Note = enum(u8) { none, idle };

/// Whose the socket is.
pub const Role = enum {
    /// The endpoint's alone.
    own,
    /// The endpoint's, and the other endpoints of its group send by it too. It is closed after they are gone.
    lending,
    /// Another endpoint's of the group. That one receives by it, and closes it.
    lent,
};

const Shares = aegis.units.Count(opaque {}, u32);

socket: Io.net.Socket,
/// What the socket does that std does not know of.
asked: system.Asked,
opened_at: time.Instant,
/// Whether it goes wherever the system's routes lead, so that any connection may use it, and not only the one it was
/// opened for.
is_common: bool,
role: Role = .own,
health: aegis.Atomic(Health),
/// Behind the lock of the endpoint's table. One whose socket failed is closed before it goes.
is_open: bool = true,
shares: aegis.Atomic(Shares) = .init(.fromRaw(1)),
/// The endpoint's.
note: *aegis.Atomic(Note),

const Door = @This();

pub fn retain(door: *Door) void {
    _ = door.shares.fetchAddWrapping(.fromRaw(1), .monotonic);
}

/// Gives a share back. The endpoint closes a door whose shares are all back but its own.
pub fn release(door: *Door) void {
    const note = door.note;
    // After this it may be gone.
    if (door.shares.fetchSubWrapping(.fromRaw(1), .acq_rel).eql(.fromRaw(2))) note.store(.idle, .release);
}

/// A connection goes by it.
pub fn prove(door: *Door) void {
    if (door.health.load(.monotonic) == .untried) door.health.store(.proven, .monotonic);
}

/// Whether nobody but the endpoint has a share.
pub fn isIdle(door: *const Door) bool {
    return door.shares.load(.acquire).eql(.fromRaw(1));
}

/// Whether its socket failed, and is to be closed now that nobody sends by it.
pub fn isSpent(door: *const Door) bool {
    return door.is_open and door.health.load(.monotonic) == .broken and door.isIdle();
}

/// What the socket does for a connection to `address`.
pub fn abilitiesFor(door: *const Door, address: *const IpAddress) system.Abilities {
    var abilities = door.asked.abilities;
    if (address.* == .ip6 and control.isIp4(address)) abilities.is_unfragmented = door.asked.is_whole_to_ip4;
    return abilities;
}
