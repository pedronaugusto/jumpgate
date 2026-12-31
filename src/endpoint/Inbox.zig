//! Datagrams that wait for the task that runs a connection's handshake. The receiving task puts them in and goes on, so
//! what a handshake costs is not its to pay.
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;

/// How many wait, and their bytes. Past it they are dropped, and the peer sends them again.
const max_datagrams = 16;
const max_bytes = 32 * 1024;

/// How long a datagram is, and the ECN mark it came with.
pub const Item = struct { len: u16, mark: wire.Mark };

/// Datagrams in the order they came.
pub const Load = struct {
    bytes: std.ArrayList(u8) = .empty,
    items: aegis.bounded.Array(Item, max_datagrams) = .init,

    pub fn deinit(load: *Load, gpa: Allocator) void {
        load.bytes.deinit(gpa);
        load.* = undefined;
    }

    fn clear(load: *Load) void {
        load.bytes.clearRetainingCapacity();
        load.items = .init;
    }
};

const State = struct {
    load: Load = .{},
    is_open: bool = true,
    /// Whether the task is to look, though nothing came.
    is_poked: bool = false,
};

state: aegis.BlockingGuarded(State) = .init(.{}),
arrived: aegis.Condition = .init(),

const Inbox = @This();

/// Nobody uses it any more.
pub fn deinit(inbox: *Inbox, gpa: Allocator) void {
    inbox.state.teardown().load.deinit(gpa);
}

pub const Put = enum { taken, dropped, closed };

/// Copies a datagram in. `closed` once the handshake is over: then the connection takes it itself.
pub fn put(inbox: *Inbox, io: Io, gpa: Allocator, mark: wire.Mark, datagram: []const u8) Put {
    var guard = inbox.state.acquireUncancelable(io);
    defer guard.deinit(io);
    const state = guard.value();
    if (!state.is_open) return .closed;
    const load = &state.load;
    if (load.bytes.items.len + datagram.len > max_bytes) return .dropped;
    load.items.append(.{ .len = @intCast(datagram.len), .mark = mark }) catch |err| switch (err) { // safe: no datagram has 2^16 bytes
        error.Full => return .dropped,
    };
    load.bytes.appendSlice(gpa, datagram) catch |err| switch (err) {
        error.OutOfMemory => {
            _ = load.items.pop();
            return .dropped;
        },
    };
    inbox.arrived.signal(io);
    return .taken;
}

/// Has the task look at its connection.
pub fn poke(inbox: *Inbox, io: Io) void {
    var guard = inbox.state.acquireUncancelable(io);
    defer guard.deinit(io);
    guard.value().is_poked = true;
    inbox.arrived.signal(io);
}

/// Waits until something came or the task was poked.
pub fn wait(inbox: *Inbox, io: Io, timeout: Io.Timeout) (Io.Cancelable || error{Timeout})!void {
    var guard = try inbox.state.acquire(io);
    defer guard.deinit(io);
    while (guard.value().load.items.len() == 0 and !guard.value().is_poked) {
        guard.wait(&inbox.arrived, io, timeout) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.Timeout => return error.Timeout,
            error.WaiterLimit => aegis.assert.never("one task runs a handshake"),
        };
    }
    guard.value().is_poked = false;
}

/// Moves what waits to `into`, whose memory is used for what comes next.
pub fn take(inbox: *Inbox, io: Io, into: *Load) void {
    into.clear();
    var guard = inbox.state.acquireUncancelable(io);
    defer guard.deinit(io);
    std.mem.swap(Load, &guard.value().load, into);
}

/// Takes no more. False where something came since the last `take`: it is to be taken first.
pub fn close(inbox: *Inbox, io: Io) bool {
    var guard = inbox.state.acquireUncancelable(io);
    defer guard.deinit(io);
    if (guard.value().load.items.len() > 0) return false;
    guard.value().is_open = false;
    return true;
}
