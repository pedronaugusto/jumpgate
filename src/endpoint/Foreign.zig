//! Datagrams of other protocols that came to the endpoint's socket, for the program to read. Their room is made once; when
//! it is full the newest is dropped, and counted.
const std = @import("std");
const aegis = @import("aegis");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;

/// The largest that is kept.
pub const max_len = 2048;

/// One datagram.
pub const Message = struct {
    from: IpAddress,
    /// In the caller's buffer.
    bytes: []u8,
};

const Slot = struct { from: IpAddress, len: usize, bytes: [max_len]u8 };

const State = struct {
    slots: []Slot,
    first: usize = 0,
    count: usize = 0,
    dropped: u64 = 0,
    is_closed: bool = false,
};

state: aegis.BlockingGuarded(State),
arrived: aegis.Condition = .init(),

const Foreign = @This();

pub fn init(gpa: Allocator, capacity: usize) Allocator.Error!Foreign {
    return .{ .state = .init(.{ .slots = try gpa.alloc(Slot, capacity) }) };
}

/// Nobody uses it any more.
pub fn deinit(foreign: *Foreign, gpa: Allocator) void {
    gpa.free(foreign.state.teardown().slots);
}

pub fn put(foreign: *Foreign, io: Io, from: *const IpAddress, datagram: []const u8) void {
    var guard = foreign.state.acquireUncancelable(io);
    defer guard.deinit(io);
    const state = guard.value();
    if (state.count == state.slots.len or datagram.len > max_len) {
        state.dropped += 1;
        return;
    }
    const slot = &state.slots[(state.first + state.count) % state.slots.len];
    slot.from = from.*;
    slot.len = datagram.len;
    @memcpy(slot.bytes[0..datagram.len], datagram);
    state.count += 1;
    foreign.arrived.signal(io);
}

pub const ReceiveError = Io.Cancelable || error{
    EndpointClosed,
    /// The buffer is smaller than the datagram, which waits on.
    BufferTooSmall,
};

/// Waits for the next one.
pub fn receive(foreign: *Foreign, io: Io, buffer: []u8) ReceiveError!Message {
    var guard = try foreign.state.acquire(io);
    defer guard.deinit(io);
    while (guard.value().count == 0) {
        if (guard.value().is_closed) return error.EndpointClosed;
        guard.wait(&foreign.arrived, io, .none) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.Timeout, error.WaiterLimit => aegis.assert.never("the wait has no end, and no program has 65,535 tasks here"),
        };
    }
    const state = guard.value();
    const slot = &state.slots[state.first];
    if (buffer.len < slot.len) return error.BufferTooSmall;
    @memcpy(buffer[0..slot.len], slot.bytes[0..slot.len]);
    state.first = (state.first + 1) % state.slots.len;
    state.count -= 1;
    return .{ .from = slot.from, .bytes = buffer[0..slot.len] };
}

/// How many were dropped.
pub fn dropped(foreign: *Foreign, io: Io) u64 {
    var guard = foreign.state.acquireUncancelable(io);
    defer guard.deinit(io);
    return guard.value().dropped;
}

/// Wakes those that wait: nothing comes any more.
pub fn close(foreign: *Foreign, io: Io) void {
    var guard = foreign.state.acquireUncancelable(io);
    defer guard.deinit(io);
    guard.value().is_closed = true;
    foreign.arrived.broadcast(io);
}
