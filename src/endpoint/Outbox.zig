//! Many connections' datagrams in one go, from a thread of the program's own: a game's tick puts a packet to each player
//! into one and sends them together, and wakes no other task. Its memory is made once. One thread uses it at a time, and it
//! goes before its endpoint.
const std = @import("std");
const aegis = @import("aegis");
const clock = @import("clock.zig");
const Batch = @import("Batch.zig");
const Connection = @import("Connection.zig");
const Hub = @import("Hub.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;

/// Private: the endpoint, what is on its way, and what the system had no room for.
hub: *Hub,
gpa: Allocator,
batch: Batch,
rest: *Batch.Rest,

const Outbox = @This();

/// So many datagrams may wait for the system in any case, so that a tick of several small batches loses none for a moment
/// without room.
const least_rest = 64;

/// Room for `capacity` datagrams of any size; when it is full they are sent before `flush`. Give it room for a whole
/// tick: what the system does not take at once waits for no longer than the next one, and in as much room again. That is
/// three times the capacity in memory, and 64 at least for each of the two that wait. The endpoint's task may be the one
/// that gives it back to `gpa`.
pub fn init(hub: *Hub, gpa: Allocator, capacity: usize) Allocator.Error!Outbox {
    const segments = hub.abilities.segments;
    const endpoints = @max(hub.siblings.len, 1);
    var batch: Batch = try .initForAll(gpa, capacity, segments, endpoints);
    errdefer batch.deinit(gpa);
    return .{ .hub = hub, .gpa = gpa, .batch = batch, .rest = try .create(gpa, @max(capacity, least_rest), segments, endpoints) };
}

/// What was added and not flushed is lost. What was flushed still goes.
pub fn deinit(outbox: *Outbox) void {
    outbox.batch.deinit(outbox.gpa);
    outbox.rest.release();
    outbox.* = undefined;
}

/// Takes everything the connection has to send now: the datagrams queued with `queueDatagram`, stream data,
/// acknowledgements. It is one of the outbox's endpoint, or of another of that one's group: those of one endpoint go in one
/// call where they are added one after the other. `flush` has to follow at once, after the tick's last connection: until
/// then the endpoint may send later packets of the connection before these, and the wait counts as part of its round trip.
pub fn add(outbox: *Outbox, io: Io, connection: Connection) Io.Cancelable!void {
    const link = connection.link;
    const hub = connection.hub;
    aegis.assert.invariant(outbox.hub.isWith(hub), "an outbox sends for its own endpoint and that one's group");
    while (true) {
        const before = outbox.batch.many;
        const served = link.serve(io, clock.now(io), &outbox.batch, &hub.schedule);
        // Nobody here hears of an address nothing goes to: it counts as gone.
        if (outbox.batch.many > before and link.sent.load(.monotonic) != .some) _ = link.sent.fetchMax(.some, .monotonic);
        switch (served) {
            .done => return,
            .full => outbox.flush(io) catch |err| {
                // It has more to send, and this task is not the one that does.
                hub.schedule.ready(io, &link.node);
                return err;
            },
            // The sending task gives a connection's places up, and opens another socket for one, and it alone.
            .busy, .over, .stranded => return hub.schedule.ready(io, &link.node),
        }
    }
}

/// Sends what was added. It never waits for the socket: what the system has no room for goes a moment later, with the
/// endpoint's own task, and what a later tick adds goes behind it. Where that one too finds no room, the older is dropped
/// and counted in `Census.refused`.
pub fn flush(outbox: *Outbox, io: Io) Io.Cancelable!void {
    return outbox.hub.sendFromTick(io, &outbox.batch, outbox.rest);
}
