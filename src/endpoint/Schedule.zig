//! Which connections the sending task looks at next: those something happened to, and those whose time has come. It
//! sleeps until there is one. Joining takes memory; nothing after it does.
const std = @import("std");
const aegis = @import("aegis");
const time = @import("../connection/time.zig");
const list = @import("../connection/list.zig");
const Timers = @import("Timers.zig");
const clock = @import("clock.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Shares = aegis.units.Count(opaque {}, u32);

/// A connection's place in it. It lies in the connection and stays there until it has left.
pub const Node = struct {
    /// How many have the connection. `next` takes a share for whoever it gives the node to: the connection may leave, and
    /// everybody else let go of it, before that one has looked.
    shares: aegis.Atomic(Shares) = .init(.fromRaw(1)),
    ready: list.Link(Node) = .{},
    timer: Timers.Timer = .{},
    /// Whether it is in the schedule. One that is not is passed over, whoever still speaks of it.
    is_in: bool = false,
};

const Ready = list.List(Node, "ready");

const State = struct {
    ready: Ready = .{},
    timers: Timers = .{},
    /// Whether the task has something to do besides.
    is_called: bool = false,
    /// Whether the task sleeps, and until when at the latest.
    is_asleep: bool = false,
    wakes_at: ?time.Instant = null,
};

state: aegis.BlockingGuarded(State) = .init(.{}),
wake: aegis.Condition = .init(),

const Schedule = @This();

/// All have left.
pub fn deinit(schedule: *Schedule, gpa: Allocator) void {
    schedule.state.teardown().timers.deinit(gpa);
}

pub fn join(schedule: *Schedule, io: Io, gpa: Allocator, node: *Node) Allocator.Error!void {
    var guard = schedule.state.acquireUncancelable(io);
    defer guard.deinit(io);
    try guard.value().timers.join(gpa);
    node.is_in = true;
}

pub fn leave(schedule: *Schedule, io: Io, node: *Node) void {
    var guard = schedule.state.acquireUncancelable(io);
    defer guard.deinit(io);
    if (!node.is_in) return;
    node.is_in = false;
    guard.value().ready.remove(node);
    guard.value().timers.leave(&node.timer);
}

/// Something happened to a connection: the task is to look at it.
pub fn ready(schedule: *Schedule, io: Io, node: *Node) void {
    var guard = schedule.state.acquireUncancelable(io);
    defer guard.deinit(io);
    if (!node.is_in) return;
    guard.value().ready.append(node);
    schedule.rouse(io, guard.value());
}

/// There is something for the task to do that is no connection's: `next` returns, if with none.
pub fn call(schedule: *Schedule, io: Io) void {
    var guard = schedule.state.acquireUncancelable(io);
    defer guard.deinit(io);
    guard.value().is_called = true;
    schedule.rouse(io, guard.value());
}

/// Somebody looks at the connection now: what has happened to it so far needs nobody else.
pub fn begin(schedule: *Schedule, io: Io, node: *Node) void {
    var guard = schedule.state.acquireUncancelable(io);
    defer guard.deinit(io);
    guard.value().ready.remove(node);
}

/// Says when the connection is to be looked at though nothing happens. Called with the connection's lock held, so that the
/// moment is not of an earlier state than the one set before it.
pub fn settle(schedule: *Schedule, io: Io, node: *Node, at: ?time.Instant) void {
    var guard = schedule.state.acquireUncancelable(io);
    defer guard.deinit(io);
    if (!node.is_in) return;
    const state = guard.value();
    const moment = at orelse return state.timers.clear(&node.timer);
    state.timers.set(&node.timer, moment);
    if (state.wakes_at == null or moment.compare(state.wakes_at.?) == .lt) schedule.rouse(io, state);
}

fn rouse(schedule: *Schedule, io: Io, state: *State) void {
    if (!state.is_asleep) return;
    state.is_asleep = false;
    schedule.wake.signal(io);
}

/// Sleeps until there is something to look at, and gives as many as there are and fit: none after a `call`, it may be.
/// They are not in the schedule's rows any more; whoever takes them calls `settle` for each, or knows that somebody else
/// calls `ready`, and gives the share in each back.
pub fn next(schedule: *Schedule, io: Io, into: []*Node) Io.Cancelable![]*Node {
    var guard = try schedule.state.acquire(io);
    defer guard.deinit(io);
    while (true) {
        const state = guard.value();
        const now = clock.now(io);
        while (state.timers.first()) |timer| {
            if (!time.isDue(timer.at, now)) break;
            state.timers.clear(timer);
            state.ready.append(@fieldParentPtr("timer", timer));
        }
        var count: usize = 0;
        while (count < into.len) : (count += 1) {
            const node = state.ready.pop() orelse break;
            _ = node.shares.fetchAddWrapping(.fromRaw(1), .monotonic);
            into[count] = node;
        }
        const is_called = state.is_called;
        state.is_called = false;
        if (count > 0 or is_called) return into[0..count];
        state.wakes_at = if (state.timers.first()) |timer| timer.at else null;
        state.is_asleep = true;
        guard.wait(&schedule.wake, io, clock.until(state.wakes_at)) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.Timeout => guard.value().is_asleep = false,
            error.WaiterLimit => aegis.assert.never("one task sleeps here"),
        };
    }
}
