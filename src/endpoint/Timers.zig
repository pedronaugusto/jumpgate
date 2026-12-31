//! Moments in order, the earliest first: a heap whose members know their place in it, so that one can be moved or taken
//! out. Its room is made when a member joins, and setting a time takes no memory.
const std = @import("std");
const time = @import("../connection/time.zig");
const Allocator = std.mem.Allocator;
const Instant = time.Instant;

/// One moment. It lies in whatever it is the moment of, and does not move while it is set.
pub const Timer = struct {
    at: Instant = .epoch,
    /// Private: where it is in the row.
    place: ?usize = null,
};

row: std.ArrayList(*Timer) = .empty,
/// How many may be set at once.
members: usize = 0,

const Timers = @This();

pub fn deinit(timers: *Timers, gpa: Allocator) void {
    timers.row.deinit(gpa);
    timers.* = undefined;
}

/// Makes room for one more.
pub fn join(timers: *Timers, gpa: Allocator) Allocator.Error!void {
    try timers.row.ensureTotalCapacity(gpa, timers.members + 1);
    timers.members += 1;
}

/// One that joined needs its room no longer.
pub fn leave(timers: *Timers, timer: *Timer) void {
    timers.clear(timer);
    timers.members -= 1;
}

pub fn first(timers: *const Timers) ?*Timer {
    return if (timers.row.items.len == 0) null else timers.row.items[0];
}

/// Sets a timer, or moves it.
pub fn set(timers: *Timers, timer: *Timer, at: Instant) void {
    timer.at = at;
    const place = timer.place orelse blk: {
        timers.row.appendAssumeCapacity(timer);
        break :blk timers.row.items.len - 1;
    };
    timers.sink(timers.rise(place, timer), timer);
}

/// Takes a timer out. One that is not set is left as it is.
pub fn clear(timers: *Timers, timer: *Timer) void {
    const place = timer.place orelse return;
    timer.place = null;
    const last = timers.row.pop() orelse return;
    if (last == timer) return;
    timers.sink(timers.rise(place, last), last);
}

/// Moves up what is later than `timer`, from `from` on, and returns the place that is left for it.
fn rise(timers: *Timers, from: usize, timer: *Timer) usize {
    var place = from;
    while (place > 0) {
        const above = (place - 1) / 2;
        const other = timers.row.items[above];
        if (other.at.compare(timer.at) != .gt) break;
        timers.put(place, other);
        place = above;
    }
    return place;
}

/// Moves down past everything earlier than `timer`, and puts it there.
fn sink(timers: *Timers, from: usize, timer: *Timer) void {
    const items = timers.row.items;
    var place = from;
    while (true) {
        var below = (2 * place) + 1;
        if (below >= items.len) break;
        if (below + 1 < items.len and items[below + 1].at.compare(items[below].at) == .lt) below += 1;
        if (items[below].at.compare(timer.at) != .lt) break;
        timers.put(place, items[below]);
        place = below;
    }
    timers.put(place, timer);
}

fn put(timers: *Timers, place: usize, timer: *Timer) void {
    timers.row.items[place] = timer;
    timer.place = place;
}
