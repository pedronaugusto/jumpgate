//! A set of numbers below 2^62 as the ranges they make, in order, none touching the next. The bytes of a stream that
//! came, were acknowledged or were lost are such sets. Its user bounds it.
const std = @import("std");
const Allocator = std.mem.Allocator;

/// The places that are kept while no range is there.
const kept = 32;

/// From `start` up to `end`, which is not in it.
pub const Range = struct {
    start: u62,
    end: u62,

    pub fn len(range: Range) u62 {
        return range.end - range.start;
    }

    pub fn isEmpty(range: Range) bool {
        return range.start >= range.end;
    }
};

/// The ranges, behind places that are free again: what goes, goes from the front, and moves nothing there.
list: std.ArrayList(Range) = .empty,
/// How many places at the front are free.
gap: usize = 0,

const Ranges = @This();

pub fn deinit(ranges: *Ranges, gpa: Allocator) void {
    ranges.list.deinit(gpa);
    ranges.* = undefined;
}

/// The ranges, lowest first.
pub fn items(ranges: *const Ranges) []const Range {
    return ranges.list.items[ranges.gap..];
}

fn own(ranges: *Ranges) []Range {
    return ranges.list.items[ranges.gap..];
}

/// The lowest range.
pub fn first(ranges: *const Ranges) ?Range {
    const all = ranges.items();
    return if (all.len == 0) null else all[0];
}

/// The ranges that have numbers of `range`, found without looking at the others.
pub fn meeting(ranges: *const Ranges, range: Range) []const Range {
    const all = ranges.items();
    if (range.isEmpty()) return all[0..0];
    var from = ranges.firstEndingAt(range.start);
    if (from < all.len and all[from].end == range.start) from += 1;
    var to = from;
    while (to < all.len and all[to].start < range.end) to += 1;
    return all[from..to];
}

/// Adds the numbers of `range`. Out of memory, the set is as it was.
pub fn insert(ranges: *Ranges, gpa: Allocator, range: Range) Allocator.Error!void {
    if (range.isEmpty()) return;
    const all = ranges.own();
    // Those it touches or overlaps are the ones from `from` up to `to`.
    const from = ranges.firstEndingAt(range.start);
    var to = from;
    while (to < all.len and all[to].start <= range.end) to += 1;
    if (from == to) return ranges.put(gpa, from, range);
    const joined: Range = .{ .start = @min(all[from].start, range.start), .end = @max(all[to - 1].end, range.end) };
    all[from] = joined;
    ranges.drop(from + 1, to);
}

/// Takes the numbers of `range` out. Out of memory, the set is as it was.
pub fn remove(ranges: *Ranges, gpa: Allocator, range: Range) Allocator.Error!void {
    if (range.isEmpty()) return;
    const all = ranges.own();
    var at = ranges.firstEndingAt(range.start);
    if (at < all.len and all[at].end == range.start) at += 1;
    if (at == all.len) return;
    const whole = all[at];
    if (whole.start < range.start and whole.end > range.end) {
        // One range becomes two.
        try ranges.put(gpa, at + 1, .{ .start = range.end, .end = whole.end });
        ranges.own()[at].end = range.start;
        return;
    }
    if (whole.start < range.start) {
        all[at].end = range.start;
        at += 1;
    }
    var past = at;
    while (past < all.len and all[past].end <= range.end) past += 1;
    if (past < all.len) all[past].start = @max(all[past].start, range.end);
    ranges.drop(at, past);
}

/// Puts a range at the place `at`.
fn put(ranges: *Ranges, gpa: Allocator, at: usize, range: Range) Allocator.Error!void {
    if (at == 0 and ranges.gap > 0) {
        ranges.gap -= 1;
        ranges.list.items[ranges.gap] = range;
        return;
    }
    // Where half of the places are free they are used before more memory is asked for: each range is moved for one that went.
    if (ranges.list.items.len == ranges.list.capacity and ranges.gap > ranges.list.items.len / 2) {
        ranges.list.replaceRangeAssumeCapacity(0, ranges.gap, &.{});
        ranges.gap = 0;
    }
    try ranges.list.insert(gpa, ranges.gap + at, range);
}

/// Takes the ranges from `from` up to `to` out.
fn drop(ranges: *Ranges, from: usize, to: usize) void {
    if (from == 0) {
        ranges.gap += to;
    } else ranges.list.replaceRangeAssumeCapacity(ranges.gap + from, to - from, &.{});
    if (ranges.items().len == 0) ranges.clear();
}

/// Forgets every number and keeps the memory.
pub fn clear(ranges: *Ranges) void {
    ranges.list.clearRetainingCapacity();
    ranges.gap = 0;
}

/// Forgets every number, and keeps the memory where it is little.
pub fn settle(ranges: *Ranges, gpa: Allocator) void {
    ranges.clear();
    if (ranges.list.capacity > kept) ranges.list.clearAndFree(gpa);
}

/// The first range whose end is `at` or more.
fn firstEndingAt(ranges: *const Ranges, at: u62) usize {
    const all = ranges.items();
    var low: usize = 0;
    var high = all.len;
    while (low < high) {
        const middle = low + (high - low) / 2;
        if (all[middle].end < at) low = middle + 1 else high = middle;
    }
    return low;
}
