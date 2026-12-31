//! Which tokens of earlier connections were brought already, so that each lets one connection in (RFC 9000 §8.1.4): whoever
//! saw one on its way could else come with it from the same address again and again.
//!
//! It is two filters that forget by turns. Each token sets four bits, which its own random bytes choose: a client cannot,
//! as they are sealed with the rest. A filter that has had its time is emptied and becomes the newer of the two, so a token
//! is remembered for as long as it is good, or until as many others as there is room for came after it. By chance one in
//! two hundred at most looks as if it had been here: such a client is one without a token.
//!
//! Endpoints that share a port have one together. It is gone with them: a server that is started again believes a token once
//! more. What that lets somebody do is what a client with a token of its own may do anyway, from that one address.
const std = @import("std");
const time = @import("../connection/time.zig");
const token = @import("token.zig");
const Allocator = std.mem.Allocator;

/// The bits for each token there is room for, and how many of them it sets.
const bits_each = 16;
const probes = 4;

const Filter = struct {
    words: []u64 = &.{},
    many: u32 = 0,

    fn has(filter: *const Filter, mark: *const token.Mark) bool {
        if (filter.words.len == 0) return false;
        for (0..probes) |i| {
            const bit = filter.bitOf(mark, i);
            const one = @as(u64, 1) << @intCast(bit % 64); // safe: below 64
            if ((filter.words[bit / 64] & one) == 0) return false;
        }
        return true;
    }

    fn add(filter: *Filter, mark: *const token.Mark) void {
        for (0..probes) |i| {
            const bit = filter.bitOf(mark, i);
            filter.words[bit / 64] |= @as(u64, 1) << @intCast(bit % 64); // safe: below 64
        }
        filter.many += 1;
    }

    fn bitOf(filter: *const Filter, mark: *const token.Mark, probe: usize) usize {
        return std.mem.readInt(u32, mark[probe * 4 ..][0..4], .big) % (filter.words.len * 64);
    }

    fn clear(filter: *Filter) void {
        @memset(filter.words, 0);
        filter.many = 0;
    }
};

/// The newer one first.
filters: [2]Filter = @splat(.{}),
/// How many tokens each has room for. 0: none is believed.
most: u32,
/// When the newer one was begun.
began: token.Date,

const Spent = @This();

/// Remembers nothing yet, and takes no memory before the first token.
pub fn init(most: u32, now: token.Date) Spent {
    return .{ .most = most, .began = now };
}

pub fn deinit(spent: *Spent, gpa: Allocator) void {
    for (&spent.filters) |*filter| gpa.free(filter.words);
    spent.* = undefined;
}

/// Whether a connection came with it before.
pub fn has(spent: *const Spent, mark: *const token.Mark) bool {
    if (spent.most == 0) return true;
    return spent.filters[0].has(mark) or spent.filters[1].has(mark);
}

/// Remembers one for `lifetime` at least, as long as a token is good, where not more come than there is room for.
pub fn add(spent: *Spent, gpa: Allocator, mark: *const token.Mark, now: token.Date, lifetime: time.Span) Allocator.Error!void {
    try spent.reserve(gpa);
    spent.remember(mark, now, lifetime);
}

/// Takes the memory for both filters, where that is not here yet.
pub fn reserve(spent: *Spent, gpa: Allocator) Allocator.Error!void {
    for (&spent.filters) |*filter| {
        if (filter.words.len > 0) continue;
        filter.words = try gpa.alloc(u64, @max(1, spent.most / (64 / bits_each)));
        filter.clear();
    }
}

/// `add`, once the memory is here.
pub fn remember(spent: *Spent, mark: *const token.Mark, now: token.Date, lifetime: time.Span) void {
    const age = spent.began.saturatingDurationTo(now).convertClamped(.nanosecond, i64, .down);
    const is_old = age.compare(lifetime) == .gt;
    if (is_old or spent.filters[0].many >= spent.most) {
        std.mem.swap(Filter, &spent.filters[0], &spent.filters[1]);
        spent.filters[0].clear();
        spent.began = now;
    }
    spent.filters[0].add(mark);
}
