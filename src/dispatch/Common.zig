//! What the endpoints of one port have together, beside what each has for itself: how many connections there are, which
//! tokens were brought, and which of the endpoints meet clients. Each asks here while it holds its own table's lock, so
//! nothing here waits or takes memory.
const std = @import("std");
const aegis = @import("aegis");
const time = @import("../connection/time.zig");
const token = @import("token.zig");
const Spent = @import("Spent.zig");
const Allocator = std.mem.Allocator;

const Count = aegis.units.Count(opaque {}, u32);
const Standing = enum(u8) { absent, serving };

connections: aegis.Atomic(Count) = .init(.fromRaw(0)),
/// By their numbers. Each says it of itself, and may stop at any moment: whoever is given a client then gives it on.
endpoints: [std.math.maxInt(u8) + 1]aegis.Atomic(Standing) = @splat(.init(.absent)),
spent: aegis.Guarded(Spent),

const Common = @This();

/// `tokens`: how many are remembered at least, for all endpoints together.
pub fn init(gpa: Allocator, tokens: u32, wall: std.Io.Timestamp) Allocator.Error!Common {
    var spent: Spent = .init(tokens, .fromTimestampClamped(wall, .down));
    errdefer spent.deinit(gpa);
    if (tokens > 0) try spent.reserve(gpa);
    return .{ .spent = .init(spent) };
}

/// The endpoints are gone before.
pub fn deinit(common: *Common, gpa: Allocator) void {
    common.spent.teardown().deinit(gpa);
    common.* = undefined;
}

/// The endpoint with this number meets clients from here on.
pub fn open(common: *Common, number: u8) void {
    common.endpoints[number].store(.serving, .monotonic);
}

/// It meets none any more.
pub fn shut(common: *Common, number: u8) void {
    common.endpoints[number].store(.absent, .monotonic);
}

pub fn isOpen(common: *const Common, number: u8) bool {
    return common.endpoints[number].load(.monotonic) == .serving;
}

/// How many connections there are.
pub fn many(common: *const Common) u32 {
    return common.connections.load(.monotonic).raw();
}

/// Counts one more, where fewer than `most` are there.
pub fn enter(common: *Common, most: u32) bool {
    if (common.connections.fetchAddWrapping(.fromRaw(1), .monotonic).compare(.fromRaw(most)) == .lt) return true;
    common.leave();
    return false;
}

pub fn leave(common: *Common) void {
    _ = common.connections.fetchSubWrapping(.fromRaw(1), .monotonic);
}

/// Whether a connection came with a token before, to any of the endpoints.
pub fn hasSeen(common: *Common, mark: *const token.Mark) bool {
    var guard = common.spent.acquire();
    defer guard.deinit();
    return guard.value().has(mark);
}

/// Has a token count no more. False where another endpoint was first with it.
pub fn spend(common: *Common, mark: *const token.Mark, now: token.Date, lifetime: time.Span) bool {
    var guard = common.spent.acquire();
    defer guard.deinit();
    if (guard.value().has(mark)) return false;
    guard.value().remember(mark, now, lifetime);
    return true;
}
