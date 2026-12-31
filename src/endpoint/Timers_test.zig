const std = @import("std");
const shakedown = @import("shakedown");
const Timers = @import("Timers.zig");
const gpa = std.testing.allocator;

test "the first timer is always the earliest of those that are set" {
    try shakedown.check(gpa, {}, anyCalls, .{ .cases = 500 });
}

fn anyCalls(_: void, case: *shakedown.Case) !void {
    var timers: Timers = .{};
    defer timers.deinit(gpa);
    var members: [12]Timers.Timer = @splat(.{});
    for (&members) |_| try timers.join(gpa);
    var model: [members.len]?i64 = @splat(null);
    for (0..60) |_| {
        const which = shakedown.gen.intRange(case.source, usize, 0, members.len - 1);
        if (shakedown.gen.boolean(case.source)) {
            const at = shakedown.gen.intRange(case.source, i64, 0, 20);
            timers.set(&members[which], .fromRaw(at));
            model[which] = at;
        } else {
            timers.clear(&members[which]);
            model[which] = null;
        }
        var least: ?i64 = null;
        for (model) |at| {
            const there = at orelse continue;
            least = @min(least orelse there, there);
        }
        const found: ?i64 = if (timers.first()) |timer| timer.at.raw() else null;
        try shakedown.expect.equal(least, found);
    }
    for (&members) |*member| timers.leave(member);
    try std.testing.expect(timers.first() == null);
}
