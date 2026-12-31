//! Bytes written as an RFC writes them.
const std = @import("std");

/// The bytes that `digits`, two for each, stand for.
pub fn hex(comptime digits: []const u8) *const [digits.len / 2]u8 {
    return comptime blk: {
        @setEvalBranchQuota(100_000);
        var out: [digits.len / 2]u8 = undefined;
        _ = std.fmt.hexToBytes(&out, digits) catch |err| @compileError("not hexadecimal: " ++ @errorName(err));
        const bytes = out;
        break :blk &bytes;
    };
}
