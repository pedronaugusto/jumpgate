//! The control data datagrams come and go with, laid out as each system has it (`cmsghdr`): their ECN mark, and how long each
//! is where one call has several. Bytes in and bytes out. Whether the socket was asked for it is `system.Abilities`' affair,
//! and where a system has none there is none.
const std = @import("std");
const builtin = @import("builtin");
const wire = @import("../wire.zig");
const IpAddress = std.Io.net.IpAddress;
const Mark = wire.Mark;

const os = builtin.target.os.tag;
const native = builtin.target.cpu.arch.endian();

const ip4_level = 0;
const ip6_level = 41;
const udp_level = 17;

/// What a header's first field is: how long the message is, its header among it.
const Len = switch (os) {
    .linux, .windows => usize,
    else => u32,
};
/// What headers and what they hold begin at a multiple of.
const alignment: usize = switch (os) {
    .linux, .windows => @sizeOf(usize),
    .freebsd, .netbsd, .openbsd => std.c.cmsg_align,
    else => 4,
};
const level_at = @sizeOf(Len);
const type_at = level_at + 4;
const data_at = std.mem.alignForward(usize, type_at + 4, alignment);

const Kind = struct { level: i32, type: i32 };

/// A type's number on each system. Null where it has none.
const Numbers = struct { linux: i32, apple: ?i32, freebsd: ?i32, other_bsd: ?i32, windows: ?i32 };

fn kind(level: i32, numbers: Numbers) ?Kind {
    const number: ?i32 = if (os.isDarwin()) numbers.apple else switch (os) {
        .linux => numbers.linux,
        .freebsd => numbers.freebsd,
        .netbsd, .openbsd => numbers.other_bsd,
        .windows => numbers.windows,
        else => null,
    };
    return .{ .level = level, .type = number orelse return null };
}

/// The traffic class as it came (`IP_TOS` or `IP_RECVTOS`, `IPV6_TCLASS`), and as it goes. Windows has the mark alone
/// (`IP_ECN`, `IPV6_ECN`).
const came_ip4 = kind(ip4_level, .{ .linux = 1, .apple = 27, .freebsd = 68, .other_bsd = null, .windows = 50 });
const goes_ip4 = kind(ip4_level, .{ .linux = 1, .apple = 3, .freebsd = 3, .other_bsd = null, .windows = 50 });
const either_ip6 = kind(ip6_level, .{ .linux = 67, .apple = 36, .freebsd = 61, .other_bsd = 61, .windows = 50 });

/// How long each datagram is that one send is cut into, and that one read was joined of (`UDP_SEGMENT` and `UDP_GRO`; on
/// Windows `UDP_SEND_MSG_SIZE` and `UDP_COALESCED_INFO`).
const cut = kind(udp_level, .{ .linux = 103, .apple = null, .freebsd = null, .other_bsd = null, .windows = 2 });
const joined = kind(udp_level, .{ .linux = 104, .apple = null, .freebsd = null, .other_bsd = null, .windows = 3 });

/// A message with an int, the most one of these holds.
const message_len = std.mem.alignForward(usize, data_at + 4, alignment);
/// Room for what one send goes with: a mark and a length.
pub const Outgoing = [2 * message_len]u8;
/// Room for what one read comes with: more than that, as the program may have asked its socket for other things too.
pub const Incoming = [128]u8;

/// Whether a socket of IPv6 can be told of what it sends to an address of IPv4 by IPv4's control data.
const does_know_both = os == .linux or os == .windows;

/// Writes what one send to `to` goes with: its ECN mark, and the length of each datagram where it is several. Empty where
/// there is nothing to say, or the system does not know it.
pub fn forSend(into: *Outgoing, to: *const IpAddress, mark: Mark, each: ?u16) []const u8 {
    if (mark == .none and each == null) return &.{};
    into.* = @splat(0);
    var used: usize = 0;
    if (mark != .none) used += writeMark(into[0..message_len], to, mark);
    if (each) |len| if (cut) |said| {
        const room = into[used..][0..message_len];
        // A u16 on Linux, and a DWORD on Windows.
        if (os == .windows) std.mem.writeInt(u32, room[data_at..][0..4], len, native) else std.mem.writeInt(u16, room[data_at..][0..2], len, native);
        used += finish(room, said, if (os == .windows) 4 else 2);
    };
    return into[0..used];
}

fn writeMark(room: *[message_len]u8, to: *const IpAddress, mark: Mark) usize {
    const is_ip4 = isIp4(to);
    if (is_ip4 and to.* == .ip6 and !does_know_both) return 0;
    const said = (if (is_ip4) goes_ip4 else either_ip6) orelse return 0;
    // FreeBSD takes one byte for IPv4, and everybody else an int.
    const len: usize = if (os == .freebsd and is_ip4) 1 else 4;
    if (len == 1) room[data_at] = @backingInt(mark) else std.mem.writeInt(u32, room[data_at..][0..4], @backingInt(mark), native);
    return finish(room, said, len);
}

/// Writes the header before `len` bytes of data. Returns how much of the room the message takes.
fn finish(room: *[message_len]u8, said: Kind, len: usize) usize {
    std.mem.writeInt(Len, room[0..level_at], @intCast(data_at + len), native); // safe: at most the room's few bytes
    std.mem.writeInt(i32, room[level_at..type_at], said.level, native);
    std.mem.writeInt(i32, room[type_at..][0..4], said.type, native);
    return std.mem.alignForward(usize, data_at + len, alignment);
}

/// A socket of IPv6 reaches one of IPv4 by an address that holds it.
pub fn isIp4(address: *const IpAddress) bool {
    return switch (address.*) {
        .ip4 => true,
        .ip6 => |*six| std.mem.startsWith(u8, &six.bytes, &(@as([10]u8, @splat(0)) ++ .{ 0xff, 0xff })),
    };
}

/// The mark a datagram came with. `none` where `control`, as the system filled it, does not say.
pub fn markOf(control: []const u8) Mark {
    var messages: Messages = .{ .rest = control };
    while (messages.next()) |message| {
        if (message.is(came_ip4) or message.is(either_ip6)) return ofClass(message.data);
    }
    return .none;
}

/// How long each datagram was that one read was joined of. Null where `control` does not say: it is one.
pub fn lengthOf(control: []const u8) ?usize {
    var messages: Messages = .{ .rest = control };
    while (messages.next()) |message| {
        if (message.is(joined) and message.data.len >= 4) return std.mem.readInt(u32, message.data[0..4], native);
    }
    return null;
}

const Message = struct {
    kind: Kind,
    data: []const u8,

    fn is(message: *const Message, wanted: ?Kind) bool {
        const other = wanted orelse return false;
        return message.kind.level == other.level and message.kind.type == other.type;
    }
};

/// A walk over control data, which ends where that makes no sense.
const Messages = struct {
    rest: []const u8,

    fn next(messages: *Messages) ?Message {
        const rest = messages.rest;
        if (rest.len < data_at) return null;
        const len: usize = std.mem.readInt(Len, rest[0..level_at], native);
        if (len < data_at or len > rest.len) return null;
        messages.rest = rest[@min(rest.len, std.mem.alignForward(usize, len, alignment))..];
        return .{
            .kind = .{
                .level = std.mem.readInt(i32, rest[level_at..type_at], native),
                .type = std.mem.readInt(i32, rest[type_at..][0..4], native),
            },
            .data = rest[data_at..len],
        };
    }
};

/// The mark is the two lowest bits of a byte or of an int.
fn ofClass(data: []const u8) Mark {
    const class: u32 = if (data.len >= 4) std.mem.readInt(u32, data[0..4], native) else if (data.len > 0) data[0] else return .none;
    return @fromBackingInt(@as(u2, @truncate(class))); // safe: the two bits that are the mark
}
