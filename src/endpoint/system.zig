//! What an endpoint asks of its socket that std's `Io` has no option for: to send by one network interface, not to have
//! datagrams cut into pieces, to tell their ECN marks, to take and give many in one call, and to share a port. This is the
//! one place where the system itself is asked, and only of a socket that is the system's: the program says so, by the options
//! that lead here.
//!
//! On Windows the system need not be asked past the `Io`: a socket of std's is one of the driver's (AFD), which Winsock's
//! `setsockopt` does not know, and the `Io` carries the driver's own call.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Interface = Io.net.Interface;
const IpAddress = Io.net.IpAddress;
const name = @import("../dispatch/name.zig");
const posix = std.posix;

const os = builtin.target.os.tag;

pub const ConfineError = error{
    /// The system has no such option for a socket std's `Io` made.
    OptionUnsupported,
    /// The machine has no such interface. Linux takes any number, and what is sent then goes nowhere.
    AddressUnavailable,
    AccessDenied,
    SystemResources,
} || Io.Cancelable || Io.UnexpectedError;

/// What a socket does that std's `Io` has no option for. To claim what is not so does harm, each as it says; to leave out
/// what is costs speed alone, but for `is_joined`.
pub const Abilities = struct {
    /// The socket's datagrams go whole or not at all: IP's "don't fragment" is set, and this system does not cut them either
    /// (`IP_MTU_DISCOVER` with `IP_PMTUDISC_PROBE` on Linux, `IP_DONTFRAG` on macOS and Windows, and their IPv6 kin). Packets
    /// then become as large as each path carries. Where it is not so, one that is too large arrives in pieces, which are lost
    /// more often, and which many networks drop.
    is_unfragmented: bool = false,
    /// The socket tells the traffic class of each datagram (`IP_RECVTOS`, `IPV6_RECVTCLASS`, on Windows `IP_RECVECN`), and the
    /// `Io` hands on control data both ways: std's does but on Windows. Packets then go with ECN marks, so that a router whose
    /// row is long says so before it drops any. On a path that does not carry marks they stop after a few packets.
    marks: bool = false,
    /// How many datagrams the system cuts one send into, 1 for none (`UDP_SEGMENT` on Linux, which takes 64, and
    /// `UDP_SEND_MSG_SIZE` on Windows), where the `Io` hands on control data. One that does not would send them as one.
    segments: u16 = 1,
    /// The socket gives several datagrams of one sender as one, and says how long each was (`UDP_GRO`, on Windows
    /// `UDP_RECV_MAX_COALESCED_SIZE`). A socket that was set to and is not said to loses all but the first of them.
    is_joined: bool = false,
};

/// What a system was asked for, and gave.
pub const Asked = struct {
    abilities: Abilities = .{},
    /// Whether what a socket of IPv6 sends to an address of IPv4 goes whole too. Linux and Windows have both options for
    /// such a socket, the others IPv6's alone.
    is_whole_to_ip4: bool = false,
};

/// Makes a socket ready for an endpoint: it sends by `interface` alone, for any but `.none`, and with `is_full_speed` it is
/// asked for all it can do. `set_up` is what the program did itself.
pub fn prepare(io: Io, socket: *const Io.net.Socket, interface: Interface, set_up: Abilities, is_full_speed: bool) ConfineError!Asked {
    try confine(io, socket, interface);
    const given: Asked = if (is_full_speed) try ask(io, socket) else .{};
    return .{
        .abilities = .{
            .is_unfragmented = set_up.is_unfragmented or given.abilities.is_unfragmented,
            .marks = set_up.marks or given.abilities.marks,
            .segments = @max(set_up.segments, given.abilities.segments),
            .is_joined = set_up.is_joined or given.abilities.is_joined,
        },
        .is_whole_to_ip4 = set_up.is_unfragmented or given.is_whole_to_ip4,
    };
}

// A port several sockets have.

/// What has the system give several sockets one port, and bring what one sender sends to one of them. The other systems'
/// `SO_REUSEPORT` lets them have it too, and brings everything to one; Windows has nothing of the kind.
const spreading: ?Option = switch (os) {
    .linux => .{ .level = posix.SOL.SOCKET, .name = posix.SO.REUSEPORT },
    .freebsd => .{ .level = posix.SOL.SOCKET, .name = posix.SO.REUSEPORT_LB },
    else => null,
};

/// How what comes to one port is brought to the endpoints that have it.
pub const Spread = enum {
    /// All have one socket. The first endpoint receives, and gives the others what is theirs.
    one_socket,
    /// Each has its own, and the system goes by the sender's address. What comes for another endpoint's connection is handed
    /// over: that of a client whose address changed.
    by_sender,
    /// Each has its own, and the system goes by the connection ids, so that nothing is handed over.
    by_id,
    /// Each has one the program made, and what is in front of them the program knows.
    as_given,
};

/// Binds each of `sockets` to `address`, so that the system spreads over them what comes. `one_socket`, and none is made,
/// where it has no way to. On Linux a datagram with an id goes to the socket whose place among them the id names, from
/// wherever its sender has gone to; what has none goes by its sender's address, as all does on FreeBSD.
///
/// An address somebody has is refused as ever, though every socket here could have it beside them.
///
/// They send by `interface` alone, for any but `.none`. That is asked of each before it shares the port: Linux takes a
/// socket out of those that share one when it is asked later.
pub fn bindSpread(io: Io, address: *const IpAddress, interface: Interface, sockets: []Io.net.Socket) (IpAddress.BindError || ConfineError)!Spread {
    const option = if (comptime spreading) |known| known else return .one_socket;
    sockets[0] = try bindFirst(io, address, interface, option) orelse return .one_socket;
    const bound = sockets[0].address;
    var made: usize = 1;
    errdefer closeAll(io, sockets[0..made]);
    for (sockets[1..]) |*socket| {
        socket.* = try bindOne(io, &bound, interface, option) orelse {
            closeAll(io, sockets[0..made]);
            return .one_socket;
        };
        made += 1;
    }
    // Where the filter is refused all goes by the address, and the endpoints hand over what is another's.
    if (comptime os == .linux) if (pickById(&sockets[0])) return .by_id;
    return .by_sender;
}

fn closeAll(io: Io, sockets: []const Io.net.Socket) void {
    for (sockets) |*socket| socket.close(io);
}

/// The first of those that share a port. It is bound without the option, which is refused where another program has the port,
/// and finds one that is free for port 0. Null where the system does not know the option.
///
/// Linux takes the option afterwards as well, so the port is held from there on. On FreeBSD a socket comes among those that
/// share a port as it is bound: there it is let go and bound again, and a program that binds the port in that moment has it.
fn bindFirst(io: Io, address: *const IpAddress, interface: Interface, option: Option) (IpAddress.BindError || ConfineError)!?Io.net.Socket {
    const alone = try address.bind(io, .{ .mode = .dgram });
    if (comptime os != .linux) {
        alone.close(io);
        return bindOne(io, &alone.address, interface, option);
    }
    errdefer alone.close(io);
    try confine(io, &alone, interface);
    const enabled: u32 = 1;
    if (setByCall(&alone, option, &enabled) == .SUCCESS) return alone;
    alone.close(io);
    return null;
}

/// One socket at `address` that others may have too. Null where the system does not know the option. It is made as std's are.
fn bindOne(io: Io, address: *const IpAddress, interface: Interface, option: Option) (IpAddress.BindError || ConfineError)!?Io.net.Socket {
    const socket: Io.net.Socket = .{ .handle = try openOne(address), .address = address.* };
    errdefer socket.close(io);
    try confine(io, &socket, interface);
    const enabled: u32 = 1;
    if (setByCall(&socket, option, &enabled) != .SUCCESS) {
        socket.close(io);
        return null;
    }
    var storage: Io.Threaded.PosixAddress = undefined;
    const len = Io.Threaded.addressToPosix(address, &storage);
    while (true) switch (posix.errno(posix.system.bind(socket.handle, &storage.any, len))) {
        .SUCCESS => return socket,
        .INTR => {},
        .ACCES, .PERM => return error.AccessDenied,
        .ADDRINUSE => return error.AddressInUse,
        .ADDRNOTAVAIL => return error.AddressUnavailable,
        .AFNOSUPPORT => return error.AddressFamilyUnsupported,
        .NOBUFS, .NOMEM => return error.SystemResources,
        else => |err| return posix.unexpectedErrno(err),
    };
}

fn openOne(address: *const IpAddress) IpAddress.BindError!Io.net.Socket.Handle {
    const family = Io.Threaded.posixAddressFamily(address);
    while (true) {
        const answer = posix.system.socket(family, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, 0);
        switch (posix.errno(answer)) {
            .SUCCESS => return @intCast(answer), // safe: no error, so it is a descriptor
            .INTR => {},
            .AFNOSUPPORT => return error.AddressFamilyUnsupported,
            .MFILE => return error.ProcessFdQuotaExceeded,
            .NFILE => return error.SystemFdQuotaExceeded,
            .NOBUFS, .NOMEM => return error.SystemResources,
            else => |err| return posix.unexpectedErrno(err),
        }
    }
}

/// One instruction of the kernel's packet filters (`struct sock_filter`): it goes on `yes` or `no` instructions further.
const Step = extern struct { code: u16, yes: u8 = 0, no: u8 = 0, value: u32 };
const Program = extern struct { len: c_ushort, steps: [*]const Step };

/// Loads a byte of the datagram, compares what is loaded, and ends with it or with a value.
const load_byte = 0x30;
const has_bits = 0x45;
const equals = 0x15;
const end_loaded = 0x16;
const end_value = 0x06;

/// Names the socket a datagram is for: the first byte of its id, which is the endpoint's number. A place no socket has leaves
/// it to the system, which goes by the addresses.
const by_id = [_]Step{
    .{ .code = load_byte, .value = 0 },
    // A long header.
    .{ .code = has_bits, .yes = 3, .value = 0x80 },
    // No packet of QUIC's (RFC 9443).
    .{ .code = has_bits, .no = 6, .value = 0x40 },
    .{ .code = load_byte, .value = name.at_in_short },
    .{ .code = end_loaded, .value = 0 },
    // The id's length comes before it, and ours are of one.
    .{ .code = load_byte, .value = name.at_in_long - 1 },
    .{ .code = equals, .no = 2, .value = name.len },
    .{ .code = load_byte, .value = name.at_in_long },
    .{ .code = end_loaded, .value = 0 },
    .{ .code = end_value, .value = std.math.maxInt(u32) },
};

/// Has Linux go by the ids for all sockets of the port. They were bound in the order of the endpoints' numbers.
fn pickById(socket: *const Io.net.Socket) bool {
    const program: Program = .{ .len = by_id.len, .steps = &by_id };
    const bytes = std.mem.asBytes(&program);
    return posix.errno(posix.system.setsockopt(socket.handle, posix.SOL.SOCKET, posix.SO.ATTACH_REUSEPORT_CBPF, bytes, bytes.len)) == .SUCCESS;
}

// Options of one socket.

const Option = struct { level: i32, name: u32 };

const ip4_level = 0;
const ip6_level = 41;
const udp_level = 17;

/// A name's number on each system. Null where it has none, or where what it asks for would not reach the endpoint: std's
/// `Io` carries no control data on Windows.
const Numbers = struct { linux: ?u32 = null, apple: ?u32 = null, freebsd: ?u32 = null, other_bsd: ?u32 = null, windows: ?u32 = null };

fn named(level: i32, numbers: Numbers) ?Option {
    const number: ?u32 = if (os.isDarwin()) numbers.apple else switch (os) {
        .linux => numbers.linux,
        .freebsd => numbers.freebsd,
        .netbsd, .openbsd => numbers.other_bsd,
        .windows => numbers.windows,
        else => null,
    };
    return .{ .level = level, .name = number orelse return null };
}

/// Linux has a setting of its own: whole, and longer than the path is believed to take too, as this end finds that out by
/// itself. There IPv6 would still cut what is longer than its own link, without the second.
const whole4 = named(ip4_level, .{ .linux = 10, .apple = 28, .freebsd = 67, .windows = 14 });
const whole6 = named(ip6_level, .{ .linux = 23, .apple = 62, .freebsd = 62, .other_bsd = 62, .windows = 14 });
const whole6_link = named(ip6_level, .{ .linux = 62 });
const whole_value: u32 = if (os == .linux) 3 else 1;
const marks4 = named(ip4_level, .{ .linux = 13, .apple = 27, .freebsd = 68 });
const marks6 = named(ip6_level, .{ .linux = 66, .apple = 35, .freebsd = 57, .other_bsd = 57 });
const joined = named(udp_level, .{ .linux = 104 });
const segmented = named(udp_level, .{ .linux = 103 });
/// How many segments Linux has always taken.
const most_segments = 64;

/// Asks for all of `Abilities`. A refusal is no error: the endpoint works without. The socket is one of the system's own.
pub fn ask(io: Io, socket: *const Io.net.Socket) Io.Cancelable!Asked {
    const is_ip6 = socket.address == .ip6;
    const is_whole_to_ip4 = try set(io, socket, whole4, whole_value);
    const is_whole_to_ip6 = is_ip6 and try set(io, socket, whole6, whole_value) and (whole6_link == null or try set(io, socket, whole6_link, 1));
    // A socket of IPv6 hears of IPv4's marks where the system can.
    const hears_ip4 = try set(io, socket, marks4, 1);
    const hears = if (is_ip6) try set(io, socket, marks6, 1) else hears_ip4;
    // Set to 0, which is what it is, only to hear whether the system knows it. A segment that is longer than the link takes
    // is refused as if the program had made a mistake, and in a Debug build std ends the program for one: there each
    // datagram is a send of its own.
    const does_cut = builtin.optimize != .debug and try set(io, socket, segmented, 0);
    return .{
        .abilities = .{
            .is_unfragmented = if (is_ip6) is_whole_to_ip6 else is_whole_to_ip4,
            .marks = hears,
            .segments = if (does_cut) most_segments else 1,
            .is_joined = try set(io, socket, joined, 1),
        },
        .is_whole_to_ip4 = is_whole_to_ip4,
    };
}

/// Sets an option to a number. Returns whether the system took it.
fn set(io: Io, socket: *const Io.net.Socket, wanted: ?Option, value: u32) Io.Cancelable!bool {
    const option = wanted orelse return false;
    if (comptime os == .windows) return try setByDriver(io, socket, option, &value) == .SUCCESS;
    return setByCall(socket, option, &value) == .SUCCESS;
}

fn setByCall(socket: *const Io.net.Socket, option: Option, value: *const u32) posix.E {
    const bytes = std.mem.asBytes(value);
    while (true) switch (posix.errno(posix.system.setsockopt(socket.handle, option.level, option.name, bytes, bytes.len))) {
        .INTR => continue,
        else => |answer| return answer,
    };
}

/// What an option that is a number is set to. Null where the system does not say.
fn valueOf(socket: *const Io.net.Socket, option: Option) ?u32 {
    var value: u32 = 0;
    var len: posix.socklen_t = @sizeOf(u32);
    const answer = posix.errno(posix.system.getsockopt(socket.handle, option.level, option.name, std.mem.asBytes(&value), &len));
    return if (answer == .SUCCESS and len == @sizeOf(u32)) value else null;
}

fn setByDriver(io: Io, socket: *const Io.net.Socket, option: Option, value: *const u32) Io.Cancelable!std.os.windows.NTSTATUS {
    const windows = std.os.windows;
    const asked: windows.AFD.SOCKOPT_INFO = .{ .mode = .set, .level = option.level, .optname = option.name, .optval = value, .optlen = @sizeOf(u32) };
    const result = try io.operate(.{ .device_io_control = .{
        .file = .{ .handle = socket.handle, .flags = .{ .nonblocking = true } },
        .code = windows.IOCTL.AFD.SOCKOPT,
        .in = std.mem.asBytes(&asked),
    } });
    return result.device_io_control.u.Status;
}

/// Linux has one for all sockets, which counts for both ways. Apple's systems have one for each family, IP_BOUND_IF and
/// IPV6_BOUND_IF, and so has Windows, IP_UNICAST_IF and IPV6_UNICAST_IF: what is sent goes by that interface, and all are
/// heard. std names none of the four.
fn interfaceOption(family: std.meta.Tag(Io.net.IpAddress)) ?Option {
    if (comptime os == .linux) return .{ .level = posix.SOL.SOCKET, .name = posix.SO.BINDTOIFINDEX };
    return switch (family) {
        .ip4 => named(ip4_level, .{ .apple = 25, .windows = 31 }),
        .ip6 => named(ip6_level, .{ .apple = 125, .windows = 31 }),
    };
}

/// Has `socket` send by `interface` alone. `none` changes nothing.
///
/// Linux would take one out of the sockets that share its port with that, their filter with it, and bring everything to one
/// of the others. So it is `error.OptionUnsupported` of a socket that shares its port, unless it has the interface already.
pub fn confine(io: Io, socket: *const Io.net.Socket, interface: Interface) ConfineError!void {
    if (interface.isNone()) return;
    const option = interfaceOption(socket.address) orelse return error.OptionUnsupported;
    if (comptime os == .windows) return confineByDriver(io, socket, option, interface);
    if (comptime os == .linux) {
        if (valueOf(socket, option) == interface.index) return;
        if ((valueOf(socket, spreading.?) orelse 0) != 0) return error.OptionUnsupported;
    }
    return switch (setByCall(socket, option, &interface.index)) {
        .SUCCESS => {},
        .NODEV, .NXIO, .ADDRNOTAVAIL => error.AddressUnavailable,
        .NOPROTOOPT, .INVAL, .OPNOTSUPP => error.OptionUnsupported,
        .ACCES, .PERM => error.AccessDenied,
        .NOBUFS, .NOMEM => error.SystemResources,
        else => |err| posix.unexpectedErrno(err),
    };
}

/// IPv4's option takes the index in the network's byte order, IPv6's in the machine's.
fn confineByDriver(io: Io, socket: *const Io.net.Socket, option: Option, interface: Interface) ConfineError!void {
    const index = if (socket.address == .ip4) std.mem.nativeToBig(u32, interface.index) else interface.index;
    return switch (try setByDriver(io, socket, option, &index)) {
        .SUCCESS => {},
        .NOT_FOUND, .NO_SUCH_DEVICE, .INVALID_ADDRESS_COMPONENT => error.AddressUnavailable,
        .NOT_SUPPORTED, .INVALID_PARAMETER, .INVALID_DEVICE_REQUEST => error.OptionUnsupported,
        .ACCESS_DENIED => error.AccessDenied,
        .INSUFFICIENT_RESOURCES => error.SystemResources,
        else => |status| std.os.windows.unexpectedStatus(status),
    };
}
