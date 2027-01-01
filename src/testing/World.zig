//! A client's machine, a server's and a forwarder's between them, in shakedown's simulation: real endpoints, on a network
//! and a clock that repeat exactly. The server answers each stream's request with as many bytes as it asks for, and sends
//! each datagram back.
const std = @import("std");
const cloak = @import("cloak");
const shakedown = @import("shakedown");
const options_of = @import("../endpoint/options.zig");
const Connection = @import("../endpoint/Connection.zig");
const Endpoint = @import("../endpoint/Endpoint.zig");
const Incoming = @import("../endpoint/Incoming.zig");
const Stream = @import("../endpoint/Stream.zig");
const Forwarder = @import("Forwarder.zig");
const Pair = @import("Pair.zig");
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Sim = shakedown.Sim;

const own = std.testing.allocator;
const protocols = [_][]const u8{"hq-interop"};

const Faults = @FieldType(Sim.Options, "faults");

pub const Setup = struct {
    seed: u64 = 1,
    /// Where the endpoints' memory comes from.
    gpa: std.mem.Allocator = own,
    is_ip6: bool = false,
    weather: Forwarder.Weather = .{},
    /// Whether every client has to prove its address.
    asks_retry: bool = false,
    server: options_of.Options = .{ .is_serving = true },
    client: options_of.Options = .{},
    /// How the connections of both sides are tuned.
    tuning: options_of.Tuning = .{},
    /// Whether the client is bound to the unspecified address, by `Endpoint.bind`, as a program's is.
    is_free: bool = false,
    /// What either socket is said to do.
    abilities: options_of.Abilities = .{},
    /// What goes wrong with calls of the `Io`, on every machine.
    faults: Faults = &.{},
    /// The ciphers the client offers. Null: all.
    suites: ?[]const cloak.tls.Suite = null,
    /// What each side has of earlier connections, or for later ones. It outlasts the world.
    cache: ?*cloak.tls.SessionCache = null,
    tickets: ?*cloak.tls.TicketKeys = null,
    tickets_v2: ?*cloak.tls.TicketKeys = null,
    /// Whether the client may send before the handshake is done, and by what the server takes that.
    is_early: bool = false,
    early: ?options_of.EarlyData = null,
};

sim: *Sim,
client: *Sim.Node,
server: *Sim.Node,
middle: *Sim.Node,
client_address: IpAddress,
server_address: IpAddress,
middle_address: IpAddress,
setup: Setup,
key: Pair.Key,
identity: cloak.Identity,
credentials: [1]cloak.tls.Credential,
pins: [1][32]u8,
/// How many connections the server made.
served: u32 = 0,
/// How many streams came to it early.
served_early: u32 = 0,
/// What a body found out, for the test around it.
packet: usize = 0,

const World = @This();

/// Has every machine's system refuse each datagram with `refusal` from the first `mark` on until the second.
pub fn refusing(comptime refusal: anyerror) Faults {
    return &.{
        .{ .at = .{ .nth = .{ .call = .random, .n = 1 } }, .fault = .{ .delay = .zero } },
        .{ .at = .{ .nth = .{ .call = .random, .n = 2 } }, .fault = .{ .delay = .zero } },
        // Listed before the refusals, so that it takes their place.
        .{ .at = .{ .nth = .{ .call = .net_send, .n = 1, .after = 1 } }, .fault = .{ .delay = .zero }, .times = 0 },
        .{ .at = .{ .nth = .{ .call = .net_send, .n = 1, .after = 0 } }, .fault = .{ .fail = refusal }, .times = 0 },
    };
}

/// Has the system refuse as many datagrams with `refusal`, from the first `mark` on.
pub fn refusingSome(comptime refusal: anyerror, comptime many: u32) Faults {
    return &.{
        .{ .at = .{ .nth = .{ .call = .random, .n = 1 } }, .fault = .{ .delay = .zero } },
        .{ .at = .{ .nth = .{ .call = .net_send, .n = 1, .after = 0 } }, .fault = .{ .fail = refusal }, .times = many },
    };
}

/// A moment the faults of a test count from.
pub fn mark(io: Io) void {
    var byte: [1]u8 = undefined;
    io.random(&byte);
}

pub fn init(world: *World, setup: Setup) !void {
    world.* = .{
        .sim = undefined,
        .client = undefined,
        .server = undefined,
        .middle = undefined,
        .client_address = try .parse(if (setup.is_ip6) "fd00::1" else "10.9.0.1", 0),
        .server_address = try .parse(if (setup.is_ip6) "fd00::2" else "10.9.0.2", 4433),
        .middle_address = try .parse(if (setup.is_ip6) "fd00::3" else "10.9.0.3", 4433),
        .setup = setup,
        .key = try .init(5),
        .identity = undefined,
        .credentials = undefined,
        .pins = undefined,
    };
    errdefer world.key.private.deinit();
    world.identity = try .initRawKey(own, world.key.public(), world.key.private, .{});
    errdefer world.identity.deinit();
    world.credentials = .{.{ .identity = world.identity }};
    world.pins = .{world.key.pin};
    // A handshake's key share needs more than a task's stack has.
    world.sim = try Sim.init(own, .{ .watchdog = null, .seed = setup.seed, .faults = setup.faults, .stack_size = .fromRaw(1024 * 1024) });
    errdefer world.sim.deinit();
    world.client = try world.sim.node("client", .{ .addresses = &.{world.client_address} });
    world.server = try world.sim.node("server", .{ .addresses = &.{world.server_address} });
    world.middle = try world.sim.node("middle", .{ .addresses = &.{world.middle_address} });
}

pub fn deinit(world: *World) void {
    world.sim.deinit();
    world.identity.deinit();
    world.key.private.deinit();
    world.* = undefined;
}

/// Runs `body(io, world, endpoint, forwarder)` on the client's machine, with an endpoint of its own, the server at work
/// and the forwarder between them.
pub fn play(world: *World, comptime body: anytype) !void {
    const Whole = struct {
        fn run(w: *World) anyerror!void {
            const middle_io = w.middle.io();
            var forwarder: Forwarder = undefined;
            try forwarder.start(own, middle_io, &w.middle_address, &w.server_address, w.setup.weather, w.setup.seed);
            defer forwarder.stop(middle_io);
            const server_io = w.server.io();
            const server = try w.begin(server_io, &w.server_address, w.setup.server);
            defer server.deinit(server_io);
            var serving: Io.Group = .init;
            defer serving.cancel(server_io);
            try serving.concurrent(server_io, serve, .{ w, server_io, server });
            const io = w.client.io();
            const client = if (w.setup.is_free) try w.beginFree(io) else try w.begin(io, &w.client_address, w.setup.client);
            defer client.deinit(io);
            try body(io, w, client, &forwarder);
        }
    };
    return finished(world.sim.run(Whole.run, .{world}));
}

fn begin(world: *const World, io: Io, address: *const IpAddress, options: options_of.Options) !Endpoint {
    const socket = try address.bind(io, .{ .mode = .dgram });
    errdefer socket.close(io);
    return Endpoint.adopt(world.setup.gpa, io, socket, world.setup.abilities, options);
}

fn beginFree(world: *const World, io: Io) !Endpoint {
    const free: IpAddress = if (world.setup.is_ip6) .{ .ip6 = .unspecified(0) } else .{ .ip4 = .unspecified(0) };
    return Endpoint.bind(world.setup.gpa, io, &free, world.setup.client);
}

pub fn finished(outcome: Sim.Outcome) !void {
    switch (outcome) {
        .finished => {},
        .failed => |err| return err,
        .deadlock => |reports| {
            for (reports) |report| std.debug.print("waits for ever: {f}", .{report});
            return error.Deadlock;
        },
        else => {
            std.debug.print("{t}\n", .{outcome});
            return error.SimulationStopped;
        },
    }
}

/// What a client of the server's needs.
pub fn connecting(world: *World) options_of.Connect {
    var options: options_of.Connect = .{ .early = world.setup.is_early, .tuning = world.setup.tuning, .tls = .{
        .identity = .none,
        .verify = .{ .raw_key = .{ .pins = &world.pins } },
        .alpn = &protocols,
    } };
    if (world.setup.suites) |suites| options.tls.suites = suites;
    if (world.setup.cache) |cache| options.tls.resumption = .{ .cache = cache };
    return options;
}

pub fn accepting(world: *World) options_of.Accept {
    return .{
        .tls = .{ .credentials = &world.credentials, .alpn = &protocols, .tickets = world.setup.tickets },
        .tickets_v2 = world.setup.tickets_v2,
        .tuning = world.setup.tuning,
        .early = world.setup.early,
    };
}

/// Answers every client of `endpoint`, until it is closed or finishes, and those who are in until they are gone.
pub fn serve(world: *World, io: Io, endpoint: Endpoint) Io.Cancelable!void {
    var group: Io.Group = .init;
    defer group.cancel(io);
    while (true) {
        const incoming = endpoint.accept(io) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.EndpointClosed => return group.await(io),
            error.SocketFailed => return,
        };
        if (world.setup.asks_retry and !incoming.isProven() and try incoming.retry(io)) continue;
        group.concurrent(io, answer, .{ world, io, incoming }) catch |err| switch (err) {
            error.ConcurrencyUnavailable => incoming.ignore(io),
        };
    }
}

/// Takes one client of `endpoint` after the other, so that as many handshakes go on as tasks run this.
pub fn serveOne(world: *World, io: Io, endpoint: Endpoint) Io.Cancelable!void {
    while (true) {
        const incoming = endpoint.accept(io) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.EndpointClosed, error.SocketFailed => return,
        };
        try answer(world, io, incoming);
    }
}

fn answer(world: *World, io: Io, incoming: Incoming) Io.Cancelable!void {
    const connection = incoming.accept(io, world.accepting()) catch |err| switch (err) {
        // It is said once: whoever runs this has clients to take after this one, and is to hear of it.
        error.Canceled => return error.Canceled,
        else => |other| {
            std.log.debug("no connection: {t}", .{other});
            return;
        },
    };
    defer connection.deinit(io);
    world.served += 1;
    var group: Io.Group = .init;
    defer group.cancel(io);
    group.concurrent(io, echo, .{ io, connection }) catch |err| std.log.debug("no datagrams come back: {t}", .{err});
    while (true) {
        const stream = connection.accept(io, .bidirectional) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.ConnectionClosed => return,
        };
        world.served_early += @intFromBool(stream.early);
        group.concurrent(io, answerStream, .{ io, stream }) catch |err| switch (err) {
            error.ConcurrencyUnavailable => stream.deinit(io),
        };
    }
}

fn echo(io: Io, connection: Connection) Io.Cancelable!void {
    var buffer: [2048]u8 = undefined;
    while (true) {
        const came = connection.receiveDatagram(io, &buffer) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.ConnectionClosed => return,
        };
        connection.sendDatagram(io, came.bytes, .{}) catch |err| {
            std.log.debug("a datagram does not go back: {t}", .{err});
            return;
        };
    }
}

fn answerStream(io: Io, stream: Stream) Io.Cancelable!void {
    defer stream.deinit(io);
    fulfil(io, stream) catch |err| std.log.debug("a stream ended early: {t}", .{err});
}

fn fulfil(io: Io, stream: Stream) !void {
    var buffer: [64]u8 = undefined;
    var reader = stream.reader(io, &buffer);
    const size = try reader.interface.takeInt(u64, .big);
    var chunk: [4096]u8 = undefined;
    var sent: u64 = 0;
    while (sent < size) {
        const part = chunk[0..@intCast(@min(chunk.len, size - sent))]; // safe: at most the chunk
        fill(part, sent);
        try stream.write(io, part);
        sent += part.len;
    }
    try stream.finish(io);
}

/// The bytes every answer has at `offset`.
fn fill(bytes: []u8, offset: u64) void {
    for (bytes, 0..) |*byte, i| byte.* = @truncate(((offset + i) *% 0x9e37_79b9_7f4a_7c15) >> 56); // safe: the highest byte
}

/// Asks for `size` bytes on a stream of its own, and checks each that comes.
pub fn fetch(io: Io, connection: Connection, size: u64) !void {
    return fetchBy(io, connection, .{}, size);
}

/// `fetch` on a stream that is opened so.
pub fn fetchBy(io: Io, connection: Connection, opening: options_of.Opening, size: u64) !void {
    const stream = try connection.open(io, opening);
    defer stream.deinit(io);
    return ask(io, stream, size);
}

/// `fetch` on a stream on which nothing was written.
pub fn ask(io: Io, stream: Stream, size: u64) !void {
    var request: [8]u8 = undefined;
    std.mem.writeInt(u64, &request, size, .big);
    try stream.write(io, &request);
    try stream.finish(io);
    var got: u64 = 0;
    var chunk: [4096]u8 = undefined;
    var wanted: [4096]u8 = undefined;
    while (true) {
        const count = try stream.read(io, &chunk);
        if (count == 0) break;
        fill(wanted[0..count], got);
        try shakedown.expect.equalSlices(u8, wanted[0..count], chunk[0..count]);
        got += count;
    }
    try shakedown.expect.equal(size, got);
}
