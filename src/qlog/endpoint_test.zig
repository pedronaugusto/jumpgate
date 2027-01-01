//! A trace beside a real endpoint: a task follows it while the connection goes on.
const std = @import("std");
const expect = @import("shakedown").expect;
const Connection = @import("../endpoint/Connection.zig");
const Endpoint = @import("../endpoint/Endpoint.zig");
const Forwarder = @import("../testing/Forwarder.zig");
const Log = @import("../testing/Log.zig");
const World = @import("../testing/World.zig");
const Trace = @import("Trace.zig");
const Io = std.Io;

const gpa = std.testing.allocator;

/// What waits between two looks of the task that writes it.
const room = 256 * 1024;

fn play(setup: World.Setup, comptime body: anytype) !void {
    var world: World = undefined;
    try world.init(setup);
    defer world.deinit();
    try world.play(body);
}

fn follow(io: Io, trace: *Trace, writer: *Io.Writer) (Io.Writer.Error || Io.Cancelable)!void {
    return trace.follow(io, writer, .literal("20ms"));
}

fn connect(io: Io, world: *World, endpoint: Endpoint, trace: *Trace) !Connection {
    var options = world.connecting();
    options.tuning.qlog = trace;
    return endpoint.connect(io, &world.middle_address, options);
}

fn acceptOne(io: Io, world: *World, server: Endpoint, trace: *Trace) anyerror!Connection {
    const incoming = try server.accept(io);
    var options = world.accepting();
    options.tuning.qlog = trace;
    return incoming.accept(io, options);
}

test "a trace is written while the connection goes on, with the program's events among its own" {
    try play(.{ .weather = .{ .lost = 5 } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const memory = try gpa.alloc(u8, room);
            defer gpa.free(memory);
            var trace: Trace = try .init(memory, .{ .title = "a match", .schemas = &.{"urn:example:game"} });
            var out: Io.Writer.Allocating = .init(gpa);
            defer out.deinit();
            {
                const connection = try connect(io, world, endpoint, &trace);
                var following = io.concurrent(follow, .{ io, &trace, &out.writer }) catch |err| {
                    connection.deinit(io);
                    return err;
                };
                defer if (following.cancel(io)) |_| {} else |err| std.log.debug("the trace ended early: {t}", .{err});
                {
                    defer connection.deinit(io);
                    try connection.confirmed(io);
                    connection.note(io, "game:joined", .{ .tick = @as(u32, 12) });
                    try World.fetch(io, connection, 200_000);
                    try io.sleep(.fromMilliseconds(100), .awake);
                    // It is there before the connection is over.
                    try std.testing.expect(std.mem.find(u8, out.written(), "game:joined") != null);
                }
                try following.await(io);
            }
            var log: Log = try .read(out.written());
            defer log.deinit();
            try log.check();
            try Log.expectText(log.records[0], "title", "a match");
            try Log.expectNumber(try log.first("game:joined"), "tick", 12);
            try std.testing.expect(log.count("quic:packet_received") > 50);
            try expect.equal(@as(usize, 1), log.count("quic:connection_closed"));
            try expect.equal(@as(usize, 0), log.count("loglevel:warning"));
            _ = try log.with("quic:connection_state_updated", "new", "closed");
        }
    }.body);
}

test "both ends write the same connection, each from where it stands" {
    try play(.{ .weather = .{ .lost = 5 } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            const memory = try gpa.alloc(u8, 2 * room);
            defer gpa.free(memory);
            var here: Trace = try .init(memory[0..room], .{});
            var there: Trace = try .init(memory[room..], .{});
            {
                var at = world.server_address;
                at.setPort(5000);
                const server: Endpoint = try .bind(gpa, server_io, &at, .{ .is_serving = true });
                defer server.deinit(server_io);
                forwarder.lead(world.middle.io(), &at);
                var accepting = try server_io.concurrent(acceptOne, .{ server_io, world, server, &there });
                const client = connect(io, world, endpoint, &here) catch |err| {
                    if (accepting.cancel(server_io)) |connection| connection.deinit(server_io) else |other| std.log.debug("nobody came: {t}", .{other});
                    return err;
                };
                const served = accepting.await(server_io) catch |err| {
                    client.deinit(io);
                    return err;
                };
                defer served.deinit(server_io);
                {
                    defer client.deinitWith(io, 42, "enough");
                    try client.confirmed(io);
                    const out = try client.open(io, .{ .direction = .unidirectional });
                    defer out.deinit(io);
                    try out.write(io, "a word");
                    try out.finish(io);
                    try io.sleep(.fromMilliseconds(500), .awake);
                }
                try served.closed(server_io);
            }
            var logs: [2]Log = undefined;
            for (&logs, [_]*Trace{ &here, &there }, 0..) |*log, trace, before| {
                errdefer for (logs[0..before]) |*one| one.deinit();
                var out: Io.Writer.Allocating = .init(gpa);
                defer out.deinit();
                // The client's endpoint still answers what comes late, and its trace ends after that.
                try follow(io, trace, &out.writer);
                log.* = try .read(out.written());
            }
            defer for (&logs) |*log| log.deinit();
            const group = Log.at(logs[0].records[0], "trace.common_fields.group_id") orelse return error.NoGroup;
            for (&logs, [_][]const u8{ "client", "server" }, [_][]const u8{ "local", "remote" }) |*log, name, side| {
                try log.check();
                try Log.expectText(log.records[0], "trace.common_fields.group_id", group.string);
                try Log.expectText(log.records[0], "trace.vantage_point.type", name);
                const closed = try log.first("quic:connection_closed");
                try Log.expectText(closed, "initiator", side);
                try Log.expectNumber(closed, "error_code", 42);
                try Log.expectText(closed, "reason", "enough");
                try std.testing.expect(std.mem.find(u8, log.bytes, "a word") == null);
            }
        }
    }.body);
}

test "a writer that fails costs its trace and not the connection" {
    try play(.{ .weather = .{ .lost = 5 } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const memory = try gpa.alloc(u8, Trace.min_memory);
            defer gpa.free(memory);
            var trace: Trace = try .init(memory, .{});
            var broken: Io.Writer = .failing;
            const connection = try connect(io, world, endpoint, &trace);
            var following = io.concurrent(follow, .{ io, &trace, &broken }) catch |err| {
                connection.deinit(io);
                return err;
            };
            defer if (following.cancel(io)) |_| {} else |err| std.log.debug("the trace ended early: {t}", .{err});
            {
                defer connection.deinit(io);
                try World.fetch(io, connection, 200_000);
                try expect.failure(error.WriteFailed, following.await(io));
                try std.testing.expect(connection.ending(io) == null);
            }
            // The connection has the trace until it is let go.
            var nowhere: Io.Writer.Discarding = .init(&.{});
            try follow(io, &trace, &nowhere.writer);
        }
    }.body);
}

test "a connection that never came to be says why, and one that was refused leaves the trace as it was" {
    try play(.{ .weather = .{ .is_dark = true } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const memory = try gpa.alloc(u8, room);
            defer gpa.free(memory);
            var trace: Trace = try .init(memory, .{});
            var out: Io.Writer.Allocating = .init(gpa);
            defer out.deinit();
            var nowhere = world.connecting();
            nowhere.tuning.qlog = &trace;
            var address = world.middle_address;
            address.setPort(0);
            try expect.failure(error.InvalidAddress, endpoint.connect(io, &address, nowhere));
            // Nobody took it, so there is nothing to wait for.
            try follow(io, &trace, &out.writer);
            try expect.equal(@as(usize, 0), out.written().len);

            if (connect(io, world, endpoint, &trace)) |connection| {
                connection.deinit(io);
                return error.Connected;
            } else |err| std.log.debug("no answer: {t}", .{err});
            try follow(io, &trace, &out.writer);
            var log: Log = try .read(out.written());
            defer log.deinit();
            try log.check();
            try std.testing.expect(log.count("quic:packet_sent") > 1);
            try expect.equal(@as(usize, 0), log.count("quic:packet_received"));
            try expect.equal(@as(usize, 1), log.count("quic:connection_closed"));
            try expect.failure(error.InvalidOptions, connect(io, world, endpoint, &trace));
        }
    }.body);
}

test "a second attempt in a version the server speaks goes on with the trace" {
    try play(.{ .server = .{ .is_serving = true, .versions = try .init(&.{.v2}) } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const memory = try gpa.alloc(u8, 4 * room);
            defer gpa.free(memory);
            var trace: Trace = try .init(memory, .{});
            {
                const connection = try connect(io, world, endpoint, &trace);
                defer connection.deinit(io);
                try World.fetch(io, connection, 1000);
            }
            var out: Io.Writer.Allocating = .init(gpa);
            defer out.deinit();
            try follow(io, &trace, &out.writer);
            var log: Log = try .read(out.written());
            defer log.deinit();
            try log.check();
            try expect.equal(@as(usize, 1), log.count("quic:connection_started"));
            try expect.equal(@as(usize, 1), log.count("quic:connection_closed"));
            // The first attempt's, what the server's list led to, and the second's.
            var versions = log.all("quic:version_information");
            try Log.expectText(versions.next().?, "chosen_version.name", "v1");
            const led = versions.next().?;
            try Log.expectText(led, "chosen_version.name", "v2");
            try std.testing.expect(Log.at(led, "server_versions") != null);
            try Log.expectText(versions.next().?, "chosen_version.name", "v2");
            try std.testing.expect(versions.next() == null);
            _ = try log.with("quic:packet_sent", "header.version.name", "v1");
            _ = try log.with("quic:packet_received", "header.version.name", "v2");
        }
    }.body);
}

test "whatever a connect has no memory for, its trace comes to an end" {
    try play(.{ .server = .{ .is_serving = true, .versions = try .init(&.{.v2}) } }, struct {
        fn body(io: Io, world: *World, _: Endpoint, _: *Forwarder) anyerror!void {
            const memory = try gpa.alloc(u8, 4 * room);
            defer gpa.free(memory);
            var from = world.client_address;
            from.setPort(50_001);
            var is_passed = false;
            for (0..10_000) |index| {
                var failing: std.testing.FailingAllocator = .init(gpa, .{ .fail_index = index });
                var trace: Trace = try .init(memory, .{});
                const is_connected = made: {
                    const endpoint = Endpoint.bind(failing.allocator(), io, &from, .{}) catch |err| {
                        try expect.equal(error.OutOfMemory, err);
                        continue;
                    };
                    defer endpoint.deinit(io);
                    const connection = connect(io, world, endpoint, &trace) catch break :made false;
                    connection.deinit(io);
                    break :made true;
                };
                const stage = trace.stage.load(.acquire);
                try std.testing.expect(stage == .unused or stage == .ended);
                if (stage == .ended) {
                    var log: Log = try .of(&trace);
                    defer log.deinit();
                    _ = try log.with("quic:connection_state_updated", "new", "closed");
                    if (log.count("quic:version_information") == 2) is_passed = true;
                }
                if (!is_connected) continue;
                // It failed between the two attempts as well.
                try std.testing.expect(is_passed);
                return;
            }
            return error.NeverConnected;
        }
    }.body);
}
