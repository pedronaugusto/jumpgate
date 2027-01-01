//! The calls of a connection and its streams that do not wait, and the wait for several things at once.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const wire = @import("../wire.zig");
const time = @import("../connection/time.zig");
const World = @import("../testing/World.zig");
const Forwarder = @import("../testing/Forwarder.zig");
const clock = @import("clock.zig");
const Connection = @import("Connection.zig");
const Endpoint = @import("Endpoint.zig");
const Stream = @import("Stream.zig");
const options_of = @import("options.zig");
const Io = std.Io;

const gpa = std.testing.allocator;

fn play(setup: World.Setup, comptime body: anytype) !void {
    var world: World = undefined;
    try world.init(setup);
    defer world.deinit();
    try world.play(body);
}

fn within(comptime span: []const u8) Io.Timeout {
    return .{ .duration = .{ .raw = time.Span.literal(span).toIoDuration(), .clock = .awake } };
}

/// A connection with both ends in the test's hands.
const Ends = struct {
    server_io: Io,
    server: Endpoint,
    /// The client's end and the server's.
    here: Connection,
    there: Connection,

    fn init(ends: *Ends, io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder, tuning: options_of.Tuning) !void {
        ends.server_io = world.server.io();
        var at = world.server_address;
        at.setPort(5000);
        ends.server = try .bind(gpa, ends.server_io, &at, .{ .is_serving = true });
        errdefer ends.server.deinit(ends.server_io);
        forwarder.lead(world.middle.io(), &at);
        var accepting = try ends.server_io.concurrent(acceptOne, .{ ends.server_io, world, ends.server, tuning });
        errdefer if (accepting.cancel(ends.server_io)) |connection| connection.deinit(ends.server_io) else |err| std.log.debug("nobody came: {t}", .{err});
        ends.here = try endpoint.connect(io, &world.middle_address, world.connecting());
        errdefer ends.here.deinit(io);
        ends.there = try accepting.await(ends.server_io);
    }

    fn deinit(ends: *Ends, io: Io) void {
        ends.here.deinit(io);
        ends.there.deinit(ends.server_io);
        ends.server.deinit(ends.server_io);
        ends.* = undefined;
    }
};

fn acceptOne(io: Io, world: *World, server: Endpoint, tuning: options_of.Tuning) anyerror!Connection {
    const incoming = try server.accept(io);
    var options = world.accepting();
    options.tuning = tuning;
    return incoming.accept(io, options);
}

fn readOne(io: Io, stream: Stream) Stream.ReadError!usize {
    var byte: [1]u8 = undefined;
    return stream.read(io, &byte);
}

fn waitFor(io: Io, connection: Connection, wanted: []const Connection.Wanted) Connection.WaitError!usize {
    return connection.wait(io, wanted, .none);
}

test "a copy of a handle is the same connection, and another connection of the endpoint's is not" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const first = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer first.deinit(io);
            const second = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer second.deinit(io);
            const copy = first;
            try std.testing.expect(copy.eql(first));
            try std.testing.expect(!copy.eql(second));
        }
    }.body);
}

test "a reset is heard before what came and was not read" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{});
            defer ends.deinit(io);
            const out = try ends.here.open(io, .{ .direction = .unidirectional });
            defer out.deinit(io);
            try out.write(io, "unread");
            const in = try ends.there.accept(ends.server_io, .unidirectional);
            defer in.deinit(ends.server_io);
            _ = try ends.there.wait(ends.server_io, &.{.{ .readable = in.id }}, .none);
            try out.reset(io, 77);
            try io.sleep(.fromMilliseconds(100), .awake);
            _ = try ends.there.wait(ends.server_io, &.{.{ .readable = in.id }}, .none);
            var bytes: [8]u8 = undefined;
            try expect.equal(Stream.Taken{ .reset = 77 }, try in.take(ends.server_io, &bytes));
            try expect.failure(error.Reset, in.read(ends.server_io, &bytes));
            try expect.equal(Stream.Fate{ .sending = .none, .receiving = .{ .reset = 77 } }, in.fate(ends.server_io));
        }
    }.body);
}

test "whoever waits on a stream that its own end gives up is told" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{ .streams = .{ .window = 1000, .max_window = 1000 } });
            defer ends.deinit(io);
            const server_io = ends.server_io;
            const out = try ends.here.open(io, .{ .direction = .unidirectional });
            defer out.deinit(io);
            try expect.equal(@as(usize, 1), try out.tryWrite(io, "x"));
            const in = try ends.there.accept(server_io, .unidirectional);
            defer in.deinit(server_io);
            try expect.equal(@as(usize, 1), try readOne(server_io, in));
            var reading = try server_io.concurrent(readOne, .{ server_io, in });
            defer if (reading.cancel(server_io)) |count| std.log.debug("{d} bytes came", .{count}) else |err| std.log.debug("the read ended: {t}", .{err});
            try io.sleep(.fromMilliseconds(10), .awake);
            try in.stop(server_io, 5);
            try expect.failure(error.StreamEnded, reading.await(server_io));
            var bytes: [8]u8 = undefined;
            try expect.failure(error.StreamEnded, in.tryRead(server_io, &bytes));
            // The other end knows once it was told, a way later. Until then its stream takes what there is credit for.
            const rest: [1000]u8 = @splat(7);
            while (try out.tryWrite(io, &rest) > 0) {}
            _ = try ends.here.wait(io, &.{.{ .writable = out.id }}, within("1000ms"));
            try expect.failure(error.Stopped, out.tryWrite(io, "more"));
            try expect.equal(Stream.Fate{ .sending = .{ .stopped = 5 }, .receiving = .none }, out.fate(io));
            try expect.equal(Stream.Fate{ .sending = .none, .receiving = .given_up }, in.fate(server_io));
            // The same for a write that waits for credit, and for whoever waits until all has come.
            const other = try ends.here.open(io, .{ .direction = .unidirectional });
            defer other.deinit(io);
            var writing = try io.concurrent(Stream.write, .{ other, io, &(@as([3000]u8, @splat(7))) });
            defer writing.cancel(io) catch |err| std.log.debug("the write ended: {t}", .{err});
            var delivering = try io.concurrent(Stream.delivered, .{ other, io });
            defer delivering.cancel(io) catch |err| std.log.debug("the wait ended: {t}", .{err});
            try io.sleep(.fromMilliseconds(200), .awake);
            // The peer's answer to the stop says nothing new.
            try expect.equal(Stream.Fate{ .sending = .none, .receiving = .given_up }, in.fate(server_io));
            try other.reset(io, 6);
            try expect.failure(error.StreamEnded, writing.await(io));
            try expect.failure(error.StreamEnded, delivering.await(io));
        }
    }.body);
}

fn writeMore(io: Io, stream: Stream) Stream.WriteError!void {
    return stream.write(io, &(@as([3000]u8, @splat(7))));
}

test "whoever waits on a stream that another task lets go of is told that it ended, and so is every call after" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{ .streams = .{ .window = 1000, .max_window = 1000 } });
            defer ends.deinit(io);
            const stream = try ends.here.open(io, .{});
            var is_held = true;
            defer if (is_held) stream.deinit(io);
            var reading = try io.concurrent(readOne, .{ io, stream });
            defer if (reading.cancel(io)) |count| std.log.debug("{d} bytes came", .{count}) else |err| std.log.debug("the read ended: {t}", .{err});
            var writing = try io.concurrent(writeMore, .{ io, stream });
            defer writing.cancel(io) catch |err| std.log.debug("the write ended: {t}", .{err});
            var delivering = try io.concurrent(Stream.delivered, .{ stream, io });
            defer delivering.cancel(io) catch |err| std.log.debug("the wait ended: {t}", .{err});
            const seen = stream.fate(io);
            const wanted = [_]Connection.Wanted{ .datagrams, .{ .readable = stream.id } };
            var waiting = try io.concurrent(waitFor, .{ io, ends.here, &wanted });
            defer if (waiting.cancel(io)) |place| std.log.debug("{d} came", .{place}) else |err| std.log.debug("the wait ended: {t}", .{err});
            try io.sleep(.fromMilliseconds(10), .awake);
            stream.deinit(io);
            is_held = false;
            try expect.failure(error.StreamEnded, reading.await(io));
            try expect.failure(error.StreamEnded, writing.await(io));
            try expect.failure(error.StreamEnded, delivering.await(io));
            try expect.equal(@as(usize, 1), try waiting.await(io));
            // One of them may still have had a call to make.
            var bytes: [8]u8 = undefined;
            try expect.failure(error.StreamEnded, stream.tryRead(io, &bytes));
            try expect.failure(error.StreamEnded, stream.take(io, &bytes));
            try stream.release(io, 4);
            try expect.failure(error.StreamEnded, stream.tryWrite(io, "more"));
            try expect.equal(@as(usize, 0), try stream.credit(io));
            try expect.failure(error.StreamEnded, stream.finish(io));
            try expect.failure(error.StreamEnded, stream.reset(io, 1));
            try stream.stop(io, 1);
            try stream.prioritize(io, .high, true);
            try expect.equal(Stream.Fate.gone, stream.fate(io));
            const changed: Connection.Wanted = stream.changedSince(seen);
            for ([_]Connection.Wanted{ .{ .readable = stream.id }, .{ .writable = stream.id }, changed }) |one| {
                try expect.equal(@as(usize, 0), try ends.here.wait(io, &.{one}, .none));
            }
            // The connection goes on.
            const next = try ends.here.open(io, .{ .direction = .unidirectional });
            defer next.deinit(io);
            try next.write(io, "on");
            const in = try ends.there.accept(ends.server_io, .unidirectional);
            defer in.deinit(ends.server_io);
            try expect.equal(@as(usize, 2), try in.read(ends.server_io, &bytes));
        }
    }.body);
}

test "what is let go of with a code is given up with that code, and what was finished still comes" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{});
            defer {
                ends.there.deinit(ends.server_io);
                ends.server.deinit(ends.server_io);
            }
            var is_there = true;
            defer if (is_there) ends.here.deinit(io);
            const server_io = ends.server_io;
            const whole = try ends.here.open(io, .{ .direction = .unidirectional });
            try whole.write(io, "whole");
            try whole.finish(io);
            whole.deinitWith(io, 3);
            const cut = try ends.here.open(io, .{});
            try cut.write(io, "cut");
            cut.deinitWith(io, 4);
            var bytes: [8]u8 = undefined;
            const first = try ends.there.accept(server_io, .unidirectional);
            defer first.deinit(server_io);
            try expect.equal(@as(usize, 5), try first.read(server_io, &bytes));
            try expect.equal(@as(usize, 0), try first.read(server_io, &bytes));
            const second = try ends.there.accept(server_io, .bidirectional);
            defer second.deinit(server_io);
            try io.sleep(.fromMilliseconds(200), .awake);
            try expect.equal(Stream.Fate{ .sending = .{ .stopped = 4 }, .receiving = .{ .reset = 4 } }, second.fate(server_io));
            ends.here.deinitWith(io, 5, "enough");
            is_there = false;
            _ = try ends.there.wait(server_io, &.{.closed}, within("1000ms"));
            try expect.equal(@as(u62, 5), ends.there.ending(server_io).?.peer.application);
        }
    }.body);
}

test "a program sees since when its peer is silent" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{});
            defer ends.deinit(io);
            try io.sleep(.fromMilliseconds(500), .awake);
            const before = ends.here.heardAt(io);
            try io.sleep(.fromMilliseconds(500), .awake);
            try expect.equal(before, ends.here.heardAt(io));
            try ends.there.sendDatagram(ends.server_io, "here", .{});
            try io.sleep(.fromMilliseconds(100), .awake);
            const silence = time.between(ends.here.heardAt(io), clock.now(io));
            try std.testing.expect(silence.compare(.literal("100ms")) == .lt);
        }
    }.body);
}

test "a stream is set by its id though nobody has accepted it, or it was let go of with data to go" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{ .streams = .{ .bidirectional = 2 } });
            defer ends.deinit(io);
            const server_io = ends.server_io;
            const out = try ends.here.open(io, .{});
            defer out.deinit(io);
            try expect.equal(.to_come, try ends.there.prioritize(server_io, out.id, .high, true));
            try expect.equal(.to_come, ends.there.which(server_io, out.id));
            try expect.equal(.there, ends.here.which(io, out.id));
            try out.write(io, "ask");
            try out.finish(io);
            _ = try ends.there.wait(server_io, &.{.{ .opened = .bidirectional }}, .none);
            try expect.equal(.there, try ends.there.prioritize(server_io, out.id, .high, true));
            const in = try ends.there.accept(server_io, .bidirectional);
            try in.write(server_io, &@as([50_000]u8, @splat(1)));
            try in.finish(server_io);
            in.deinit(server_io);
            try expect.equal(.there, try ends.there.prioritize(server_io, out.id, .low, false));
            const beyond: wire.StreamId = .init(.client, .bidirectional, 1000);
            try expect.equal(.not_allowed, try ends.there.prioritize(server_io, beyond, .high, true));
            try expect.equal(.not_allowed, ends.there.which(server_io, beyond));
            try expect.equal(.there, ends.there.which(server_io, out.id));
            var chunk: [4096]u8 = undefined;
            var got: usize = 0;
            while (true) {
                const count = try out.read(io, &chunk);
                if (count == 0) break;
                got += count;
            }
            try expect.equal(@as(usize, 50_000), got);
            try io.sleep(.fromMilliseconds(100), .awake);
            try expect.equal(.over, try ends.there.prioritize(server_io, out.id, .high, true));
            try expect.equal(.over, ends.there.which(server_io, out.id));
            ends.there.close(server_io, 0, "");
            try expect.failure(error.ConnectionClosed, ends.there.prioritize(server_io, out.id, .high, true));
        }
    }.body);
}

test "a wait for several things ends with whichever comes first, at its time, or with its task" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{});
            defer ends.deinit(io);
            const server_io = ends.server_io;
            const out = try ends.here.open(io, .{ .direction = .unidirectional });
            defer out.deinit(io);
            try out.write(io, "a");
            const in = try ends.there.accept(server_io, .unidirectional);
            defer in.deinit(server_io);
            var bytes: [8]u8 = undefined;
            try expect.equal(@as(usize, 1), try in.read(server_io, &bytes));
            const wanted = [_]Connection.Wanted{ .{ .readable = in.id }, .{ .opened = .bidirectional }, .datagrams };
            // Nothing comes.
            const from = Endpoint.now(server_io);
            try expect.failure(error.Timeout, ends.there.wait(server_io, &wanted, within("200ms")));
            const waited = from.saturatingDurationTo(Endpoint.now(server_io)).toSeconds(f64);
            try std.testing.expect(waited >= 0.2 and waited < 0.21);
            var waiting = try server_io.concurrent(waitFor, .{ server_io, ends.there, &wanted });
            try io.sleep(.fromMilliseconds(10), .awake);
            try expect.failure(error.Canceled, waiting.cancel(server_io));
            // Each of them comes first.
            try ends.here.sendDatagram(io, "b", .{});
            try expect.equal(@as(usize, 2), try ends.there.wait(server_io, &wanted, within("1000ms")));
            var datagrams: [2]Connection.Received = undefined;
            try expect.equal(@as(usize, 1), ends.there.takeDatagrams(server_io, &datagrams, &bytes).len);
            try out.write(io, "c");
            try expect.equal(@as(usize, 0), try ends.there.wait(server_io, &wanted, within("1000ms")));
            try expect.equal(Stream.Taken{ .data = 1 }, try in.tryRead(server_io, &bytes));
            try expect.equal(Stream.Taken.empty, try in.tryRead(server_io, &bytes));
            try std.testing.expect(try ends.there.tryAccept(server_io, .bidirectional) == null);
            const both = try ends.here.open(io, .{});
            defer both.deinit(io);
            try both.write(io, "d");
            try expect.equal(@as(usize, 1), try ends.there.wait(server_io, &wanted, within("1000ms")));
            const accepted = (try ends.there.tryAccept(server_io, .bidirectional)).?;
            defer accepted.deinit(server_io);
            // What came before the end goes before it.
            try out.write(io, "e");
            try io.sleep(.fromMilliseconds(100), .awake);
            ends.here.close(io, 3, "enough");
            _ = try ends.there.wait(server_io, &.{.closed}, within("1000ms"));
            try expect.equal(@as(usize, 0), try ends.there.wait(server_io, &wanted, within("1000ms")));
            try expect.equal(Stream.Taken{ .data = 1 }, try in.take(server_io, &bytes));
            try in.release(server_io, 1);
            try expect.failure(error.ConnectionClosed, in.take(server_io, &bytes));
            try expect.failure(error.ConnectionClosed, ends.there.wait(server_io, &wanted, .none));
        }
    }.body);
}

test "a stream says how it stands each way, and as it stood once the connection is over" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{});
            defer ends.deinit(io);
            const server_io = ends.server_io;
            const here = try ends.here.open(io, .{});
            defer here.deinit(io);
            try expect.equal(Stream.Fate{ .sending = .open, .receiving = .open }, here.fate(io));
            try here.write(io, "ask");
            try here.finish(io);
            try expect.equal(Stream.Fate{ .sending = .ended, .receiving = .open }, here.fate(io));
            const there = try ends.there.accept(server_io, .bidirectional);
            defer there.deinit(server_io);
            try here.delivered(io);
            try expect.equal(Stream.Fate{ .sending = .delivered, .receiving = .open }, here.fate(io));
            // Nobody has read it.
            try expect.equal(Stream.Fate{ .sending = .open, .receiving = .whole }, there.fate(server_io));
            try there.write(server_io, "answer");
            try there.reset(server_io, 7);
            try expect.equal(Stream.Fate{ .sending = .given_up, .receiving = .whole }, there.fate(server_io));
            try io.sleep(.fromMilliseconds(200), .awake);
            const last: Stream.Fate = .{ .sending = .delivered, .receiving = .{ .reset = 7 } };
            try expect.equal(last, here.fate(io));
            const other = try ends.here.open(io, .{ .direction = .unidirectional });
            defer other.deinit(io);
            try other.write(io, "one way");
            const in = try ends.there.accept(server_io, .unidirectional);
            defer in.deinit(server_io);
            try expect.failure(error.WrongDirection, in.delivered(server_io));
            ends.here.close(io, 0, "");
            try expect.equal(last, here.fate(io));
            try expect.equal(Stream.Fate{ .sending = .open, .receiving = .none }, other.fate(io));
            try ends.there.closed(server_io);
            try expect.equal(Stream.Fate{ .sending = .given_up, .receiving = .whole }, there.fate(server_io));
        }
    }.body);
}

/// Waits until `stream` stands otherwise than it did, again and again, as a task does that holds an answer back.
fn hearChanges(io: Io, connection: Connection, stream: Stream, fates: []Stream.Fate, many: *usize) Connection.WaitError!void {
    var seen = stream.fate(io);
    while (many.* < fates.len) {
        _ = try connection.wait(io, &.{stream.changedSince(seen)}, .none);
        seen = stream.fate(io);
        fates[many.*] = seen;
        many.* += 1;
    }
}

test "whoever waits for news of a stream hears once of each change and of no bytes, whoever makes it" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{});
            defer ends.deinit(io);
            const server_io = ends.server_io;
            const here = try ends.here.open(io, .{});
            defer here.deinit(io);
            try here.write(io, "ask");
            const there = try ends.there.accept(server_io, .bidirectional);
            defer there.deinit(server_io);
            var fates: [8]Stream.Fate = undefined;
            var many: usize = 0;
            var hearing = try server_io.concurrent(hearChanges, .{ server_io, ends.there, there, &fates, &many });
            defer hearing.cancel(server_io) catch |err| std.log.debug("the wait ended: {t}", .{err});
            for (0..10) |_| {
                try here.write(io, "more");
                try io.sleep(.fromMilliseconds(20), .awake);
            }
            try io.sleep(.fromMilliseconds(100), .awake);
            try expect.equal(@as(usize, 0), many);
            // The end, with nobody reading; and that the peer wants no answer, though part of it went.
            try here.finish(io);
            try io.sleep(.fromMilliseconds(100), .awake);
            try expect.equal(@as(usize, 1), many);
            try there.write(server_io, "answer");
            try io.sleep(.fromMilliseconds(100), .awake);
            try expect.equal(@as(usize, 1), many);
            try here.stop(io, 9);
            try io.sleep(.fromMilliseconds(100), .awake);
            try expect.equal(@as(usize, 2), many);
            const last: Stream.Fate = .{ .sending = .{ .stopped = 9 }, .receiving = .whole };
            try expect.equal(last, fates[1]);
            // It holds no longer: a loop round it waits.
            const again = [_]Connection.Wanted{there.changedSince(last)};
            try expect.failure(error.Timeout, ends.there.wait(server_io, &again, within("200ms")));
            try expect.equal(@as(usize, 2), many);
        }
    }.body);
}

test "a server that holds an answer back hears that its client gave the request up, and what became of the answer" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{});
            defer ends.deinit(io);
            const server_io = ends.server_io;
            const given_up = try ends.here.open(io, .{});
            defer given_up.deinit(io);
            try given_up.write(io, "ask");
            const first = try ends.there.accept(server_io, .bidirectional);
            defer first.deinit(server_io);
            var fates: [3]Stream.Fate = undefined;
            var many: usize = 0;
            var hearing = try server_io.concurrent(hearChanges, .{ server_io, ends.there, first, fates[0..1], &many });
            defer hearing.cancel(server_io) catch |err| std.log.debug("the wait ended: {t}", .{err});
            try io.sleep(.fromMilliseconds(10), .awake);
            try given_up.reset(io, 5);
            try hearing.await(server_io);
            try expect.equal(Stream.Fate{ .sending = .open, .receiving = .{ .reset = 5 } }, fates[0]);

            // Another task of the server's own ends its answer: that is told as well, and then that it arrived.
            const asked = try ends.here.open(io, .{});
            defer asked.deinit(io);
            try asked.write(io, "ask");
            const second = try ends.there.accept(server_io, .bidirectional);
            defer second.deinit(server_io);
            many = 0;
            var following = try server_io.concurrent(hearChanges, .{ server_io, ends.there, second, &fates, &many });
            defer following.cancel(server_io) catch |err| std.log.debug("the wait ended: {t}", .{err});
            try io.sleep(.fromMilliseconds(10), .awake);
            _ = try second.tryWriteParts(server_io, &.{"answer"}, .end);
            try io.sleep(.fromMilliseconds(1), .awake);
            try expect.equal(@as(usize, 1), many);
            try io.sleep(.fromMilliseconds(200), .awake);
            try second.stop(server_io, 6);
            try following.await(server_io);
            try expect.equal(Stream.Fate{ .sending = .ended, .receiving = .open }, fates[0]);
            try expect.equal(Stream.Fate{ .sending = .delivered, .receiving = .open }, fates[1]);
            try expect.equal(Stream.Fate{ .sending = .delivered, .receiving = .given_up }, fates[2]);
        }
    }.body);
}

test "a word of the program's own ends the waits that want one, and no other" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            // The count goes on from 0 after its last number.
            {
                var guard = connection.link.core.acquireUncancelable(io);
                defer guard.deinit(io);
                guard.value().word = std.math.maxInt(u32);
            }
            const seen = connection.word(io);
            const wanted = [_]Connection.Wanted{ .datagrams, .{ .said = seen } };
            const others = [_]Connection.Wanted{.datagrams};
            try expect.failure(error.Timeout, connection.wait(io, &wanted, within("50ms")));
            var canceled = try io.concurrent(waitFor, .{ io, connection, &wanted });
            try io.sleep(.fromMilliseconds(10), .awake);
            try expect.failure(error.Canceled, canceled.cancel(io));
            // Said while they wait.
            var waiting: [3]Io.Future(Connection.WaitError!usize) = undefined;
            for (&waiting) |*one| one.* = try io.concurrent(waitFor, .{ io, connection, &wanted });
            defer for (&waiting) |*one| if (one.cancel(io)) |place| std.log.debug("{d} came", .{place}) else |err| std.log.debug("a wait ended: {t}", .{err});
            var other = try io.concurrent(waitFor, .{ io, connection, &others });
            try io.sleep(.fromMilliseconds(10), .awake);
            connection.say(io);
            for (&waiting) |*one| try expect.equal(@as(usize, 1), try one.await(io));
            try expect.equal(@as(u32, 0), connection.word(io));
            try io.sleep(.fromMilliseconds(10), .awake);
            try expect.failure(error.Canceled, other.cancel(io));
            // Said before.
            try expect.equal(@as(usize, 1), try connection.wait(io, &wanted, .none));
            try expect.failure(error.Timeout, connection.wait(io, &.{.{ .said = connection.word(io) }}, within("50ms")));
            // And when it is over.
            connection.close(io, 0, "");
            connection.say(io);
            _ = try connection.wait(io, &.{.{ .said = 0 }}, .none);
            try expect.failure(error.ConnectionClosed, connection.wait(io, &.{.{ .said = 1 }}, .none));
        }
    }.body);
}

fn waitInTurn(io: Io, connection: Connection, wanted: []const Connection.Wanted, back: *usize) Connection.WaitError!usize {
    defer back.* += 1;
    return connection.wait(io, wanted, .none);
}

test "a word for one task wakes the one that waited longest, and another where that one leaves for something else" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            try connection.confirmed(io);
            const wanted = [_]Connection.Wanted{ .datagrams, .{ .said = connection.word(io) } };
            var back: usize = 0;
            var waiting: [5]Io.Future(Connection.WaitError!usize) = undefined;
            for (&waiting) |*one| {
                one.* = try io.concurrent(waitInTurn, .{ io, connection, &wanted, &back });
                try io.sleep(.fromMilliseconds(1), .awake);
            }
            defer for (&waiting) |*one| if (one.cancel(io)) |place| std.log.debug("{d} came", .{place}) else |err| std.log.debug("a wait ended: {t}", .{err});
            connection.sayOne(io);
            try io.sleep(.fromMilliseconds(10), .awake);
            try expect.equal(@as(usize, 1), back);
            try expect.equal(@as(usize, 1), try waiting[0].await(io));
            // Two words before anybody has run choose two.
            connection.sayOne(io);
            connection.sayOne(io);
            try io.sleep(.fromMilliseconds(10), .awake);
            try expect.equal(@as(usize, 3), back);
            try expect.equal(@as(usize, 1), try waiting[1].await(io));
            try expect.equal(@as(usize, 1), try waiting[2].await(io));
            // The fourth is chosen, and has something else to return with: the fifth is woken for the word.
            connection.sayOne(io);
            {
                var guard = connection.link.core.acquireUncancelable(io);
                defer guard.deinit(io);
                try std.testing.expect(guard.value().waiters.first.?.is_chosen);
                try guard.value().machine.?.state.datagrams.receive(gpa, Endpoint.now(io), "here");
            }
            try io.sleep(.fromMilliseconds(10), .awake);
            try expect.equal(@as(usize, 0), try waiting[3].await(io));
            try expect.equal(@as(usize, 5), back);
            _ = try waiting[4].await(io);
            // `say` still wakes everybody, those too that slept through a word for one.
            const seen = [_]Connection.Wanted{.{ .said = connection.word(io) }};
            var more: [3]Io.Future(Connection.WaitError!usize) = undefined;
            for (&more) |*one| one.* = try io.concurrent(waitInTurn, .{ io, connection, &seen, &back });
            defer for (&more) |*one| if (one.cancel(io)) |place| std.log.debug("{d} came", .{place}) else |err| std.log.debug("a wait ended: {t}", .{err});
            try io.sleep(.fromMilliseconds(10), .awake);
            connection.sayOne(io);
            try io.sleep(.fromMilliseconds(10), .awake);
            try expect.equal(@as(usize, 6), back);
            connection.say(io);
            try io.sleep(.fromMilliseconds(10), .awake);
            try expect.equal(@as(usize, 8), back);
        }
    }.body);
}

test "a program without tasks of its own hears when it may open a stream, and what became of a datagram" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{ .streams = .{ .unidirectional = 1 } });
            defer ends.deinit(io);
            const server_io = ends.server_io;
            try expect.equal(@as(u64, 1), ends.here.openable(io, .unidirectional));
            const first = (try ends.here.tryOpen(io, .{ .direction = .unidirectional })).?;
            {
                defer first.deinit(io);
                try expect.equal(@as(u64, 0), ends.here.openable(io, .unidirectional));
                try std.testing.expect(try ends.here.tryOpen(io, .{ .direction = .unidirectional }) == null);
                try first.write(io, "the first");
                try first.finish(io);
            }
            const wanted = [_]Connection.Wanted{ .{ .more_streams = .unidirectional }, .reports };
            try ends.here.sendDatagram(io, "how did it go?", .{ .report = 9 });
            try expect.equal(@as(usize, 1), try ends.here.wait(io, &wanted, within("1000ms")));
            var reports: [2]Connection.Report = undefined;
            const came = ends.here.takeReports(io, &reports);
            try expect.equal(@as(usize, 1), came.len);
            try expect.equal(@as(u64, 9), came[0].number);
            {
                const in = try ends.there.accept(server_io, .unidirectional);
                defer in.deinit(server_io);
                var bytes: [16]u8 = undefined;
                try expect.equal(@as(usize, 9), try in.read(server_io, &bytes));
                try expect.equal(@as(usize, 0), try in.read(server_io, &bytes));
            }
            try expect.equal(@as(usize, 0), try ends.here.wait(io, &wanted, within("1000ms")));
            (try ends.here.tryOpen(io, .{ .direction = .unidirectional })).?.deinit(io);
        }
    }.body);
}

test "a program learns without a report that a datagram pushed another out, and how many it did not take in time" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{ .datagrams = .{ .incoming = 2, .outgoing = 2 } });
            defer ends.deinit(io);
            const server_io = ends.server_io;
            for ("abc", 0..) |letter, i| {
                try ends.here.sendDatagramParts(io, &.{ "from here ", &.{letter} }, .{});
                try expect.equal(@as(u64, 0), ends.there.overflowed(server_io));
                if (i < 2) try io.sleep(.fromMilliseconds(100), .awake);
            }
            try io.sleep(.fromMilliseconds(100), .awake);
            try expect.equal(@as(u64, 1), ends.there.overflowed(server_io));
            for ("bc") |letter| {
                var buffer: [32]u8 = undefined;
                const got = try ends.there.receiveDatagram(server_io, &buffer);
                try expect.equalSlices(u8, "from here ", got.bytes[0 .. got.bytes.len - 1]);
                try expect.equal(letter, got.bytes[got.bytes.len - 1]);
            }
            // Queued and not sent: only `flush` or the endpoint's own task sends them.
            const before = ends.there.crowdedOut(server_io);
            for (0..2) |_| try ends.there.queueDatagram(server_io, "waits", .{});
            try expect.equal(before, ends.there.crowdedOut(server_io));
            try ends.there.queueDatagram(server_io, "pushes one out", .{});
            try expect.equal(before + 1, ends.there.crowdedOut(server_io));
            const most = ends.here.maxDatagram(io);
            const zeros: [2000]u8 = @splat(0);
            try expect.failure(error.TooLarge, ends.here.sendDatagramParts(io, &.{ "x", zeros[0..most] }, .{}));
            try ends.here.sendDatagramParts(io, &.{ "x", zeros[1..most] }, .{});
        }
    }.body);
}

const window = 1000;

/// Writes so many bytes with the calls that do not wait.
fn writeAll(io: Io, connection: Connection, stream: Stream, size: usize) anyerror!void {
    const bytes: [window]u8 = @splat(7);
    var left = size;
    while (left > 0) {
        const taken = try stream.tryWrite(io, bytes[0..@min(left, bytes.len)]);
        left -= taken;
        if (taken == 0) _ = try connection.wait(io, &.{.{ .writable = stream.id }}, within("5000ms"));
    }
    try stream.finish(io);
}

test "credit comes back when it is given, and two streams that want the last of it both get on" {
    const narrow: options_of.Tuning = .{ .streams = .{ .window = window, .max_window = window, .connection_window = window, .max_connection_window = window } };
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, narrow);
            defer ends.deinit(io);
            const server_io = ends.server_io;
            const a = try ends.here.open(io, .{ .direction = .unidirectional });
            defer a.deinit(io);
            const b = try ends.here.open(io, .{ .direction = .unidirectional });
            defer b.deinit(io);
            const bytes: [window]u8 = @splat(7);
            // All there is, and no write was cut short.
            try expect.equal(@as(usize, 600), try a.tryWrite(io, bytes[0..600]));
            try expect.equal(@as(usize, 400), try b.tryWrite(io, bytes[0..400]));
            const wanted = [_]Connection.Wanted{ .{ .writable = a.id }, .{ .writable = b.id } };
            const ins = [_]Stream{ try ends.there.accept(server_io, .unidirectional), try ends.there.accept(server_io, .unidirectional) };
            defer for (ins) |in| in.deinit(server_io);
            var into: [window]u8 = undefined;
            try expect.equal(Stream.Taken{ .data = 600 }, try ins[0].take(server_io, &into));
            // Taken, and not given back.
            try expect.failure(error.Timeout, ends.here.wait(io, &wanted, within("500ms")));
            try ins[0].release(server_io, 600);
            _ = try ends.here.wait(io, &wanted, within("500ms"));
            try expect.equal(@as(usize, 600), try b.tryWrite(io, &bytes));
            try expect.equal(@as(usize, 0), try a.tryWrite(io, &bytes));
            var writing: [2]Io.Future(anyerror!void) = .{
                try io.concurrent(writeAll, .{ io, ends.here, a, 20_000 }),
                try io.concurrent(writeAll, .{ io, ends.here, b, 20_000 }),
            };
            defer for (&writing) |*one| one.cancel(io) catch |err| std.log.debug("a write ended: {t}", .{err});
            var got: usize = 0;
            var is_over: [2]bool = @splat(false);
            while (!is_over[0] or !is_over[1]) {
                for (ins, &is_over) |in, *is_done| {
                    if (is_done.*) continue;
                    switch (try in.tryRead(server_io, &into)) {
                        .data => |count| got += count,
                        .end => is_done.* = true,
                        .empty => {},
                        .reset => return error.WasReset,
                    }
                }
                try io.sleep(.fromMilliseconds(1), .awake);
            }
            for (&writing) |*one| try one.await(io);
            try expect.equal(@as(usize, 400 + 600 + 40_000), got);
        }
    }.body);
}

/// Takes so many bytes of a stream, and gives no credit for them.
fn takeAll(io: Io, connection: Connection, stream: Stream, size: usize) anyerror!void {
    var into: [8 * 1024]u8 = undefined;
    var left = size;
    while (left > 0) switch (try stream.take(io, into[0..@min(left, into.len)])) {
        .data => |count| left -= count,
        .empty => _ = try connection.wait(io, &.{.{ .readable = stream.id }}, within("5000ms")),
        .end => return error.EndedEarly,
        .reset => return error.WasReset,
    };
}

test "one stream goes on while others hold three quarters of the connection's window" {
    const kept = 256 * 1024;
    const size = 2 * 1024 * 1024;
    const tuning: options_of.Tuning = .{ .streams = .{ .window = kept, .max_window = kept, .connection_window = 4 * kept, .max_connection_window = 4 * kept } };
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, tuning);
            defer ends.deinit(io);
            const server_io = ends.server_io;
            const bytes: [16 * 1024]u8 = @splat(7);
            var slow: [3]Stream = undefined;
            var many: usize = 0;
            defer for (slow[0..many]) |stream| stream.deinit(io);
            for (&slow) |*stream| {
                stream.* = try ends.here.open(io, .{ .direction = .unidirectional });
                many += 1;
                for (0..kept / bytes.len) |_| try expect.equal(bytes.len, try stream.tryWrite(io, &bytes));
            }
            const out = try ends.here.open(io, .{ .direction = .unidirectional });
            defer out.deinit(io);
            var writing = try io.concurrent(writeAll, .{ io, ends.here, out, size });
            defer writing.cancel(io) catch |err| std.log.debug("the write ended: {t}", .{err});
            var ins: [4]Stream = undefined;
            var came: usize = 0;
            defer for (ins[0..came]) |in| in.deinit(server_io);
            for (&ins) |*in| {
                in.* = try ends.there.accept(server_io, .unidirectional);
                came += 1;
            }
            // In pieces of less than a packet, each given back at once.
            const piece = 1000;
            var left: usize = size;
            while (left > 0) {
                const count = @min(piece, left);
                try takeAll(server_io, ends.there, ins[3], count);
                try ins[3].release(server_io, count);
                left -= count;
            }
            try writing.await(io);
            // What the others hold is still theirs.
            for (ins[0..3]) |in| try takeAll(server_io, ends.there, in, kept);
        }
    }.body);
}

test "a message is given back when it is whole, and the next one comes though it does not fit beside it" {
    const messages = [_]usize{ 100 * 1024, 200 * 1024 };
    const rounds = 5;
    const wide = 256 * 1024;
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{ .streams = .{ .window = wide, .max_window = wide } });
            defer ends.deinit(io);
            const server_io = ends.server_io;
            const out = try ends.here.open(io, .{ .direction = .unidirectional });
            defer out.deinit(io);
            var writing = try io.concurrent(writeAll, .{ io, ends.here, out, rounds * (messages[0] + messages[1]) });
            defer writing.cancel(io) catch |err| std.log.debug("the write ended: {t}", .{err});
            const in = try ends.there.accept(server_io, .unidirectional);
            defer in.deinit(server_io);
            for (0..rounds) |_| for (messages) |size| {
                try takeAll(server_io, ends.there, in, size);
                try in.release(server_io, size);
            };
            try writing.await(io);
        }
    }.body);
}

test "of many streams those with something to read are named, each once until it was read empty" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{});
            defer ends.deinit(io);
            const server_io = ends.server_io;
            const any = [_]Connection.Wanted{.any_readable};
            var outs: [4]Stream = undefined;
            var opened: usize = 0;
            defer for (outs[0..opened]) |out| out.deinit(io);
            for (&outs) |*out| {
                out.* = try ends.here.open(io, .{ .direction = .unidirectional });
                opened += 1;
                try out.write(io, "a");
            }
            // None is named before the program has it.
            try expect.failure(error.Timeout, ends.there.wait(server_io, &any, within("200ms")));
            try std.testing.expect(ends.there.nextReadable(server_io) == null);
            var waiting = try server_io.concurrent(waitFor, .{ server_io, ends.there, &any });
            defer if (waiting.cancel(server_io)) |place| std.log.debug("{d} came", .{place}) else |err| std.log.debug("the wait ended: {t}", .{err});
            try io.sleep(.fromMilliseconds(10), .awake);
            var ins: [4]Stream = undefined;
            var accepted: usize = 0;
            defer for (ins[0..accepted]) |in| in.deinit(server_io);
            for (&ins) |*in| {
                in.* = try ends.there.accept(server_io, .unidirectional);
                accepted += 1;
            }
            // Another task that waits for any hears of it.
            try expect.equal(@as(usize, 0), try waiting.await(server_io));
            for (ins) |in| try expect.equal(in.id, ends.there.nextReadable(server_io).?.id);
            try std.testing.expect(ends.there.nextReadable(server_io) == null);
            // The first is read, and the others' bytes are left where they are.
            var bytes: [8]u8 = undefined;
            try expect.equal(Stream.Taken{ .data = 1 }, try ins[0].tryRead(server_io, &bytes));
            for (outs[0..2]) |out| try out.write(io, "b");
            try expect.equal(@as(usize, 0), try ends.there.wait(server_io, &any, within("1000ms")));
            try io.sleep(.fromMilliseconds(100), .awake);
            try expect.equal(ins[0].id, ends.there.nextReadable(server_io).?.id);
            try std.testing.expect(ends.there.nextReadable(server_io) == null);
            try expect.failure(error.Timeout, ends.there.wait(server_io, &any, within("50ms")));
            // Of a reset the program hears in any case.
            try outs[1].reset(io, 7);
            try expect.equal(@as(usize, 0), try ends.there.wait(server_io, &any, within("1000ms")));
            try expect.equal(ins[1].id, ends.there.nextReadable(server_io).?.id);
            try expect.equal(Stream.Taken{ .reset = 7 }, try ins[1].tryRead(server_io, &bytes));
            // The end is there with the last bytes, and is named after them.
            try outs[2].finish(io);
            try io.sleep(.fromMilliseconds(100), .awake);
            try std.testing.expect(ends.there.nextReadable(server_io) == null);
            try expect.equal(Stream.Taken{ .data = 1 }, try ins[2].tryRead(server_io, &bytes));
            try expect.equal(ins[2].id, ends.there.nextReadable(server_io).?.id);
            try expect.equal(Stream.Taken.end, try ins[2].tryRead(server_io, &bytes));
            // One this end gives up is not.
            try ins[3].stop(server_io, 5);
            try std.testing.expect(ends.there.nextReadable(server_io) == null);
        }
    }.body);
}

/// Two tasks wait, one to write and one to open a stream, when the connection is ended.
fn expectTold(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder, how: enum { close, finish }) anyerror!void {
    var ends: Ends = undefined;
    try ends.init(io, world, endpoint, forwarder, .{ .streams = .{ .unidirectional = 2, .window = window, .max_window = window } });
    defer ends.deinit(io);
    const out = try ends.here.open(io, .{ .direction = .unidirectional });
    defer out.deinit(io);
    const last = try ends.here.open(io, .{ .direction = .unidirectional });
    defer last.deinit(io);
    // The peer hears nothing more, so what is finished here stays under way.
    forwarder.turn(world.middle.io(), .{ .is_dark = true });
    try expect.equal(@as(usize, window), try out.tryWrite(io, &@as([window]u8, @splat(7))));
    try last.write(io, "the last");
    try last.finish(io);
    const wanted = [_][1]Connection.Wanted{ .{.{ .writable = out.id }}, .{.{ .more_streams = .unidirectional }} };
    var waiting: [2]Io.Future(Connection.WaitError!usize) = .{
        try io.concurrent(waitFor, .{ io, ends.here, &wanted[0] }),
        try io.concurrent(waitFor, .{ io, ends.here, &wanted[1] }),
    };
    defer for (&waiting) |*one| if (one.cancel(io)) |place| std.log.debug("{d} came", .{place}) else |err| std.log.debug("a wait ended: {t}", .{err});
    try io.sleep(.fromMilliseconds(50), .awake);
    if (how == .close) {
        ends.here.close(io, 0, "");
        for (&waiting) |*one| try expect.failure(error.ConnectionClosed, one.await(io));
        return std.testing.expect(ends.here.ending(io) != null);
    }
    var finishing = try io.concurrent(Connection.finish, .{ ends.here, io, 0, "", .literal("500ms") });
    defer finishing.cancel(io) catch |err| std.log.debug("the end was not waited for: {t}", .{err});
    // They are to ask, and are told while the connection still runs.
    for (&waiting) |*one| try expect.equal(@as(usize, 0), try one.await(io));
    try expect.failure(error.ConnectionClosed, out.tryWrite(io, "more"));
    try expect.failure(error.ConnectionClosed, ends.here.tryOpen(io, .{ .direction = .unidirectional }));
    try std.testing.expect(ends.here.ending(io) == null);
    try finishing.await(io);
    try std.testing.expect(ends.here.ending(io) != null);
}

test "whoever waits to write or to open is told when the connection closes, and when it begins nothing more" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            return expectTold(io, world, endpoint, forwarder, .close);
        }
    }.body);
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            return expectTold(io, world, endpoint, forwarder, .finish);
        }
    }.body);
}

test "of two that wait to open a stream one has the next the peer allows, and the other the one after" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{ .streams = .{ .unidirectional = 1 } });
            defer ends.deinit(io);
            var sent: usize = 0;
            try openAndSend(io, ends.here, &sent);
            var sending: [2]Io.Future(anyerror!void) = undefined;
            for (&sending) |*one| one.* = try io.concurrent(openAndSend, .{ io, ends.here, &sent });
            defer for (&sending) |*one| one.cancel(io) catch |err| std.log.debug("a stream was not opened: {t}", .{err});
            for (1..4) |many| {
                try io.sleep(.fromMilliseconds(200), .awake);
                try expect.equal(many, sent);
                const in = try ends.there.accept(ends.server_io, .unidirectional);
                defer in.deinit(ends.server_io);
                try expect.equal(@as(usize, 1), try readOne(ends.server_io, in));
                try expect.equal(@as(usize, 0), try readOne(ends.server_io, in));
            }
            for (&sending) |*one| try one.await(io);
        }
    }.body);
}

fn openAndSend(io: Io, connection: Connection, sent: *usize) anyerror!void {
    const out = try connection.open(io, .{ .direction = .unidirectional });
    defer out.deinit(io);
    try out.write(io, "x");
    try out.finish(io);
    sent.* += 1;
}

/// How many bytes of all streams the server's end gave back, and how many came.
fn creditOf(ends: *Ends) [2]u62 {
    var guard = ends.there.link.core.acquireUncancelable(ends.server_io);
    defer guard.deinit(ends.server_io);
    const credit = &guard.value().machine.?.state.streams.inflow.credit;
    return .{ credit.released, credit.came };
}

/// A stream is given up, by the end that reads or the one that writes, while 400 of its 600 bytes are taken.
fn expectOnce(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder, how: enum { stop, reset }) anyerror!void {
    var ends: Ends = undefined;
    try ends.init(io, world, endpoint, forwarder, .{});
    defer ends.deinit(io);
    const server_io = ends.server_io;
    const out = try ends.here.open(io, .{ .direction = .unidirectional });
    defer out.deinit(io);
    try out.write(io, &@as([600]u8, @splat(7)));
    const in = try ends.there.accept(server_io, .unidirectional);
    defer in.deinit(server_io);
    try takeAll(server_io, ends.there, in, 400);
    try expect.equalSlices(u62, &.{ 0, 600 }, &creditOf(&ends));
    switch (how) {
        .stop => try in.stop(server_io, 5),
        .reset => try out.reset(io, 5),
    }
    try io.sleep(.fromMilliseconds(200), .awake);
    try expect.equalSlices(u62, &.{ 600, 600 }, &creditOf(&ends));
    try in.release(server_io, 400);
    try expect.equalSlices(u62, &.{ 600, 600 }, &creditOf(&ends));
}

test "what was written before a reset with a promise is read before its code, over a network that loses and damages packets" {
    for (1..5) |seed| try play(.{ .seed = seed, .weather = .{ .lost = 10, .damaged = 5 } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{ .streams = .{ .reset_at = true } });
            defer ends.deinit(io);
            const server_io = ends.server_io;
            var bytes: [20_000]u8 = undefined;
            for (&bytes, 0..) |*byte, i| byte.* = @truncate(i *% 31); // safe: any byte does
            {
                const out = try ends.here.open(io, .{ .direction = .unidirectional });
                // The promise holds though the program is done with the stream.
                defer out.deinit(io);
                try out.write(io, &bytes);
                try out.resetAt(io, 77, .written);
                try expect.failure(error.StreamEnded, out.write(io, "more"));
            }
            const in = try ends.there.accept(server_io, .unidirectional);
            defer in.deinit(server_io);
            var got: [bytes.len + 1]u8 = undefined;
            var many: usize = 0;
            while (true) {
                many += in.read(server_io, got[many..]) catch |err| switch (err) {
                    error.Reset => break,
                    else => |other| return other,
                };
            }
            try expect.equalSlices(u8, &bytes, got[0..many]);
            try expect.equal(Stream.Fate{ .sending = .none, .receiving = .{ .reset = 77 } }, in.fate(server_io));
        }
    }.body);
}

test "a reset with a promise the stream or the peer does not bear is refused by name, and the stream goes on" {
    for ([_]bool{ false, true }) |is_offered| {
        const body = struct {
            fn run(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder, tuning: options_of.Tuning) anyerror!void {
                var ends: Ends = undefined;
                try ends.init(io, world, endpoint, forwarder, tuning);
                defer ends.deinit(io);
                const out = try ends.here.open(io, .{ .direction = .unidirectional });
                defer out.deinit(io);
                try out.write(io, "whole");
                const refusal: anyerror = if (tuning.streams.reset_at) error.SizeNotWritten else error.ResetAtUnsupported;
                try expect.failure(refusal, out.resetAt(io, 77, .{ .bytes = 6 }));
                try expect.equal(Stream.Fate{ .sending = .open, .receiving = .none }, out.fate(io));
                try out.finish(io);
                const in = try ends.there.accept(ends.server_io, .unidirectional);
                defer in.deinit(ends.server_io);
                var got: [8]u8 = undefined;
                try expect.equal(@as(usize, 5), try in.read(ends.server_io, &got));
                try expect.equal(@as(usize, 0), try in.read(ends.server_io, &got));
            }

            fn offered(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
                return run(io, world, endpoint, forwarder, .{ .streams = .{ .reset_at = true } });
            }

            fn plain(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
                return run(io, world, endpoint, forwarder, .{});
            }
        };
        if (is_offered) try play(.{}, body.offered) else try play(.{}, body.plain);
    }
}

test "whoever waits for news of a stream hears of its reset once another has read what was promised" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{ .streams = .{ .reset_at = true } });
            defer ends.deinit(io);
            const server_io = ends.server_io;
            const out = try ends.here.open(io, .{ .direction = .unidirectional });
            defer out.deinit(io);
            try out.write(io, "header");
            try out.resetAt(io, 77, .written);
            const in = try ends.there.accept(server_io, .unidirectional);
            defer in.deinit(server_io);
            try io.sleep(.fromMilliseconds(200), .awake);
            const seen = in.fate(server_io);
            try expect.equal(Stream.Fate{ .sending = .none, .receiving = .open }, seen);
            const news = [_]Connection.Wanted{in.changedSince(seen)};
            try expect.failure(error.Timeout, ends.there.wait(server_io, &news, within("100ms")));
            var waiting = try server_io.concurrent(waitFor, .{ server_io, ends.there, &news });
            defer if (waiting.cancel(server_io)) |which| std.log.debug("{d} held", .{which}) else |err| std.log.debug("the wait ended: {t}", .{err});
            try io.sleep(.fromMilliseconds(10), .awake);
            var got: [8]u8 = undefined;
            try expect.equal(@as(usize, 6), try in.read(server_io, &got));
            try expect.equal(@as(usize, 0), try waiting.await(server_io));
            try expect.equal(Stream.Fate{ .sending = .none, .receiving = .{ .reset = 77 } }, in.fate(server_io));
        }
    }.body);
}

test "what was taken is given back once, though its stream is stopped or reset before the program does" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            return expectOnce(io, world, endpoint, forwarder, .stop);
        }
    }.body);
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            return expectOnce(io, world, endpoint, forwarder, .reset);
        }
    }.body);
}

test "a stream that is reset leaves its credit for what never went to another that waits for some" {
    // More than may be under way at first.
    const all = 40_000;
    const tuning: options_of.Tuning = .{ .streams = .{ .window = all, .max_window = all, .connection_window = all, .max_connection_window = all } };
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, tuning);
            defer ends.deinit(io);
            const a = try ends.here.open(io, .{ .direction = .unidirectional });
            defer a.deinit(io);
            const b = try ends.here.open(io, .{ .direction = .unidirectional });
            defer b.deinit(io);
            // Nothing is acknowledged, so a part of it stays here.
            forwarder.turn(world.middle.io(), .{ .is_dark = true });
            const bytes: [all]u8 = @splat(7);
            try expect.equal(@as(usize, all), try a.tryWrite(io, &bytes));
            try expect.equal(@as(usize, 0), try b.tryWrite(io, &bytes));
            const wanted = [_]Connection.Wanted{.{ .writable = b.id }};
            var waiting = try io.concurrent(waitFor, .{ io, ends.here, &wanted });
            defer if (waiting.cancel(io)) |place| std.log.debug("{d} came", .{place}) else |err| std.log.debug("the wait ended: {t}", .{err});
            try io.sleep(.fromMilliseconds(50), .awake);
            try a.reset(io, 7);
            try expect.equal(@as(usize, 0), try waiting.await(io));
            try std.testing.expect(try b.tryWrite(io, &bytes) > 0);
        }
    }.body);
}

test "what the peer lacks of a stream gets smaller while it arrives, though nobody reads it" {
    const all = 40_000;
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{});
            defer ends.deinit(io);
            const stream = try ends.here.open(io, .{ .direction = .unidirectional });
            defer stream.deinit(io);
            try expect.equal(@as(u64, 0), stream.held(io));
            const bytes: [all]u8 = @splat(7);
            forwarder.turn(world.middle.io(), .{ .is_dark = true });
            try expect.equal(@as(usize, all), try stream.tryWrite(io, &bytes));
            try io.sleep(.fromMilliseconds(100), .awake);
            try expect.equal(@as(u64, all), stream.held(io));
            forwarder.turn(world.middle.io(), .{});
            var last: u64 = all;
            var steps: usize = 0;
            for (0..10_000) |_| {
                try io.sleep(.fromMilliseconds(1), .awake);
                const now = stream.held(io);
                try std.testing.expect(now <= last);
                if (now < last) steps += 1;
                last = now;
                if (now == 0) break;
            }
            try expect.equal(@as(u64, 0), last);
            try std.testing.expect(steps > 1);
            // What is given up is lacked by nobody.
            forwarder.turn(world.middle.io(), .{ .is_dark = true });
            try expect.equal(@as(usize, 100), try stream.tryWrite(io, bytes[0..100]));
            try expect.equal(@as(u64, 100), stream.held(io));
            try stream.reset(io, 1);
            try expect.equal(@as(u64, 0), stream.held(io));
            forwarder.turn(world.middle.io(), .{});
        }
    }.body);
}

test "a connection is settled once the peer has all of the last stream, and not when it was let go of" {
    const all = 40_000;
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var ends: Ends = undefined;
            try ends.init(io, world, endpoint, forwarder, .{});
            defer ends.deinit(io);
            try expect.equal(@as(usize, 0), try waitFor(io, ends.here, &.{.settled}));
            // One that goes one way counts for nothing.
            const aside = try ends.here.open(io, .{ .direction = .unidirectional });
            defer aside.deinit(io);
            try expect.equal(true, ends.here.isSettled(io));

            const stream = try ends.here.open(io, .{});
            try expect.equal(false, ends.here.isSettled(io));
            const bytes: [all]u8 = @splat(7);
            try expect.equal(@as(usize, all), try stream.tryWrite(io, &bytes));
            try stream.finish(io);
            const there = try ends.there.accept(ends.server_io, .bidirectional);
            try there.finish(ends.server_io);
            try expect.equal(@as(usize, 0), try readOne(io, stream));
            try io.sleep(.fromMilliseconds(100), .awake);

            // The peer has both ends of it. It is this program's still.
            try expect.equal(false, ends.here.isSettled(io));
            stream.deinit(io);
            try expect.equal(true, ends.here.isSettled(io));
            try expect.equal(false, ends.there.isSettled(ends.server_io));
            there.deinit(ends.server_io);
            try expect.equal(true, ends.there.isSettled(ends.server_io));

            // Let go of first, while nothing arrives: then the wait ends as the last of it does.
            forwarder.turn(world.middle.io(), .{ .is_dark = true });
            const late = try ends.here.open(io, .{});
            try expect.equal(@as(usize, all), try late.tryWrite(io, &bytes));
            try late.finish(io);
            try late.stop(io, 0);
            late.deinit(io);
            try std.testing.expectError(error.Timeout, ends.here.wait(io, &.{.settled}, within("200ms")));
            try expect.equal(@as(u64, all), ends.here.held(io));
            forwarder.turn(world.middle.io(), .{});
            const arrived = try ends.there.accept(ends.server_io, .bidirectional);
            defer arrived.deinit(ends.server_io);
            try expect.equal(@as(usize, 0), try ends.here.wait(io, &.{.settled}, within("5s")));
            try expect.equal(@as(u64, 0), ends.here.held(io));
        }
    }.body);
}

test "asking a quiet connection what came takes no memory" {
    var counting: shakedown.alloc.Counting = .init(gpa);
    try play(.{ .gpa = counting.allocator() }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var connections: [8]Connection = undefined;
            var streams: [8]Stream = undefined;
            var many: usize = 0;
            defer for (connections[0..many], streams[0..many]) |connection, stream| {
                stream.deinit(io);
                connection.deinit(io);
            };
            for (&connections, &streams) |*connection, *stream| {
                connection.* = try endpoint.connect(io, &world.middle_address, world.connecting());
                errdefer connection.deinit(io);
                stream.* = try connection.open(io, .{});
                many += 1;
            }
            const count: *shakedown.alloc.Counting = @ptrCast(@alignCast(world.setup.gpa.ptr)); // the allocator was made of one
            const allocations = count.allocations;
            const remaps = count.remaps;
            var datagrams: [4]Connection.Received = undefined;
            var reports: [4]Connection.Report = undefined;
            var bytes: [1200]u8 = undefined;
            for (0..1000) |_| for (connections, streams) |connection, stream| {
                try expect.equal(@as(usize, 0), connection.takeDatagrams(io, &datagrams, &bytes).len);
                try expect.equal(@as(usize, 0), connection.takeReports(io, &reports).len);
                try std.testing.expect(try connection.tryAccept(io, .bidirectional) == null);
                try expect.equal(Stream.Taken.empty, try stream.tryRead(io, &bytes));
                try std.testing.expect(connection.ending(io) == null);
            };
            try expect.equal(allocations, count.allocations);
            try expect.equal(remaps, count.remaps);
        }
    }.body);
}

/// The program closes a connection, lets go of it and ends the endpoint. `pause`: how long after the close.
fn CloseAndLeave(comptime pause: ?Io.Duration) type {
    return struct {
        fn body(io: Io, world: *World, _: Endpoint, forwarder: *Forwarder) anyerror!void {
            const own: Endpoint = try .bind(gpa, io, &world.client_address, .{});
            var is_there = true;
            defer if (is_there) own.deinit(io);
            var ends: Ends = undefined;
            try ends.init(io, world, own, forwarder, .{});
            defer {
                ends.there.deinit(ends.server_io);
                ends.server.deinit(ends.server_io);
            }
            errdefer if (is_there) ends.here.deinit(io);
            try ends.here.confirmed(io);
            try io.sleep(.fromSeconds(1), .awake);
            var marker: [1]u8 = undefined;
            io.random(&marker);
            ends.here.close(io, 7, "that was all");
            if (pause) |span| try io.sleep(span, .awake);
            ends.here.deinit(io);
            own.deinit(io);
            is_there = false;
            _ = try ends.there.wait(ends.server_io, &.{.closed}, within("1000ms"));
            try expect.equal(@as(u62, 7), ends.there.ending(ends.server_io).?.peer.application);
            var words: [@import("../connection/Lifetime.zig").max_reason]u8 = undefined;
            try expect.equalSlices(u8, "that was all", ends.there.closeReason(ends.server_io, &words));
        }
    };
}

test "a peer hears that a connection was closed though its endpoint goes at once" {
    for (1..5) |seed| try play(.{ .seed = seed }, CloseAndLeave(null).body);
    for (1..5) |seed| try play(.{ .seed = seed }, CloseAndLeave(.zero).body);
    // The endpoint's task has the last datagram in its hands, and waits for a system that has no room for it.
    try play(.{ .faults = &.{
        .{ .at = .{ .nth = .{ .call = .random, .n = 1 } }, .fault = .{ .delay = .zero } },
        .{ .at = .{ .nth = .{ .call = .net_send, .n = 1, .after = 0 } }, .fault = .{ .fail = error.SystemResources } },
    } }, CloseAndLeave(.fromMicroseconds(500)).body);
}
