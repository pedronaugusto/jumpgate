//! RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset-11): a stream that is given up, and of which the peer still gets
//! the beginning.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const wire = @import("../wire.zig");
const Connection = @import("Connection.zig");
const Fault = @import("Fault.zig");
const Pair = @import("../testing/Pair.zig");
const Streams = @import("Streams.zig");
const StreamId = wire.StreamId;

/// The client's first stream one way.
const first: StreamId = .init(.client, .unidirectional, 0);

/// `how`, with both ends taking such resets.
fn willing(how: Pair.Setup) Pair.Setup {
    var made = how;
    made.client.streams.reset_at = true;
    made.server.streams.reset_at = true;
    return made;
}

/// Opens the client's first stream and writes these bytes on it.
fn openWith(pair: *Pair, bytes: []const u8) !void {
    try expect.equal(first, try pair.client.open(.unidirectional));
    try expect.equal(bytes.len, try pair.client.write(first, bytes));
}

/// Reads a stream up to its reset, and expects these bytes and then this code.
fn expectReset(connection: *Connection, id: StreamId, bytes: []const u8, code: u62) !void {
    var got: [8192]u8 = undefined;
    var many: usize = 0;
    const given: u62 = while (true) switch (try connection.read(id, got[many..])) {
        .data => |count| many += count,
        .end => return error.Ended,
        .empty => return error.NotAllCame,
        .reset => |said| break said,
    };
    try expect.equalSlices(u8, bytes, got[0..many]);
    try expect.equal(code, given);
}

/// Checks that the credit of all that came went back, whether it was read or not.
fn expectReturned(streams: *const Streams, came: u62) !void {
    try expect.equal(came, streams.inflow.credit.came);
    try expect.equal(came, streams.inflow.credit.released);
}

test "what was promised is read, and then the code of the reset" {
    var pair: Pair = undefined;
    try pair.init(willing(.{}));
    defer pair.deinit();
    try pair.handshake();
    try openWith(&pair, "header");
    try pair.client.resetStreamAt(first, 7, .written);
    try expect.equal(Connection.Fate{ .sending = .given_up, .receiving = .none }, try pair.client.fate(first));
    try expect.equal(@as(u64, 6), try pair.client.held(first));
    try expect.failure(error.StreamEnded, pair.client.write(first, "more"));
    try expect.failure(error.StreamEnded, pair.client.finishStream(first));
    try pair.pass(.literal("200ms"));
    // The peer has all, and nothing is left here to say of it.
    try expect.equal(@as(u32, 0), pair.client.state.streams.by_id.count());
    try expect.equal(@as(usize, 0), pair.client.state.streams.unfinished);
    // Nobody hears of the reset before the beginning was read.
    try expect.equal(Connection.Fate{ .sending = .none, .receiving = .open }, try pair.server.fate(first));
    try std.testing.expect(pair.heard(.server, .reset) == null);
    try expectReset(&pair.server, first, "header", 7);
    try expect.equal(Connection.Fate{ .sending = .none, .receiving = .{ .reset = 7 } }, try pair.server.fate(first));
    try expect.equal(@as(u62, 7), pair.heard(.server, .reset).?.reset.code);
    try std.testing.expect(pair.server.next() == null);
    try expect.equal(@as(u32, 0), pair.server.state.streams.by_id.count());
    try expectReturned(&pair.server.state.streams, 6);
}

test "what was lost goes again below the reliable size, and not above it" {
    var pair: Pair = undefined;
    try pair.init(willing(.{}));
    defer pair.deinit();
    try pair.handshake();
    var bytes: [3000]u8 = undefined;
    for (&bytes, 0..) |*byte, i| byte.* = @truncate(i); // safe: any byte does
    try openWith(&pair, &bytes);
    try pair.pump();
    pair.loseAll();
    try pair.client.resetStreamAt(first, 7, .{ .bytes = 100 });
    try expect.equal(@as(u64, 100), try pair.client.held(first));
    while (pair.client.state.streams.by_id.count() > 0) try pair.step();
    const receiving = &pair.server.state.streams.by_id.get(first).?.receiving.?;
    try expect.equal(@as(u62, 100), receiving.assembler.ready());
    // The final size is how far it had gone.
    try expect.equal(@as(?u62, 3000), receiving.final_size);
    try expectReset(&pair.server, first, bytes[0..100], 7);
    try expectReturned(&pair.server.state.streams, 3000);
}

test "a promise is kept after the end was sent, and what never went is not" {
    for ([_]bool{ false, true }) |is_finished| {
        var pair: Pair = undefined;
        try pair.init(willing(.{}));
        defer pair.deinit();
        try pair.handshake();
        try openWith(&pair, "0123456789");
        if (is_finished) {
            try pair.client.finishStream(first);
            try pair.pump();
            pair.loseAll();
        }
        try pair.client.resetStreamAt(first, 7, .{ .bytes = 4 });
        try pair.pass(.literal("2s"));
        try expectReset(&pair.server, first, "0123", 7);
        // Bytes that never went give the connection's credit back.
        const size: u62 = if (is_finished) 10 else 4;
        try expect.equal(size, pair.client.state.streams.outflow.written);
        try expectReturned(&pair.server.state.streams, size);
        try expect.equal(@as(usize, 0), pair.client.state.streams.unfinished);
    }
}

test "the beginning and the code arrive over a network that loses, doubles and turns around packets" {
    var bytes: [8000]u8 = undefined;
    for (&bytes, 0..) |*byte, i| byte.* = @truncate(i *% 31); // safe: any byte does
    for (1..13) |chance| {
        errdefer std.debug.print("seed {d}\n", .{chance});
        var pair: Pair = undefined;
        try pair.init(willing(.{ .seed = chance, .weather = .{ .lost = 15, .doubled = 10, .jitter = .literal("15ms") } }));
        defer pair.deinit();
        try pair.handshake();
        try openWith(&pair, &bytes);
        // Some of it is on its way, or there, when it is given up.
        try pair.pass(.literal("10ms"));
        try pair.client.resetStreamAt(first, 9, .{ .bytes = 5000 });
        // Every other time less is promised after all.
        const is_lowered = chance % 2 == 0;
        if (is_lowered) {
            try pair.pass(.literal("10ms"));
            if (pair.client.state.streams.by_id.count() > 0) try pair.client.resetStreamAt(first, 9, .{ .bytes = 2000 });
        }
        while (pair.client.state.streams.by_id.count() > 0) try pair.step();
        try expect.equal(@as(usize, 0), pair.client.state.streams.unfinished);
        try expectReset(&pair.server, first, bytes[0..if (is_lowered) 2000 else 5000], 9);
        const inflow = &pair.server.state.streams.inflow;
        try expect.equal(inflow.credit.came, inflow.credit.released);
        try std.testing.expect(pair.server.state.lifetime.isAlive());
    }
}

test "a promise can be lowered and not raised, and the first code stays" {
    var pair: Pair = undefined;
    try pair.init(willing(.{}));
    defer pair.deinit();
    try pair.handshake();
    try openWith(&pair, "0123456789");
    // Nothing was reset by a promise of what was not written.
    try expect.failure(error.SizeNotWritten, pair.client.resetStreamAt(first, 7, .{ .bytes = 11 }));
    try expect.equal(Connection.Fate{ .sending = .open, .receiving = .none }, try pair.client.fate(first));
    try pair.client.resetStreamAt(first, 7, .{ .bytes = 8 });
    try expect.failure(error.SizeRaised, pair.client.resetStreamAt(first, 7, .{ .bytes = 9 }));
    // All that was written is now all that was promised.
    try pair.client.resetStreamAt(first, 7, .written);
    try expect.equal(@as(u64, 8), try pair.client.held(first));
    try pair.client.resetStreamAt(first, 3, .{ .bytes = 5 });
    try expect.equal(@as(u64, 5), try pair.client.held(first));
    try pair.pass(.literal("200ms"));
    try expectReset(&pair.server, first, "01234", 7);
}

test "a plain reset takes the promise back" {
    for ([_]bool{ false, true }) |is_plain| {
        var pair: Pair = undefined;
        try pair.init(willing(.{}));
        defer pair.deinit();
        try pair.handshake();
        try openWith(&pair, "0123456789");
        try pair.client.resetStreamAt(first, 7, .written);
        try pair.pump();
        pair.loseAll();
        // A promise of nothing is a plain reset.
        if (is_plain) try pair.client.resetStream(first, 3) else try pair.client.resetStreamAt(first, 3, .{ .bytes = 0 });
        try expect.equal(@as(u64, 0), try pair.client.held(first));
        try expect.equal(@as(usize, 0), pair.client.state.streams.unfinished);
        try expect.failure(error.StreamEnded, pair.client.resetStreamAt(first, 3, .written));
        try expect.failure(error.StreamEnded, pair.client.resetStream(first, 3));
        try pair.pass(.literal("2s"));
        try expectReset(&pair.server, first, "", 7);
        try expect.equal(@as(u32, 0), pair.client.state.streams.by_id.count());
        try expectReturned(&pair.server.state.streams, 10);
    }
}

test "a peer that stops a stream gets nothing more of it, whatever was promised" {
    var pair: Pair = undefined;
    try pair.init(willing(.{}));
    defer pair.deinit();
    try pair.handshake();
    try openWith(&pair, "0123456789");
    try pair.client.resetStreamAt(first, 7, .written);
    try pair.say(.server, &.{.{ .stop_sending = .{ .stream = first, .code = 5 } }});
    try expect.equal(@as(u64, 0), try pair.client.held(first));
    try expect.equal(Connection.Fate{ .sending = .{ .stopped = 5 }, .receiving = .none }, try pair.client.fate(first));
    try expect.equal(@as(u62, 5), pair.heard(.client, .stopped).?.stopped.code);
    try pair.pass(.literal("200ms"));
    try expectReset(&pair.server, first, "", 7);
    try expect.equal(@as(u32, 0), pair.client.state.streams.by_id.count());
}

test "where the peer did not offer it nothing is sent, and the stream is as it was" {
    var pair: Pair = undefined;
    var setup: Pair.Setup = .{};
    // What this end takes says nothing of the other.
    setup.client.streams.reset_at = true;
    try pair.init(setup);
    defer pair.deinit();
    try pair.handshake();
    try openWith(&pair, "all ");
    for ([_]Connection.Reliable{ .written, .{ .bytes = 1 }, .{ .bytes = 0 } }) |reliable| {
        try expect.failure(error.ResetAtUnsupported, pair.client.resetStreamAt(first, 7, reliable));
    }
    try expect.equal(Connection.Fate{ .sending = .open, .receiving = .none }, try pair.client.fate(first));
    try expect.equal(@as(usize, 5), try pair.client.write(first, "of it"));
    try pair.client.finishStream(first);
    try pair.pass(.literal("200ms"));
    var got: [16]u8 = undefined;
    try expect.equal(Streams.Copied{ .data = 9 }, try pair.server.read(first, &got));
    try expect.equalSlices(u8, "all of it", got[0..9]);
    try expect.equal(@as(Streams.Copied, .end), try pair.server.read(first, &got));
}

test "frames in any order, doubled and against each other leave the smallest promise" {
    var pair: Pair = undefined;
    try pair.init(willing(.{}));
    defer pair.deinit();
    try pair.handshake();
    var got: [16]u8 = undefined;
    // The reset overtakes the data, and its larger promise comes after the smaller.
    try pair.sayTwice(.client, &.{.{ .reset_stream_at = .{ .stream = first, .code = 1, .final_size = 10, .reliable_size = 4 } }});
    try pair.say(.client, &.{.{ .reset_stream_at = .{ .stream = first, .code = 1, .final_size = 10, .reliable_size = 6 } }});
    try expect.equal(@as(Streams.Copied, .empty), try pair.server.read(first, &got));
    try pair.say(.client, &.{.{ .stream = .{ .stream = first, .offset = 2, .data = "cdefgh" } }});
    try expect.equal(@as(Streams.Copied, .empty), try pair.server.read(first, &got));
    try pair.sayTwice(.client, &.{.{ .stream = .{ .stream = first, .data = "abcde" } }});
    try expectReset(&pair.server, first, "abcd", 1);
    // What comes late says nothing new.
    try pair.say(.client, &.{
        .{ .stream = .{ .stream = first, .offset = 4, .data = "efghij", .fin = true } },
        .{ .reset_stream_at = .{ .stream = first, .code = 1, .final_size = 10, .reliable_size = 2 } },
        .{ .reset_stream = .{ .stream = first, .code = 1, .final_size = 10 } },
    });
    try expectReset(&pair.server, first, "", 1);
    try expectReturned(&pair.server.state.streams, 10);
    try std.testing.expect(pair.server.state.lifetime.isAlive());
}

test "a later reset with a smaller promise throws away what came and was not read" {
    const at: wire.frame.ResetStreamAt = .{ .stream = first, .code = 1, .final_size = 10, .reliable_size = 6 };
    const Case = struct { later: wire.Frame, left: []const u8 };
    const cases = [_]Case{
        .{ .later = .{ .reset_stream_at = .{ .stream = first, .code = 1, .final_size = 10, .reliable_size = 3 } }, .left = "c" },
        // The reader is past this one already.
        .{ .later = .{ .reset_stream_at = .{ .stream = first, .code = 1, .final_size = 10, .reliable_size = 1 } }, .left = "" },
        .{ .later = .{ .reset_stream = .{ .stream = first, .code = 1, .final_size = 10 } }, .left = "" },
    };
    for (cases) |case| {
        var pair: Pair = undefined;
        try pair.init(willing(.{}));
        defer pair.deinit();
        try pair.handshake();
        try pair.say(.client, &.{ .{ .stream = .{ .stream = first, .data = "abcdefgh" } }, .{ .reset_stream_at = at } });
        var got: [2]u8 = undefined;
        // The reader gives no credit back yet.
        try expect.equal(Streams.Copied{ .data = 2 }, try pair.server.takeInto(first, &got));
        try expect.equal(@as(u62, 4), pair.server.state.streams.inflow.credit.released);
        try pair.say(.client, &.{case.later});
        try expectReset(&pair.server, first, case.left, 1);
        try pair.server.release(first, 2);
        try expectReturned(&pair.server.state.streams, 10);
    }
}

test "a stream the reader does not want ends with the reset, and its credit goes back" {
    var pair: Pair = undefined;
    try pair.init(willing(.{}));
    defer pair.deinit();
    try pair.handshake();
    try pair.say(.client, &.{.{ .stream = .{ .stream = first, .data = "abc" } }});
    try pair.server.stopStream(first, 5);
    try pair.say(.client, &.{.{ .reset_stream_at = .{ .stream = first, .code = 1, .final_size = 10, .reliable_size = 6 } }});
    try expectReturned(&pair.server.state.streams, 10);
    while (pair.server.next()) |event| try std.testing.expect(event != .reset);
    try expect.equal(@as(u32, 0), pair.server.state.streams.by_id.count());
}

/// Has a client send these frames' bytes to a server, and checks what the server makes of them.
fn expectRefused(takes: bool, frames: []const wire.Frame, fault: Fault.PeerError, code: wire.Code) !void {
    var pair: Pair = undefined;
    var setup: Pair.Setup = .{};
    setup.server.streams = .{ .window = 1000, .connection_window = 1500, .reset_at = takes };
    try pair.init(setup);
    defer pair.deinit();
    try pair.handshake();
    try pair.say(.client, frames);
    try pair.expectFault(.server, fault, code);
}

test "a reset that breaks a rule closes the connection with that rule's code" {
    const at: wire.frame.ResetStreamAt = .{ .stream = first, .code = 1, .final_size = 10, .reliable_size = 5 };
    const other_code: wire.frame.ResetStreamAt = .{ .stream = first, .code = 2, .final_size = 10, .reliable_size = 3 };
    const other_size: wire.frame.ResetStreamAt = .{ .stream = first, .code = 1, .final_size = 11, .reliable_size = 3 };
    try expectRefused(true, &.{ .{ .reset_stream_at = at }, .{ .reset_stream_at = other_code } }, error.ResetCodeChanged, .stream_state_error);
    try expectRefused(true, &.{
        .{ .reset_stream_at = at },
        .{ .reset_stream = .{ .stream = first, .code = 2, .final_size = 10 } },
    }, error.ResetCodeChanged, .stream_state_error);
    try expectRefused(true, &.{ .{ .reset_stream_at = at }, .{ .reset_stream_at = other_size } }, error.FinalSizeChanged, .final_size_error);
    try expectRefused(true, &.{
        .{ .stream = .{ .stream = first, .data = "abc", .fin = true } },
        .{ .reset_stream_at = at },
    }, error.FinalSizeChanged, .final_size_error);
    try expectRefused(true, &.{
        .{ .reset_stream_at = at },
        .{ .stream = .{ .stream = first, .offset = 10, .data = "a" } },
    }, error.FinalSizeChanged, .final_size_error);
    // The final size counts against the window, however little is promised.
    try expectRefused(true, &.{
        .{ .reset_stream_at = .{ .stream = first, .code = 1, .final_size = 1001, .reliable_size = 1 } },
    }, error.WindowExceeded, .flow_control_error);
    const ours: StreamId = .init(.server, .unidirectional, 0);
    try expectRefused(true, &.{
        .{ .reset_stream_at = .{ .stream = ours, .code = 1, .final_size = 1, .reliable_size = 1 } },
    }, error.WrongDirection, .stream_state_error);
    // An end that did not offer it does not know the frame.
    try expectRefused(false, &.{.{ .reset_stream_at = at }}, error.UnknownFrame, .frame_encoding_error);
}

test "a reset that promises more than the stream has closes the connection" {
    var pair: Pair = undefined;
    try pair.init(willing(.{}));
    defer pair.deinit();
    try pair.handshake();
    // The type, stream 2, code 1, final size 5, reliable size 6.
    try pair.forge(.client, .application, "\x24\x02\x01\x05\x06");
    try pair.expectFault(.server, error.ReliableSizeTooLarge, .frame_encoding_error);
}

test "a connection that finishes waits until the peer has what was promised" {
    var pair: Pair = undefined;
    try pair.init(willing(.{}));
    defer pair.deinit();
    try pair.handshake();
    try openWith(&pair, "header");
    try pair.client.resetStreamAt(first, 7, .written);
    try pair.pump();
    pair.loseAll();
    pair.client.finish(pair.now, 0, "", .literal("10s"));
    _ = try pair.wait(.server, .closed);
    try expectReset(&pair.server, first, "header", 7);
}
