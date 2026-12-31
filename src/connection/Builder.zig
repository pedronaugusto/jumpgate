//! A packet's payload while it is filled: frames are added as long as they fit, each with the record that says later
//! what was lost with it.
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const Sent = @import("Sent.zig");
const Record = Sent.Record;

/// Where the frames go.
space: []u8,
used: usize = 0,
records: aegis.bounded.Array(Record, Sent.max_records) = .init,
is_eliciting: bool = false,

const Builder = @This();

pub fn init(space: []u8) Builder {
    return .{ .space = space };
}

pub fn room(builder: *const Builder) usize {
    return builder.space.len - builder.used;
}

pub fn isEmpty(builder: *const Builder) bool {
    return builder.used == 0;
}

/// Adds a frame, and returns whether it fit. One that did not left nothing behind.
pub fn add(builder: *Builder, frame: wire.Frame, record: ?Record) bool {
    const len = frame.encodedLen();
    if (len > builder.room() or !builder.keep(record)) return false;
    var w: std.Io.Writer = .fixed(builder.space[builder.used..]);
    frame.write(&w) catch |err| switch (err) {
        error.WriteFailed => aegis.assert.never("the frame was measured"),
        else => aegis.assert.never("this end's own frames are within the RFC's bounds"),
    };
    builder.used += len;
    if (frame.kind().isAckEliciting()) builder.is_eliciting = true;
    // Whatever stood behind a frame that runs to the packet's end would be its data.
    const is_last = switch (frame) {
        .stream => |data| data.extent == .rest,
        .datagram => |message| message.extent == .rest,
        else => false,
    };
    if (is_last) builder.space = builder.space[0..builder.used];
    return true;
}

/// Adds an ACK with as many of its ranges as fit, and returns the largest number in it. Null where not even one did.
pub fn addAck(builder: *Builder, report: wire.ack.Report) ?wire.PacketNumber {
    const fitting = (report.fitting(builder.room()) catch aegis.assert.never("the ranges are kept in their order")) orelse return null;
    const largest = fitting.ranges[0].largest;
    if (!builder.keep(.{ .ack = largest })) return null;
    var w: std.Io.Writer = .fixed(builder.space[builder.used..]);
    fitting.write(&w) catch |err| switch (err) {
        error.WriteFailed => aegis.assert.never("the frame was cut to the room"),
        error.InvalidRanges => aegis.assert.never("the ranges are kept in their order"),
    };
    builder.used += w.end;
    return largest;
}

fn keep(builder: *Builder, record: ?Record) bool {
    const kept = record orelse return true;
    builder.records.append(kept) catch |err| switch (err) {
        error.Full => return false,
    };
    return true;
}
