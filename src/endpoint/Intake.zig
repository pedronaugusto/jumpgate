//! The receiving end of a door: its memory, made once, and the task that reads the socket.
const std = @import("std");
const control = @import("control.zig");
const inlet = @import("inlet.zig");
const Batch = @import("Batch.zig");
const Door = @import("Door.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;

/// The most datagrams one call receives.
pub const max_batch = 64;

door: Door,
messages: []Io.net.IncomingMessage,
/// Room for what the system says of each. None where the socket was asked for nothing.
controls: []control.Incoming,
/// The datagrams of messages that are several. None where no message is.
pieces: []Io.net.IncomingMessage,
buffer: []u8,
/// What strangers are told.
answers: Batch,
task: Io.Group = .init,

const Intake = @This();

/// Room for `receive_batch` messages at once, and for none where the door is lent. The door is its own from here on, after
/// an error the caller's still.
pub fn create(gpa: Allocator, door: Door, receive_batch: u16) Allocator.Error!*Intake {
    const abilities = &door.asked.abilities;
    const is_lent = door.role == .lent;
    const batch: usize = if (is_lent) 0 else std.math.clamp(receive_batch, 1, max_batch);
    // One message may be as many datagrams as a call.
    const at_once: usize = if (abilities.is_joined and !is_lent) max_batch else batch;
    const intake = try gpa.create(Intake);
    errdefer gpa.destroy(intake);
    const messages = try gpa.alloc(Io.net.IncomingMessage, batch);
    errdefer gpa.free(messages);
    const controls = try gpa.alloc(control.Incoming, if (abilities.marks or abilities.is_joined) batch else 0);
    errdefer gpa.free(controls);
    // An `Io` that knows of no control data leaves them as they are.
    @memset(controls, @splat(0));
    const pieces = try gpa.alloc(Io.net.IncomingMessage, if (abilities.is_joined) at_once else 0);
    errdefer gpa.free(pieces);
    const buffer = try gpa.alloc(u8, batch * inlet.max_datagram);
    errdefer gpa.free(buffer);
    intake.* = .{
        .door = door,
        .messages = messages,
        .controls = controls,
        .pieces = pieces,
        .buffer = buffer,
        .answers = try .init(gpa, at_once, 1),
    };
    return intake;
}

/// Gives the memory back. The socket stays open, and no task runs.
pub fn free(intake: *Intake, gpa: Allocator) void {
    intake.answers.deinit(gpa);
    gpa.free(intake.messages);
    gpa.free(intake.controls);
    gpa.free(intake.pieces);
    gpa.free(intake.buffer);
    gpa.destroy(intake);
}

/// Stops the task, closes the socket, if that is not lent and still open, and gives the memory back. Nobody has a share in
/// the door any more.
pub fn close(intake: *Intake, io: Io, gpa: Allocator) void {
    intake.task.cancel(io);
    if (intake.door.role != .lent and intake.door.is_open) intake.door.socket.close(io);
    intake.free(gpa);
}
