//! Small byte buffers that are used again: each holds one thing, with what there is to say about it, and lies in a row
//! or is free. The one freed last is filled next, so a shelf that is used the same way over and over soon takes no
//! memory any more.
const std = @import("std");
const aegis = @import("aegis");
const Allocator = std.mem.Allocator;

pub fn Shelf(comptime About: type) type {
    return struct {
        slots: std.ArrayList(Slot) = .empty,
        free: ?u16 = null,

        const Self = @This();

        pub const Slot = struct {
            bytes: std.ArrayList(u8) = .empty,
            about: About,
            previous: ?u16 = null,
            next: ?u16 = null,
        };

        /// Slots one behind the other.
        pub const Row = struct { first: ?u16 = null, last: ?u16 = null, len: u16 = 0 };

        pub fn deinit(shelf: *Self, gpa: Allocator) void {
            for (shelf.slots.items) |*slot| slot.bytes.deinit(gpa);
            shelf.slots.deinit(gpa);
            shelf.* = undefined;
        }

        pub fn at(shelf: *const Self, index: u16) *Slot {
            return &shelf.slots.items[index];
        }

        /// Puts a copy of `parts`, one after another, on the shelf, in no row yet. Null where `most` slots are taken. Out of
        /// memory, nothing has changed.
        pub fn put(shelf: *Self, gpa: Allocator, most: u16, parts: []const []const u8, about: About) Allocator.Error!?u16 {
            if (shelf.free == null) {
                const made = shelf.slots.items.len;
                if (made >= most) return null;
                try shelf.slots.append(gpa, .{ .about = about });
                shelf.free = @intCast(made); // safe: below `most`
            }
            const index = shelf.free.?;
            const slot = shelf.at(index);
            try fill(slot, gpa, parts);
            shelf.free = slot.next;
            slot.about = about;
            slot.previous = null;
            slot.next = null;
            return index;
        }

        /// Copies `parts` over what a slot held. Out of memory, nothing has changed.
        pub fn fill(slot: *Slot, gpa: Allocator, parts: []const []const u8) Allocator.Error!void {
            try reserve(slot, gpa, parts);
            slot.bytes.clearRetainingCapacity();
            for (parts) |part| slot.bytes.appendSliceAssumeCapacity(part);
        }

        /// Makes a slot's buffer large enough for `parts`. What it holds stays.
        pub fn reserve(slot: *Slot, gpa: Allocator, parts: []const []const u8) Allocator.Error!void {
            var whole: usize = 0;
            for (parts) |part| whole +|= part.len;
            return slot.bytes.ensureTotalCapacity(gpa, whole);
        }

        /// Frees a slot that is in no row.
        pub fn give(shelf: *Self, index: u16) void {
            shelf.at(index).next = shelf.free;
            shelf.free = index;
        }

        pub fn append(shelf: *Self, row: *Row, index: u16) void {
            const slot = shelf.at(index);
            slot.previous = row.last;
            slot.next = null;
            if (row.last) |last| shelf.at(last).next = index else row.first = index;
            row.last = index;
            row.len += 1;
        }

        pub fn remove(shelf: *Self, row: *Row, index: u16) void {
            aegis.assert.debug(row.len > 0, "a slot is taken out of the row it is in");
            const slot = shelf.at(index);
            if (slot.previous) |previous| shelf.at(previous).next = slot.next else row.first = slot.next;
            if (slot.next) |next| shelf.at(next).previous = slot.previous else row.last = slot.previous;
            row.len -= 1;
        }
    };
}
