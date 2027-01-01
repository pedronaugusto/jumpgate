//! The records that wait between a connection and the task that writes them out, in memory of a fixed size. One side puts
//! whole records in, the other takes bytes out, and neither ever waits for the other.
const aegis = @import("aegis");

/// A place in the memory.
const Place = enum(usize) { first = 0, _ };

/// Private: what lies between the two places waits. Both go round.
memory: []u8,
/// Private: where the next record goes. Only the side that puts moves it.
head: aegis.Atomic(Place) = .init(.first),
/// Private: where the next byte is taken. Only the side that takes moves it.
tail: aegis.Atomic(Place) = .init(.first),

const Ring = @This();

/// `memory` is not empty and stays where it is as long as the ring.
pub fn init(memory: []u8) Ring {
    aegis.assert.invariant(memory.len > 0, "a ring has a byte at least");
    return .{ .memory = memory };
}

/// How many bytes can be put now. One place stays empty: a full ring would look like an empty one.
pub fn room(ring: *const Ring) usize {
    const head = @backingInt(ring.head.load(.monotonic));
    const tail = @backingInt(ring.tail.load(.acquire));
    const waiting = if (head >= tail) head - tail else ring.memory.len - tail + head;
    return ring.memory.len - 1 - waiting;
}

/// Puts `record` behind the others, whole. Where there is no room for that it is false, and nothing is put.
pub fn put(ring: *Ring, record: []const u8) bool {
    if (record.len > ring.room()) return false;
    const head = @backingInt(ring.head.load(.monotonic));
    const before_end = @min(record.len, ring.memory.len - head);
    @memcpy(ring.memory[head..][0..before_end], record[0..before_end]);
    @memcpy(ring.memory[0 .. record.len - before_end], record[before_end..]);
    ring.head.store(ring.after(head, record.len), .release);
    return true;
}

/// The bytes to take next, as far as they lie in one piece. They stay until `take` lets them go.
pub fn pending(ring: *const Ring) []const u8 {
    const tail = @backingInt(ring.tail.load(.monotonic));
    const head = @backingInt(ring.head.load(.acquire));
    return ring.memory[tail..if (head >= tail) head else ring.memory.len];
}

/// Lets go of the first `count` bytes of `pending`.
pub fn take(ring: *Ring, count: usize) void {
    aegis.assert.invariant(count <= ring.pending().len, "only what was there is taken");
    ring.tail.store(ring.after(@backingInt(ring.tail.load(.monotonic)), count), .release);
}

/// The place `count` bytes after `place`, at most one time round.
fn after(ring: *const Ring, place: usize, count: usize) Place {
    const before_end = ring.memory.len - place;
    return @fromBackingInt(if (count < before_end) place + count else count - before_end);
}
