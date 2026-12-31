//! Rounds of packets in which something went wrong and nothing went right since. One round of losses is a full queue or a
//! moment without a network; several in a row, of one kind of packet alone, are the path's doing.
const Strikes = @This();

/// How many rounds in a row are enough.
const enough = 3;

count: u8 = 0,
/// The highest number of a packet that was lost in them.
last: u62 = 0,
/// A packet numbered so or later was sent after the last round was judged.
round_end: u62 = 0,

/// The packet `number` was lost, and `next` is the number to be sent next. Returns whether that is enough: then the count
/// begins anew.
pub fn add(strikes: *Strikes, number: u62, next: u62) bool {
    strikes.last = @max(strikes.last, number);
    if (strikes.count > 0 and number < strikes.round_end) return false;
    strikes.count += 1;
    strikes.round_end = next;
    if (strikes.count < enough) return false;
    strikes.* = .{};
    return true;
}

/// The packet `number`, of the kind that was lost, was acknowledged. One that went before the last loss says nothing of the
/// path as it is now.
pub fn clear(strikes: *Strikes, number: u62) void {
    if (number > strikes.last) strikes.* = .{};
}
