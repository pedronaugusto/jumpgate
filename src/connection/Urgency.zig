//! How soon something goes, beside what else there is to send.

/// The scale of RFC 9218 §4.1, for streams and datagrams alike: 0 goes first, and 3 is what one has that says nothing.
pub const Urgency = enum(u3) {
    highest,
    higher,
    high,
    normal,
    low,
    lower,
    lowest,
    background,
};
