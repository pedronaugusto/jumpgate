//! A list through its members, so that being in one takes no memory. A member is in a list or not, and says which.

/// A member's place in a list. Each list a type can be in is a field of its own.
pub fn Link(comptime T: type) type {
    return struct {
        previous: ?*T = null,
        next: ?*T = null,
        is_in: bool = false,
    };
}

/// A list of `T`, linked by its field `field`, a `Link(T)`. Members stay where they are while they are in it.
pub fn List(comptime T: type, comptime field: []const u8) type {
    return struct {
        first: ?*T = null,
        last: ?*T = null,

        const Self = @This();

        /// Puts a member at the end. One that is in the list stays where it is.
        pub fn append(list: *Self, member: *T) void {
            list.insertBefore(null, member);
        }

        /// Puts a member before another, or at the end for null. One that is in the list stays where it is.
        pub fn insertBefore(list: *Self, after: ?*T, member: *T) void {
            const link = &@field(member, field);
            if (link.is_in) return;
            const before = if (after) |there| @field(there, field).previous else list.last;
            link.* = .{ .previous = before, .next = after, .is_in = true };
            if (before) |there| @field(there, field).next = member else list.first = member;
            if (after) |there| @field(there, field).previous = member else list.last = member;
        }

        /// Takes a member out. One that is not in the list is left as it is.
        pub fn remove(list: *Self, member: *T) void {
            const link = &@field(member, field);
            if (!link.is_in) return;
            if (link.previous) |there| @field(there, field).next = link.next else list.first = link.next;
            if (link.next) |there| @field(there, field).previous = link.previous else list.last = link.previous;
            link.* = .{};
        }

        /// Takes the first member out.
        pub fn pop(list: *Self) ?*T {
            const member = list.first orelse return null;
            list.remove(member);
            return member;
        }

        /// The member after one.
        pub fn following(member: *const T) ?*T {
            return @field(member, field).next;
        }
    };
}
