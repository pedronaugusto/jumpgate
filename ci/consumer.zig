//! What a project that depends on jumpgate and nothing else writes. Built by `zig build check-consumer` with no
//! packages to fetch beyond aegis, almanac and cloak, so jumpgate's build.zig works without any of its development's packages.
const std = @import("std");
const jumpgate = @import("jumpgate");

const wire = jumpgate.wire;

pub fn main() !void {
    var payload: [16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&payload);
    const ping: wire.Frame = .ping;
    try ping.write(&w);
    var frames: wire.Frames = .init(w.buffered(), .{ .in = .one_rtt, .receiver = .server });
    std.debug.assert((try frames.next()).? == .ping);
    std.debug.assert(try frames.next() == null);
    const parameters: wire.Parameters = .{ .initial_source_connection_id = .empty };
    var encoded: [wire.Parameters.max_encoded_len]u8 = undefined;
    w = .fixed(&encoded);
    try parameters.write(&w, .client);
    _ = try wire.Parameters.read(w.buffered(), .client);

    var client: jumpgate.connection.Connection = undefined;
    try client.init(std.heap.page_allocator, .epoch, .{
        .client = .{
            .tls = .{ .identity = .none, .verify = .{ .raw_key = .{ .pins = &.{@splat(0)} } }, .parameters = "", .alpn = &.{"consumer"} },
            // Fixed, as nothing is sent anywhere.
            .settings = .{ .seed = @splat(0), .wall = .zero },
            .address = .{ .ip4 = .loopback(4433) },
            .destination = try .init("anywhere"),
            .local_id = .empty,
        },
    });
    defer client.deinit();
    var buffer: [jumpgate.connection.Connection.max_datagram_size]u8 = undefined;
    std.debug.assert(client.send(.epoch, &buffer) != null);
}
