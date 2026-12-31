//! Who the peer is, by certificates: what a program is told of it, and of a handshake that came to nothing.
const std = @import("std");
const cloak = @import("cloak");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const Pair = @import("../testing/Pair.zig");
const World = @import("../testing/World.zig");
const Forwarder = @import("../testing/Forwarder.zig");
const time = @import("../connection/time.zig");
const Handshaking = @import("../connection/Handshaking.zig");
const Endpoint = @import("Endpoint.zig");
const options_of = @import("options.zig");
const clock = @import("clock.zig");
const Io = std.Io;
const certificates = cloak.certificates;

const gpa = std.testing.allocator;
const protocols = [_][]const u8{"test"};
const public_name = "public.test";
const true_name = "true.test";
/// How long before now a certificate holds, and after.
const hour: time.Span = .literal("1h");
const year: time.Span = .literal("365d");
/// ech_required (RFC 9849 §5).
const ech_required: u8 = 121;

/// An authority, the certificate it gave a server for both names, and what a client checks it by.
const Site = struct {
    root_key: Pair.Key,
    leaf_key: Pair.Key,
    root: []u8,
    leaf: []u8,
    identity: cloak.Identity,
    credentials: [1]cloak.tls.Credential,
    trust: cloak.Trust,
    snapshot: cloak.Trust.Snapshot,
    /// The last verdict, lent to the handshake that asked.
    verdict: ?cloak.types.Verification = null,

    fn init(site: *Site, io: Io) !void {
        site.verdict = null;
        site.root_key = try .init(21);
        errdefer site.root_key.private.deinit();
        site.leaf_key = try .init(22);
        errdefer site.leaf_key.private.deinit();
        const before = clock.wall(io).subDuration(hour.toIoDuration());
        const after = clock.wall(io).addDuration(year.toIoDuration());
        site.root = try certificates.issue(gpa, io, &.{
            .serial = "\x01",
            .subject = .{ .attributes = &.{.{ .common_name = "the tests' authority" }} },
            .not_before = before,
            .not_after = after,
            .ca = .{},
            .key_usage = .{ .key_cert_sign = true },
        }, site.root_key.public(), .{ .key = site.root_key.private });
        errdefer gpa.free(site.root);
        site.leaf = try certificates.issue(gpa, io, &.{
            .serial = "\x02",
            .subject = .{ .attributes = &.{.{ .common_name = public_name }} },
            .not_before = before,
            .not_after = after,
            .names = &.{ .{ .dns = public_name }, .{ .dns = true_name } },
            .key_usage = .{ .digital_signature = true },
            .purposes = &.{.server_auth},
        }, site.leaf_key.public(), .{ .key = site.root_key.private, .certificate = site.root });
        errdefer gpa.free(site.leaf);
        site.identity = try .init(gpa, &.{site.leaf}, site.leaf_key.private, .{});
        errdefer site.identity.deinit();
        site.credentials = .{.{ .identity = site.identity }};
        site.trust = .init(gpa);
        errdefer site.trust.deinit();
        try site.trust.addDer(site.root, .{});
        site.snapshot = try site.trust.freeze();
    }

    fn deinit(site: *Site) void {
        if (site.verdict) |*verdict| verdict.deinit();
        site.snapshot.deinit();
        site.trust.deinit();
        site.identity.deinit();
        gpa.free(site.leaf);
        gpa.free(site.root);
        site.leaf_key.private.deinit();
        site.root_key.private.deinit();
    }

    fn connecting(site: *Site) options_of.Connect {
        return .{
            .tls = .{
                .identity = .{ .dns = true_name },
                .verify = .{ .full = .{
                    .trust_generation = site.snapshot.generation(),
                    .policy = .{ .revocation = .{ .mode = .off } },
                } },
                .alpn = &protocols,
                .keep_peer_leaf = true,
            },
            .handshake = .{ .answerer = .{ .context = site, .answer = judge } },
        };
    }

    /// The server asks for a certificate, and goes on without one.
    fn accepting(site: *Site) options_of.Accept {
        return .{ .tls = .{ .credentials = &site.credentials, .alpn = &protocols, .client_auth = .optional, .keep_peer_leaf = true } };
    }

    fn judge(context: ?*anyopaque, _: Io, asked: Handshaking.Request) ?Handshaking.Answer {
        const site: *Site = @ptrCast(@alignCast(context.?)); // `connecting` gave its own
        const chain = switch (asked.service) {
            .verify => |chain| chain,
            else => return null,
        };
        if (site.verdict) |*verdict| verdict.deinit();
        site.verdict = null;
        site.verdict = site.snapshot.judge(gpa, chain, .{ .fixed = chain.time }) catch |err| {
            return .{ .verification_failed = .of(err) };
        };
        return .{ .verified = &site.verdict.? };
    }
};

/// Says why a handshake failed that was to succeed.
fn explained(err: anyerror, who: []const u8, failure: *const options_of.Failure) anyerror {
    if (err != error.HandshakeFailed) return err;
    std.debug.print("{s}: {any}, alert {?d}, \"{s}\"\n", .{ who, failure.ending, failure.alert, failure.reason() });
    return err;
}

/// Takes one client, and keeps it until it leaves. `failure` is written where there is no connection.
fn keepOne(io: Io, server: Endpoint, made: options_of.Accept, failure: *options_of.Failure) anyerror!void {
    const incoming = try server.accept(io);
    var options = made;
    options.handshake.failure = failure;
    const connection = try incoming.accept(io, options);
    defer connection.deinit(io);
    try std.testing.expect(connection.certificateRequested(io));
    // The client had none to show.
    try std.testing.expect(connection.peerLeaf(io) == null);
    try connection.closed(io);
}

fn play(comptime body: anytype) !void {
    var world: World = undefined;
    try world.init(.{});
    defer world.deinit();
    try world.play(body);
}

test "a client knows its server's certificate, and that it was asked for one, until it is done with the connection" {
    try play(struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var site: Site = undefined;
            try site.init(io);
            defer site.deinit();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
            defer server.deinit(server_io);
            var at_server: options_of.Failure = .{};
            var serving = try server_io.concurrent(keepOne, .{ server_io, server, site.accepting(), &at_server });
            defer serving.cancel(server_io) catch |err| std.log.debug("the server's task ended: {t}", .{err});
            forwarder.lead(world.middle.io(), &at);
            var connecting = site.connecting();
            var failure: options_of.Failure = .{};
            connecting.handshake.failure = &failure;
            const connection = endpoint.connect(io, &world.middle_address, connecting) catch |err| return explained(err, "the client", &failure);
            defer connection.deinit(io);
            // Closed sooner, the end of its handshake would never go, and the server have no connection.
            try connection.confirmed(io);
            for ([_]bool{ false, true }) |is_over| {
                if (is_over) connection.close(io, 0, "enough");
                try expect.equalSlices(u8, site.leaf, connection.peerLeaf(io).?);
                try std.testing.expect(connection.certificateRequested(io));
                try std.testing.expect(connection.info(io).peer_authenticated);
                try expect.equalSlices(u8, "test", connection.info(io).alpn);
            }
            serving.await(server_io) catch |err| return explained(err, "the server", &at_server);
        }
    }.body);
}

/// The configuration of one key of a server's, and a list of it alone.
const Hidden = struct {
    pair: cloak.tls.ech.KeyPair,
    config_room: [128]u8,
    list_room: [140]u8,
    list: []u8,
    key: cloak.tls.ech.Key,

    fn init(hidden: *Hidden, seed: u8) !void {
        hidden.pair = cloak.tls.ech.keyPair(&@as([32]u8, @splat(seed)));
        errdefer hidden.pair.deinit();
        const config = try cloak.tls.ech.writeConfig(&hidden.config_room, .{ .id = seed, .public_key = hidden.pair.public, .public_name = public_name });
        hidden.list = try cloak.tls.ech.writeList(&hidden.list_room, &.{config});
        hidden.key = try .init(gpa, config, hidden.pair.secret.expose());
    }

    fn deinit(hidden: *Hidden) void {
        hidden.key.deinit();
        hidden.pair.deinit();
    }
};

test "a client whose Encrypted Client Hello is not taken is told what to try again with, and gets in with that" {
    try play(struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var site: Site = undefined;
            try site.init(io);
            defer site.deinit();
            var old: Hidden = undefined;
            try old.init(1);
            defer old.deinit();
            var new: Hidden = undefined;
            try new.init(2);
            defer new.deinit();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
            defer server.deinit(server_io);
            var accepting = site.accepting();
            const keys = [_]cloak.tls.ech.Key{new.key};
            accepting.tls.ech_keys = &keys;
            forwarder.lead(world.middle.io(), &at);
            var connecting = site.connecting();
            var failure: options_of.Failure = .{};
            connecting.handshake.failure = &failure;
            connecting.tls.ech = .{ .config_list = old.list };
            var at_server: options_of.Failure = .{};
            {
                var serving = try server_io.concurrent(keepOne, .{ server_io, server, accepting, &at_server });
                defer serving.cancel(server_io) catch |err| std.log.debug("the server's task ended: {t}", .{err});
                try expect.failure(error.HandshakeFailed, endpoint.connect(io, &world.middle_address, connecting));
            }
            defer failure.deinit(world.setup.gpa);
            const configs = failure.ech_retry.?;
            failure.ech_retry = null;
            defer world.setup.gpa.free(configs);
            try expect.equalSlices(u8, new.list, configs);
            try expect.equal(@as(?u8, ech_required), failure.alert);
            try std.testing.expect(failure.is_certificate_requested);
            connecting.tls.ech = .{ .config_list = configs };
            var serving = try server_io.concurrent(keepOne, .{ server_io, server, accepting, &at_server });
            defer serving.cancel(server_io) catch |err| std.log.debug("the server's task ended: {t}", .{err});
            {
                const connection = endpoint.connect(io, &world.middle_address, connecting) catch |err| return explained(err, "the client", &failure);
                defer connection.deinit(io);
                try std.testing.expect(connection.info(io).ech_accepted);
                try connection.confirmed(io);
            }
            serving.await(server_io) catch |err| return explained(err, "the server", &at_server);
        }
    }.body);
}

test "what is said of a failure is of the last attempt alone" {
    try play(struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var site: Site = undefined;
            try site.init(io);
            defer site.deinit();
            var hidden: [3]Hidden = undefined;
            var many: usize = 0;
            defer for (hidden[0..many]) |*one| one.deinit();
            for (&hidden, 1..) |*one, seed| {
                try one.init(@intCast(seed)); // safe: 3 at most
                many += 1;
            }
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
            defer server.deinit(server_io);
            var connecting = site.connecting();
            // A server that has changed its key each time.
            var failure: options_of.Failure = .{};
            defer failure.deinit(world.setup.gpa);
            connecting.handshake.failure = &failure;
            var lists: [2][]u8 = undefined;
            var came: usize = 0;
            defer for (lists[0..came]) |list| world.setup.gpa.free(list);
            for (0..2) |i| {
                var accepting = site.accepting();
                const keys = [_]cloak.tls.ech.Key{hidden[i + 1].key};
                accepting.tls.ech_keys = &keys;
                var at_server: options_of.Failure = .{};
                var serving = try server_io.concurrent(keepOne, .{ server_io, server, accepting, &at_server });
                defer serving.cancel(server_io) catch |err| std.log.debug("the server's task ended: {t}", .{err});
                connecting.tls.ech = .{ .config_list = if (i == 0) hidden[0].list else lists[0] };
                try expect.failure(error.HandshakeFailed, endpoint.connect(io, &at, connecting));
                try std.testing.expect(failure.ending != null);
                lists[i] = failure.ech_retry.?;
                came += 1;
                failure.ech_retry = null;
                try expect.equalSlices(u8, hidden[i + 1].list, lists[i]);
            }
            // Nobody takes the next one.
            connecting.handshake.timeout = .literal("1s");
            try expect.failure(error.HandshakeTimedOut, endpoint.connect(io, &at, connecting));
            try std.testing.expect(failure.ending == null and failure.alert == null and failure.ech_retry == null);
            try std.testing.expect(!failure.is_certificate_requested);
            try expect.equalSlices(u8, "", failure.reason());
        }
    }.body);
}
