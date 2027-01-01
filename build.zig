const std = @import("std");

/// What a project that depends on jumpgate builds: the `jumpgate` module, which imports aegis, almanac and cloak.
/// The tests, checks and gate are `dev`'s.
pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const module = b.addModule("jumpgate", .{ .root_source_file = b.path("src/jumpgate.zig"), .target = target, .optimize = optimize });
    module.addImport("aegis", aegisModule(b, target, optimize));
    module.addImport("almanac", almanacModule(b, target, optimize));
    module.addImport("cloak", cloakModule(b, target, optimize));
}

fn aegisModule(p: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize) *std.Build.Module {
    return p.dependency("aegis", .{ .target = target, .optimize = optimize }).module("aegis");
}

/// The calendar, for the time at which a qlog file begins.
fn almanacModule(p: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize) *std.Build.Module {
    return p.dependency("almanac", .{ .target = target, .optimize = optimize }).module("almanac");
}

/// TLS and the packets' ciphers.
fn cloakModule(p: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize) *std.Build.Module {
    return p.dependency("cloak", .{ .target = target, .optimize = optimize }).module("cloak");
}

/// The tests' root, with shakedown from the development graph alone.
fn testModule(b: *std.Build, p: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = p.path("src/jumpgate.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "aegis", .module = aegisModule(p, target, optimize) },
            .{ .name = "almanac", .module = almanacModule(p, target, optimize) },
            .{ .name = "cloak", .module = cloakModule(p, target, optimize) },
            .{ .name = "shakedown", .module = b.dependency("shakedown", .{ .target = target, .optimize = optimize }).module("shakedown") },
        },
    });
}

/// jumpgate's development: its tests and checks under preflight's gate. Run through bay.
pub fn dev(b: *std.Build, tools: type) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const test_filter = b.option([]const u8, "test-filter", "Select tests by name");
    const package = b.dependency("jumpgate", .{ .target = target, .optimize = optimize });
    const p = package.builder;
    const filters = if (test_filter) |filter| &.{filter} else &.{};
    const tests = b.addTest(.{ .name = "jumpgate-tests", .filters = filters, .root_module = testModule(b, p, target, optimize) });
    const check = b.step("check", "Compile the tests without running them");
    const test_step = b.step("test", "Run the tests");
    test_step.dependOn(&b.addRunArtifact(tests).step);
    check.dependOn(&tests.step);
    // The README's examples and a small game, run as part of the tests.
    const examples = b.step("examples", "Build and run the examples");
    test_step.dependOn(examples);
    for ([_][]const u8{ "usage", "game" }) |name| {
        const example = b.addExecutable(.{
            .name = name,
            .root_module = b.createModule(.{
                .root_source_file = p.path(b.fmt("examples/{s}.zig", .{name})),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "cloak", .module = cloakModule(p, target, optimize) },
                    .{ .name = "jumpgate", .module = package.module("jumpgate") },
                },
            }),
        });
        examples.dependOn(&b.addRunArtifact(example).step);
        check.dependOn(&example.step);
    }
    b.getInstallStep().dependOn(&tests.step);
    // A project that depends on jumpgate by path, with aegis, almanac and cloak to fetch: the build a consumer gets.
    tools.preflight.addConsumerCheck(b, p, .{ .package = "jumpgate", .program = p.path("ci/consumer.zig") });
    // CI's nightly run fuzzes the properties and runs the tests under ThreadSanitizer.
    tools.preflight.addCi(b, p, .{
        .tests = test_step,
        .hardened = .{ .fuzz_step = "test", .tsan_step = "test" },
    });
}
