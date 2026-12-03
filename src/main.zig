const std = @import("std");
const toy_fex = @import("toy_fex");

fn parseLst(text: []const u8, mem: []u8) !void {
    var lines = std.mem.splitScalar(u8, text, '\n');

    while (lines.next()) |line| {
        const t = std.mem.trim(u8, line, " \t\r");
        if (t.len == 0 or t[0] == '#') {
            continue;
        }
        // std.debug.print("{s}\n", .{t});

        const colon = std.mem.indexOfScalar(u8, t, ':') orelse return error.BadLine;
        const addr = try std.fmt.parseInt(u8, t[0..colon], 10);
        var tokens = std.mem.tokenizeAny(u8, t[colon + 1 ..], " \t");
        var i: usize = 0;
        while (tokens.next()) |token| {
            if (token.len != 2) {
                break;
            }
            const b = std.fmt.parseInt(u8, token, 16) catch break;
            if (addr + i >= mem.len) {
                return error.OutOfBounds;
            }
            mem[addr + i] = b;
            i += 1;
        }
    }
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len < 2) {
        std.debug.print("usage: toy-fex lst_path\n", .{});
        std.process.exit(1);
    }
    const path = args[1];
    const text = try std.Io.Dir.cwd().readFileAlloc(init.io, path, init.gpa, .unlimited);
    defer init.gpa.free(text);

    const mem = try init.gpa.alloc(u8, 64 * 1024);
    defer init.gpa.free(mem);
    @memset(mem, 0);
    try parseLst(text, mem);

    var buf: [4096]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(init.io, &buf);
    var cpu = toy_fex.Cpu{
        .out = &stdout_writer.interface,
        .mem = mem,
    };
    _ = try cpu.run(1000);
    try stdout_writer.flush();
    std.process.exit(cpu.exit_code);
}
