//! toy-fex library root: CPU state, decoder, interpreter (later: IR + AArch64 emitter).
const std = @import("std");

pub const Reg = enum(u4) { rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15 };

pub const StepResult = enum { running, returned };
pub const StepError = error{ OutOfBounds, UnknownOpcode };

const Rex = struct {
    w: bool = false, // width
    r: bool = false, // reg
    x: bool = false, // index
    b: bool = false, // base

    fn decode(byte: u8) Rex {
        return .{
            .w = (byte & 0b1000) != 0,
            .r = (byte & 0b0100) != 0,
            .x = (byte & 0b0010) != 0,
            .b = (byte & 0b0001) != 0,
        };
    }
};

pub const Cpu = struct {
    regs: [16]u64 = @splat(0),
    rip: u64 = 0,
    mem: []u8,

    pub fn reg(self: *Cpu, r: Reg) *u64 {
        return &self.regs[@backingInt(r)];
    }

    pub fn step(self: *Cpu) StepError!StepResult {
        if (self.rip >= self.mem.len) {
            return error.OutOfBounds;
        }
        var rex: Rex = .{};
        var off: u64 = 0;
        const first = self.mem[self.rip];
        if (first >= 0x40 and first <= 0x4F) {
            rex = Rex.decode(first);
            off = 1;
        }

        if (self.rip + off >= self.mem.len) {
            return error.OutOfBounds;
        }
        const opcode = self.mem[self.rip + off];
        switch (opcode) {
            0xC3 => return .returned,
            0xB8...0xBF => {
                const index: u4 = @intCast((opcode - 0xB8) | (@as(u8, @intFromBool(rex.b)) << 3));
                const imm_at = self.rip + off + 1;
                if (rex.w) {
                    if (imm_at + 8 > self.mem.len) {
                        return error.OutOfBounds;
                    }
                    //    (`[0..8]` turns the slice into *[8]u8, which readInt needs)
                    const imm64 = std.mem.readInt(u64, self.mem[imm_at ..][0..8], .little);
                    self.reg(@fromBackingInt(index)).* = imm64;
                    self.rip = imm_at + 8;
                } else {
                    if (imm_at + 4 > self.mem.len) {
                        return error.OutOfBounds;
                    }
                    const imm32 = std.mem.readInt(u32, self.mem[imm_at ..][0..4], .little);
                    self.reg(@fromBackingInt(index)).* = imm32;
                    self.rip = imm_at + 4;
                }
                return .running;
            },
            else => return error.UnknownOpcode,
        }
    }
};

test "set and read a register" {
    var buf: [0]u8 = .{};
    var cpu: Cpu = .{ .mem = &buf };
    cpu.reg(.rdi).* = 1;
    try std.testing.expectEqual(@as(u64, 1), cpu.regs[7]);
}

test "ret returns .returned" {
    var buf = [_]u8{0xC3};
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectEqual(.returned, try cpu.step());
}

test "empty memory is out of bounds" {
    var buf = [_]u8{};
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectEqual(error.OutOfBounds, cpu.step());
}

test "unknown opcode" {
    var buf = [_]u8{0xFF};
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectEqual(error.UnknownOpcode, cpu.step());
}

test "mov set reg and advance rip" {
    var buf = [_]u8{ 0x48, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 1), cpu.regs[0]);
    try std.testing.expectEqual(@as(u64, 10), cpu.rip);
}

test "mov: byte order" {
    var buf = [_]u8{ 0x48, 0xBF, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11 };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 0x1122334455667788), cpu.regs[7]);
}

test "mov: REX.B selects r8" {
    var buf = [_]u8{ 0x49, 0xB8, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 5), cpu.regs[8]);
    try std.testing.expectEqual(@as(u64, 0), cpu.regs[0]); // rax wasn't written
    try std.testing.expectEqual(@as(u64, 10), cpu.rip);
}

test "mov: imm32, zero-extension" {
    var buf = [_]u8{ 0xB8, 0x04, 0x03, 0x02, 0x01 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.regs[0] = 0xFFFF_FFFF_FFFF_FFFF; // to prove zero-extension
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 0x0102_0304), cpu.regs[0]);
    try std.testing.expectEqual(@as(u64, 5), cpu.rip);
}

test "mov: lone prefix" {
    var buf = [_]u8{ 0x49 };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectError(error.OutOfBounds, cpu.step());
}

test "mov: truncated imm64" {
    var buf = [_]u8{ 0x49, 0xB8, 0x05, 0x00 };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectError(error.OutOfBounds, cpu.step());
}

test "mov: truncated imm32" {
    var buf = [_]u8{ 0xB8, 0x01 };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectError(error.OutOfBounds, cpu.step());
}
