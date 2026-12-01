//! toy-fex library root: CPU state, decoder, interpreter (later: IR + AArch64 emitter).
const std = @import("std");

pub const Reg = enum(u4) { rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15 };

pub const StepResult = enum { running, returned };
pub const StepError = error{ OutOfBounds, UnknownOpcode };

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
        const opcode = self.mem[self.rip];
        switch (opcode) {
            0xC3 => return .returned,
            0x48 => {
                if (self.rip + 10 > self.mem.len) {
                    return error.OutOfBounds;
                }
                const op2 = self.mem[self.rip + 1];
                if (op2 < 0xB8 or op2 > 0xBF) {
                    return error.UnknownOpcode;
                }
                //    (`[0..8]` turns the slice into *[8]u8, which readInt needs)
                const imm = std.mem.readInt(u64, self.mem[self.rip + 2 ..][0..8], .little);
                self.reg(@fromBackingInt(@intCast(op2 - 0xB8))).* = imm;
                self.rip += 10;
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
