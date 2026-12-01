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
