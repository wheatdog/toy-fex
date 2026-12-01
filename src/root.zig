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

const Flags = struct {
    zf: bool = false, // the result is 0.
    sf: bool = false, // the top bit of the result
    cf: bool = false, // an unsigned carry (add) or borrow (sub)
    of: bool = false, // signed overflow
};

const ModRM = struct {
    mod: u2,
    reg: u3,
    rm: u3,

    fn decode(byte: u8) ModRM {
        return .{
            .mod = @truncate(byte >> 6),
            .reg = @truncate((byte >> 3) & 0b111),
            .rm = @truncate(byte & 0b111),
        };
    }
};

const AluOp = enum { add, sub };

pub const Cpu = struct {
    flags: Flags = .{},
    regs: [16]u64 = @splat(0),
    rip: u64 = 0,
    mem: []u8,

    fn setFlags(self: *Cpu, result: u64, cf: bool, of: bool) void {
        self.flags.zf = (result == 0);
        self.flags.sf = ((result >> 63) != 0);
        self.flags.cf = cf;
        self.flags.of = of;
    }

    fn alu(self: *Cpu, op: AluOp, dst: u64, src: u64) u64 {
        if (op == .add) {
            const r = @addWithOverflow(dst, src);
            const sr = @addWithOverflow(@as(i64, @bitCast(dst)), @as(i64, @bitCast(src)));
            self.setFlags(r[0], r[1] != 0, sr[1] != 0);
            return r[0];
        } else {
            const r = @subWithOverflow(dst, src);
            const sr = @subWithOverflow(@as(i64, @bitCast(dst)), @as(i64, @bitCast(src)));
            self.setFlags(r[0], r[1] != 0, sr[1] != 0);
            return r[0];
        }
    }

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
                    const imm64 = std.mem.readInt(u64, self.mem[imm_at..][0..8], .little);
                    self.reg(@fromBackingInt(index)).* = imm64;
                    self.rip = imm_at + 8;
                } else {
                    if (imm_at + 4 > self.mem.len) {
                        return error.OutOfBounds;
                    }
                    const imm32 = std.mem.readInt(u32, self.mem[imm_at..][0..4], .little);
                    self.reg(@fromBackingInt(index)).* = imm32;
                    self.rip = imm_at + 4;
                }
                return .running;
            },
            0x01, 0x29, 0x39 => {
                if (!rex.w) {
                    return error.UnknownOpcode;
                }
                const modrm_at = self.rip + off + 1;
                if (modrm_at >= self.mem.len) {
                    return error.OutOfBounds;
                }
                const modrm = ModRM.decode(self.mem[modrm_at]);
                if (modrm.mod != @as(u2, 3)) {
                    return error.UnknownOpcode;
                }
                const rm_idx: u4 = modrm.rm | (@as(u4, @intFromBool(rex.b)) << 3);
                const reg_idx: u4 = modrm.reg | (@as(u4, @intFromBool(rex.r)) << 3);
                const dst = self.reg(@fromBackingInt(rm_idx)).*;
                const src = self.reg(@fromBackingInt(reg_idx)).*;
                const res = self.alu(if (opcode == 0x01) .add else .sub, dst, src);
                if (opcode != 0x39) {
                    self.reg(@fromBackingInt(rm_idx)).* = res;
                }
                self.rip += off + 2;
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
    var buf = [_]u8{0x49};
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

test "add: all flag clear" {
    var buf = [_]u8{ 0x48, 0x01, 0xC8 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.regs[0] = 2;
    cpu.regs[1] = 3;
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 5), cpu.regs[0]);
    try std.testing.expectEqual(@as(u64, 3), cpu.rip);
    try std.testing.expectEqual(Flags{}, cpu.flags);
}

test "sub: zf is set" {
    var buf = [_]u8{ 0x48, 0x29, 0xC8 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.regs[0] = 3;
    cpu.regs[1] = 3;
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 0), cpu.regs[0]);
    try std.testing.expectEqual(@as(u64, 3), cpu.rip);
    try std.testing.expectEqual(Flags{ .zf = true }, cpu.flags);
}

test "cmp: cf and sf are set" {
    var buf = [_]u8{ 0x48, 0x39, 0xC8 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.regs[0] = 1;
    cpu.regs[1] = 2;
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 1), cpu.regs[0]);
    try std.testing.expectEqual(@as(u64, 3), cpu.rip);
    try std.testing.expectEqual(Flags{ .cf = true, .sf = true }, cpu.flags);
}

test "add: rax + r9" {
    var buf = [_]u8{ 0x4C, 0x01, 0xC8 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.regs[0] = 1;
    cpu.regs[9] = 2;
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 3), cpu.regs[0]);
    try std.testing.expectEqual(@as(u64, 3), cpu.rip);
    try std.testing.expectEqual(Flags{}, cpu.flags);
}

test "add: unsigned overflow" {
    var buf = [_]u8{ 0x48, 0x01, 0xC8 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.regs[0] = @as(u64, 0xFFFF_FFFF_FFFF_FFFF);
    cpu.regs[1] = 1;
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 0), cpu.regs[0]);
    try std.testing.expectEqual(@as(u64, 3), cpu.rip);
    try std.testing.expectEqual(Flags{ .zf = true, .cf = true }, cpu.flags);
}

test "add: signed overflow" {
    var buf = [_]u8{ 0x48, 0x01, 0xC8 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.regs[0] = @as(u64, 0x7FFF_FFFF_FFFF_FFFF);
    cpu.regs[1] = 1;
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 0x8000_0000_0000_0000), cpu.regs[0]);
    try std.testing.expectEqual(@as(u64, 3), cpu.rip);
    try std.testing.expectEqual(Flags{ .sf = true, .of = true }, cpu.flags);
}

test "add: no REX" {
    var buf = [_]u8{ 0x01, 0xC8 };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectError(error.UnknownOpcode, cpu.step());
}

test "add: out of bound" {
    var buf = [_]u8{ 0x48, 0x01 };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectError(error.OutOfBounds, cpu.step());
}
