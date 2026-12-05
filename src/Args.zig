const std = @import("std");
const fmt = std.fmt;
const mem = std.mem;
const process = std.process;
const Io = std.Io;
const File = Io.File;

const Args = @This();

help: bool = false,
version: bool = false,
public_key_path: ?[]const u8 = null,
public_key: ?[]const u8 = null,
secret_key_path: ?[]const u8 = null,
legacy: bool = false,
input: std.ArrayList([]const u8) = .empty,
output: ?[]const u8 = null,
quiet: bool = false,
verify: bool = false,
sign: bool = false,
generate: bool = false,
ed25519: bool = false,
recreate: bool = false,
change_password: bool = false,
convert: bool = false,
trusted_comment: ?[]const u8 = null,
untrusted_comment: ?[]const u8 = null,

const option_names = .{
    .help = .{ 'h', "help" },
    .version = .{ 'v', "version" },
    .public_key_path = .{ 'p', "publickey-path" },
    .public_key = .{ 'P', "publickey" },
    .secret_key_path = .{ 's', "secretkey-path" },
    .legacy = .{ 'l', "legacy" },
    .input = .{ 'm', "input" },
    .output = .{ 'o', "output" },
    .quiet = .{ 'q', "quiet" },
    .verify = .{ 'V', "verify" },
    .sign = .{ 'S', "sign" },
    .generate = .{ 'G', "generate" },
    .ed25519 = .{ 'E', "ed25519" },
    .recreate = .{ 'R', "recreate" },
    .change_password = .{ 'K', "change-password" },
    .convert = .{ 'C', "convert" },
    .trusted_comment = .{ 't', "trusted-comment" },
    .untrusted_comment = .{ 'c', "untrusted-comment" },
};

const usage_text =
    \\Usage:
    \\    -h, --help                       Display this help and exit
    \\    -v, --version                    Display version and exit
    \\    -p, --publickey-path <PATH>      Public key path to a file
    \\    -P, --publickey <STRING>         Public key, as a BASE64-encoded string
    \\    -s, --secretkey-path <PATH>      Secret key path to a file
    \\    -l, --legacy                     Accept legacy signatures
    \\    -m, --input <PATH>...            Input file(s)
    \\    -o, --output <PATH>              Output file (signature)
    \\    -q, --quiet                      Quiet mode
    \\    -V, --verify                     Verify
    \\    -S, --sign                       Sign
    \\    -G, --generate                   Generate a new key pair
    \\    -E, --ed25519                    Use Ed25519 instead of SLH-DSA (with -G, -S, -R or -K)
    \\    -R, --recreate                   Recreate public key from secret key
    \\    -K, --change-password            Change secret key password
    \\    -C, --convert                    Convert the given public key to SSH format
    \\    -t, --trusted-comment <STRING>   Trusted comment
    \\    -c, --untrusted-comment <STRING> Untrusted comment
    \\
;

pub fn usage(io: Io) noreturn {
    File.stderr().writeStreamingAll(io, usage_text) catch {};
    process.exit(1);
}

pub fn fatal(io: Io, comptime format: []const u8, format_arguments: anytype) noreturn {
    var writer = File.stderr().writerStreaming(io, &.{});
    writer.interface.print("Error: " ++ format ++ "\n", format_arguments) catch {};
    usage(io);
}

pub fn parse(arena: mem.Allocator, io: Io, process_args: process.Args) !Args {
    var args: Args = .{};
    var it = try process_args.iterateAllocator(arena);
    _ = it.skip();
    while (it.next()) |arg| {
        if (arg.len < 2 or arg[0] != '-') fatal(io, "Unexpected argument: {s}", .{arg});
        const is_long = arg[1] == '-';

        var pos: usize = 1;
        options: while (pos < arg.len) {
            const name_end = if (is_long) mem.findScalarPos(u8, arg, 2, '=') orelse arg.len else pos + 1;
            const name = arg[if (is_long) 2 else pos..name_end];
            const rest = arg[name_end..];
            pos = name_end;
            inline for (comptime std.meta.fieldNames(Args)) |field_name| {
                const short_name, const long_name = @field(option_names, field_name);
                const option = fmt.comptimePrint("-{c}/--{s}", .{ short_name, long_name });
                if (if (is_long) mem.eql(u8, name, long_name) else name[0] == short_name) {
                    if (@FieldType(Args, field_name) == bool) {
                        if (is_long and rest.len > 0) fatal(io, option ++ " doesn't take a value", .{});
                        if (@field(args, field_name)) fatal(io, option ++ " was given more than once", .{});
                        @field(args, field_name) = true;
                    } else {
                        const value = if (rest.len > 0) rest[@intFromBool(rest[0] == '=')..] else it.next() orelse fatal(io, option ++ " needs a value", .{});
                        pos = arg.len;
                        if (@FieldType(Args, field_name) == ?[]const u8) {
                            if (@field(args, field_name) != null) fatal(io, option ++ " was given more than once", .{});
                            @field(args, field_name) = value;
                        } else {
                            try @field(args, field_name).append(arena, value);
                        }
                    }
                    continue :options;
                }
            }
            fatal(io, "Unknown option: {s}{s}", .{ if (is_long) "--" else "-", name });
        }
    }
    return args;
}
