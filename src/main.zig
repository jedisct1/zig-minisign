const clap = @import("clap");
const std = @import("std");
const base64 = std.base64;
const crypto = std.crypto;
const fmt = std.fmt;
const heap = std.heap;
const Io = std.Io;
const math = std.math;
const mem = std.mem;
const process = std.process;
const Dir = Io.Dir;
const File = Io.File;
const Blake2b512 = crypto.hash.blake2.Blake2b512;
const Ed25519 = crypto.sign.Ed25519;
const Endian = std.builtin.Endian;

const lib = @import("minizign");
const PublicKey = lib.PublicKey;
const Signature = lib.Signature;
const SecretKey = lib.SecretKey;

// Protects SLH-DSA keys against hardware glitches while signing
pub const std_options: std.Options = .{ .side_channels_mitigations = .full };

extern "kernel32" fn GetConsoleMode(hConsoleHandle: std.os.windows.HANDLE, lpMode: *std.os.windows.DWORD) callconv(.winapi) std.os.windows.BOOL;
extern "kernel32" fn SetConsoleMode(hConsoleHandle: std.os.windows.HANDLE, dwMode: std.os.windows.DWORD) callconv(.winapi) std.os.windows.BOOL;

fn verify(allocator: mem.Allocator, io: Io, pks: []const PublicKey, path: []const u8, sig: Signature, prehash: ?bool) !void {
    var all_key_id_mismatch = pks.len > 0;
    const fd = try Dir.cwd().openFile(io, path, .{});
    defer fd.close(io);
    var i: usize = pks.len;
    while (i > 0) {
        i -= 1;
        if (pks[i].verifyFile(allocator, io, fd, sig, prehash)) |_| {
            return;
        } else |err| {
            if (err != error.KeyIdMismatch) {
                all_key_id_mismatch = false;
            }
        }
    }
    return if (all_key_id_mismatch) error.KeyIdMismatch else error.SignatureVerificationFailed;
}

fn generate(allocator: mem.Allocator, io: Io, algorithm: SecretKey.Algorithm, sk_path: []const u8, pk_path: []const u8, password: ?[]const u8) !void {
    // Generate new keypair
    var sk = try SecretKey.generate(allocator, io, algorithm);
    defer sk.deinit();

    // Extract public key BEFORE encryption
    const pk = sk.getPublicKey();

    // Encrypt if password is provided
    if (password) |pwd| {
        try sk.encrypt(allocator, io, pwd);
    }

    // Save secret key and public key
    try sk.toFile(io, sk_path);
    try pk.toFile(io, pk_path);
}

fn loadSecretKey(allocator: mem.Allocator, io: Io, path: []const u8, prompt: []const u8) !SecretKey {
    var sk = SecretKey.fromFile(allocator, path, io) catch |err| {
        if (err != error.FileNotFound) return err;
        print(io, .stderr(), "Error: No secret key at {s}\n", .{path}) catch {};
        process.exit(1);
    };
    errdefer sk.deinit();

    if (mem.eql(u8, &sk.kdf_algorithm, "Sc")) {
        const password = try getPasswordWithPrompt(allocator, io, prompt);
        defer allocator.free(password);
        try sk.decrypt(allocator, password);
    }
    return sk;
}

fn changePassword(allocator: mem.Allocator, io: Io, sk_path: []const u8) !void {
    var sk = try loadSecretKey(allocator, io, sk_path, "Current password: ");
    defer sk.deinit();

    const new_password = try getPasswordWithPrompt(allocator, io, "New password (empty for unencrypted): ");
    defer allocator.free(new_password);

    if (new_password.len > 0) {
        const confirm_password = try getPasswordWithPrompt(allocator, io, "Confirm new password: ");
        defer allocator.free(confirm_password);
        if (!mem.eql(u8, new_password, confirm_password)) {
            return error.PasswordMismatch;
        }
        try sk.encrypt(allocator, io, new_password);
    }

    try sk.toFile(io, sk_path);
}

fn print(io: Io, file: File, comptime format: []const u8, args: anytype) !void {
    var writer = file.writerStreaming(io, &.{});
    try writer.interface.print(format, args);
}

fn readLine(allocator: mem.Allocator, io: Io, file: File) ![]u8 {
    var line: Io.Writer.Allocating = .init(allocator);
    defer line.deinit();
    // With a larger buffer, we would also read the answers to the next prompts.
    var buf: [1]u8 = undefined;
    var reader = file.readerStreaming(io, &buf);
    const len = try reader.interface.streamDelimiterEnding(&line.writer, '\n');
    if (len == 0 and reader.interface.bufferedLen() == 0) return error.EndOfStream;
    if (mem.endsWith(u8, line.written(), "\r")) line.shrinkRetainingCapacity(len - 1);
    return line.toOwnedSlice();
}

fn confirmOverwrite(arena: mem.Allocator, io: Io) !void {
    try print(io, .stderr(), "Overwrite? (y/N): ", .{});
    const response = readLine(arena, io, .stdin()) catch "";
    if (std.ascii.eqlIgnoreCase(mem.trim(u8, response, &std.ascii.whitespace), "y")) return;
    try print(io, .stderr(), "Aborted.\n", .{});
    process.exit(1);
}

fn getPasswordWithPrompt(allocator: mem.Allocator, io: Io, prompt: []const u8) ![]u8 {
    const stderr = File.stderr();
    const builtin = @import("builtin");
    const native_os = builtin.os.tag;
    const has_termios = native_os != .wasi and native_os != .windows;
    const is_windows = native_os == .windows;

    const stdin = File.stdin();
    const stdin_is_tty = stdin.isTty(io) catch false;

    var tty_file: ?File = null;
    var input_file: File = undefined;

    if (has_termios and stdin_is_tty) {
        tty_file = Dir.openFileAbsolute(io, "/dev/tty", .{ .mode = .read_write }) catch null;
        input_file = tty_file orelse stdin;
    } else {
        input_file = stdin;
    }
    defer if (tty_file) |f| f.close(io);

    const is_terminal = if (has_termios)
        (input_file.isTty(io) catch false)
    else if (is_windows)
        (input_file.isTty(io) catch false)
    else
        false;

    const TerminalMode = if (has_termios) std.posix.termios else if (is_windows) std.os.windows.DWORD else void;
    var original_mode: ?TerminalMode = null;
    defer if (original_mode) |mode| {
        stderr.writeStreamingAll(io, "\n") catch {};
        if (has_termios) {
            std.posix.tcsetattr(input_file.handle, .FLUSH, mode) catch {};
        } else if (is_windows) {
            _ = SetConsoleMode(input_file.handle, mode);
        }
    };

    if (has_termios and is_terminal) {
        const termios = try std.posix.tcgetattr(input_file.handle);
        var raw = termios;

        // Set raw mode to prevent any buffering
        // Disable canonical mode (line buffering)
        raw.lflag.ICANON = false;
        // Disable all echo
        raw.lflag.ECHO = false;
        raw.lflag.ECHONL = false;
        // Disable signal generation
        raw.lflag.ISIG = false;
        // Disable extended input processing
        raw.lflag.IEXTEN = false;

        // Disable input processing flags
        raw.iflag.BRKINT = false;
        raw.iflag.ICRNL = false;
        raw.iflag.INPCK = false;
        raw.iflag.ISTRIP = false;
        raw.iflag.IXON = false;

        // Set minimum characters to read and timeout
        raw.cc[@backingInt(std.posix.V.MIN)] = 1; // Read at least 1 character
        raw.cc[@backingInt(std.posix.V.TIME)] = 0; // No timeout

        try std.posix.tcsetattr(input_file.handle, .FLUSH, raw);
        original_mode = termios;
        try stderr.writeStreamingAll(io, prompt);
    } else if (is_windows and is_terminal) {
        const windows = std.os.windows;
        const handle = input_file.handle;
        var mode: windows.DWORD = undefined;
        // Some terminals, like the one that comes with Git Bash, can't hide the password, but typing it should still work.
        if (GetConsoleMode(handle, &mode).toBool()) {
            const ENABLE_ECHO_INPUT: windows.DWORD = 0x0004;
            const ENABLE_LINE_INPUT: windows.DWORD = 0x0002;
            const new_mode = mode & ~(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT);
            if (!SetConsoleMode(handle, new_mode).toBool()) {
                return error.ConsoleModeFailed;
            }
            original_mode = mode;
        }
        try stderr.writeStreamingAll(io, prompt);
    }

    if ((has_termios or is_windows) and is_terminal) {
        var password: std.ArrayList(u8) = .empty;
        defer password.deinit(allocator);
        var buf: [1]u8 = undefined;
        var reader = input_file.readerStreaming(io, &buf);
        while (true) {
            const c = reader.interface.takeByte() catch |err| switch (err) {
                error.EndOfStream => break,
                else => return err,
            };

            if (c == '\n' or c == '\r') {
                break;
            } else if (c == 127 or c == 8) { // Backspace or Delete
                if (password.items.len > 0) {
                    _ = password.pop();
                }
            } else if (c == 3) { // Ctrl+C
                return error.Interrupted;
            } else if (c >= 32) { // Printable ASCII (32-126) and all UTF-8 multibyte bytes (>= 128)
                try password.append(allocator, c);
            }
        }
        return password.toOwnedSlice(allocator);
    }

    return readLine(allocator, io, input_file);
}

const build_options = @import("build_options");

const params = clap.parseParamsComptime(
    \\ -h, --help                       Display this help and exit
    \\ -v, --version                    Display version and exit
    \\ -p, --publickey-path <PATH>      Public key path to a file
    \\ -P, --publickey <STRING>         Public key, as a BASE64-encoded string
    \\ -s, --secretkey-path <PATH>      Secret key path to a file
    \\ -l, --legacy                     Accept legacy signatures
    \\ -m, --input <PATH>...            Input file(s)
    \\ -o, --output <PATH>              Output file (signature)
    \\ -q, --quiet                      Quiet mode
    \\ -V, --verify                     Verify
    \\ -S, --sign                       Sign
    \\ -G, --generate                   Generate a new key pair
    \\ -E, --ed25519                    Use Ed25519 instead of SLH-DSA (with -G, -S, -R or -K)
    \\ -R, --recreate                   Recreate public key from secret key
    \\ -K, --change-password            Change secret key password
    \\ -C, --convert                    Convert the given public key to SSH format
    \\ -t, --trusted-comment <STRING>   Trusted comment
    \\ -c, --untrusted-comment <STRING> Untrusted comment
);

fn usage(io: Io) noreturn {
    var buf: [1024]u8 = undefined;
    var stderr_writer = File.stderr().writerStreaming(io, &buf);
    const stderr = &stderr_writer.interface;
    stderr.writeAll("Usage:\n") catch unreachable;
    clap.help(stderr, clap.Help, &params, .{}) catch unreachable;
    stderr.flush() catch unreachable;
    process.exit(1);
}

fn getAppDataDir(arena: mem.Allocator, environ: *const process.Environ.Map, appname: []const u8) !?[]const u8 {
    switch (@import("builtin").os.tag) {
        .wasi => {},
        .windows => if (environ.get("APPDATA")) |appdata| return try Dir.path.join(arena, &.{ appdata, appname }),
        .macos => if (environ.get("HOME")) |home| return try Dir.path.join(arena, &.{ home, "Library/Application Support", appname }),
        else => {
            if (environ.get("XDG_DATA_HOME")) |data_home| return try Dir.path.join(arena, &.{ data_home, appname });
            if (environ.get("HOME")) |home| return try Dir.path.join(arena, &.{ home, ".local/share", appname });
        },
    }
    return null;
}

fn exists(io: Io, path: []const u8) bool {
    Dir.cwd().access(io, path, .{}) catch return false;
    return true;
}

fn getSecretKeyName(algorithm: SecretKey.Algorithm) []const u8 {
    return switch (algorithm) {
        .SlhDsa => "minisign2.key",
        .Ed25519 => "minisign.key",
    };
}

fn getDefaultKeyDir(arena: mem.Allocator, io: Io, environ: *const process.Environ.Map) !?[]const u8 {
    if (environ.get("MINISIGN_CONFIG_DIR")) |dir| return dir;
    if (environ.get("HOME")) |home| {
        const dir = try Dir.path.join(arena, &.{ home, ".minisign" });
        for (std.enums.values(SecretKey.Algorithm)) |algorithm| {
            if (exists(io, try Dir.path.join(arena, &.{ dir, getSecretKeyName(algorithm) }))) return dir;
        }
    }
    return getAppDataDir(arena, environ, "minisign");
}

/// Uses the SLH-DSA key if there is one, unless you ask for a specific algorithm.
fn getDefaultSecretKeyPath(arena: mem.Allocator, io: Io, environ: *const process.Environ.Map, wanted_algorithm: ?SecretKey.Algorithm) !?[]const u8 {
    const dir = try getDefaultKeyDir(arena, io, environ) orelse return null;
    const path = try Dir.path.join(arena, &.{ dir, getSecretKeyName(wanted_algorithm orelse .SlhDsa) });
    if (wanted_algorithm != null or exists(io, path)) return path;
    return try Dir.path.join(arena, &.{ dir, getSecretKeyName(.Ed25519) });
}

fn getDefaultPublicKeyPath(allocator: mem.Allocator, sk_path: []const u8) ![]u8 {
    return fmt.allocPrint(allocator, "{s}.pub", .{mem.cutSuffix(u8, sk_path, ".key") orelse sk_path});
}

fn getDefaultSignaturePath(allocator: mem.Allocator, path: []const u8, pk: PublicKey) ![]u8 {
    const extension = if (pk.isSlhDsa()) "minisig2" else "minisig";
    return fmt.allocPrint(allocator, "{s}.{s}", .{ path, extension });
}

pub fn main(init: process.Init) !void {
    const gpa_allocator = init.gpa;
    const io = init.io;

    // Verify that the system CSPRNG is properly seeded
    var dummy_byte: [1]u8 = undefined;
    io.randomSecure(&dummy_byte) catch |err| {
        print(io, .stderr(), "Error: Failed to obtain secure randomness: {s}\n", .{@errorName(err)}) catch {};
        process.exit(1);
    };

    var res = clap.parse(clap.Help, &params, .{
        .PATH = clap.parsers.string,
        .STRING = clap.parsers.string,
    }, init.minimal.args, .{
        .allocator = gpa_allocator,
    }) catch |err| {
        print(io, .stderr(), "Error parsing arguments: {s}\n", .{@errorName(err)}) catch {};
        usage(io);
    };
    defer res.deinit();

    if (res.args.help != 0) usage(io);
    if (res.args.version != 0) {
        print(io, .stdout(), "minizign {s}\n", .{build_options.version}) catch {};
        process.exit(0);
    }
    const quiet = res.args.quiet;
    const prehash: ?bool = if (res.args.legacy != 0) null else true;
    const pk_b64 = res.args.publickey;
    const pk_path = @field(res.args, "publickey-path");
    const sk_path_arg = @field(res.args, "secretkey-path");
    const input_path = res.args.input;
    const output_path = res.args.output;
    const sign_mode = res.args.sign != 0;
    const generate_mode = res.args.generate != 0;
    const recreate_mode = res.args.recreate != 0;
    const change_password_mode = @field(res.args, "change-password") != 0;

    const algorithm: ?SecretKey.Algorithm = if (res.args.ed25519 != 0) .Ed25519 else if (generate_mode) .SlhDsa else null;
    const sk_path = sk_path_arg orelse try getDefaultSecretKeyPath(init.arena.allocator(), io, init.environ_map, algorithm);

    // Handle key generation mode
    if (generate_mode) {
        if (sk_path == null) {
            print(io, .stderr(), "Error: Secret key path (-s) is required for key generation\n", .{}) catch {};
            usage(io);
        }

        var arena = heap.ArenaAllocator.init(gpa_allocator);
        defer arena.deinit();

        const public_key_path = pk_path orelse try getDefaultPublicKeyPath(arena.allocator(), sk_path.?);

        const sk_exists = exists(io, sk_path.?);
        const pk_exists = exists(io, public_key_path);

        if (sk_exists or pk_exists) {
            if (sk_exists and pk_exists) {
                try print(io, .stderr(), "Warning: Both key files already exist:\n  {s}\n  {s}\n", .{ sk_path.?, public_key_path });
            } else if (sk_exists) {
                try print(io, .stderr(), "Warning: Secret key file already exists: {s}\n", .{sk_path.?});
            } else {
                try print(io, .stderr(), "Warning: Public key file already exists: {s}\n", .{public_key_path});
            }
            try confirmOverwrite(arena.allocator(), io);
        }

        const password = try getPasswordWithPrompt(arena.allocator(), io, "Enter password (leave empty for unencrypted key): ");
        defer arena.allocator().free(password);

        const pwd = if (password.len > 0) password else null;

        if (sk_path_arg == null) {
            const dir = try Dir.cwd().createDirPathOpen(io, Dir.path.dirname(sk_path.?) orelse ".", .{});
            dir.close(io);
        }
        try generate(arena.allocator(), io, algorithm.?, sk_path.?, public_key_path, pwd);

        if (quiet == 0) {
            try print(io, .stdout(), "Secret key written to {s}\nPublic key written to {s}\n", .{ sk_path.?, public_key_path });
        }
        return;
    }

    if (res.args.ed25519 != 0 and (sk_path_arg != null or !(sign_mode or recreate_mode or change_password_mode))) {
        print(io, .stderr(), "Error: -E can only be used with -G, or with -S, -R and -K to use your default Ed25519 key instead of -s\n", .{}) catch {};
        usage(io);
    }

    if (recreate_mode) {
        if (sk_path == null) {
            print(io, .stderr(), "Error: Secret key path (-s) is required for recreating public key\n", .{}) catch {};
            usage(io);
        }

        var arena = heap.ArenaAllocator.init(gpa_allocator);
        defer arena.deinit();

        const public_key_path = pk_path orelse try getDefaultPublicKeyPath(arena.allocator(), sk_path.?);

        if (exists(io, public_key_path)) {
            try print(io, .stderr(), "Warning: Public key file already exists: {s}\n", .{public_key_path});
            try confirmOverwrite(arena.allocator(), io);
        }

        var sk = try loadSecretKey(arena.allocator(), io, sk_path.?, "Password: ");
        defer sk.deinit();

        try sk.getPublicKey().toFile(io, public_key_path);

        if (quiet == 0) {
            try print(io, .stdout(), "Public key recreated and written to {s}\n", .{public_key_path});
        }
        return;
    }

    if (change_password_mode) {
        if (sk_path == null) {
            print(io, .stderr(), "Error: Secret key path (-s) is required for changing password\n", .{}) catch {};
            usage(io);
        }

        var arena = heap.ArenaAllocator.init(gpa_allocator);
        defer arena.deinit();

        changePassword(arena.allocator(), io, sk_path.?) catch |err| {
            if (err == error.PasswordMismatch) {
                print(io, .stderr(), "Error: Passwords don't match\n", .{}) catch {};
            } else if (err == error.WrongPassword) {
                print(io, .stderr(), "Error: Wrong password\n", .{}) catch {};
            } else {
                print(io, .stderr(), "Error: {}\n", .{err}) catch {};
            }
            process.exit(1);
        };

        if (quiet == 0) {
            try print(io, .stdout(), "Password changed for {s}\n", .{sk_path.?});
        }
        return;
    }

    if (sign_mode) {
        if (input_path.len == 0) usage(io);
        if (sk_path == null) {
            print(io, .stderr(), "Error: Secret key path is required for signing\n", .{}) catch {};
            usage(io);
        }
        if (output_path != null and input_path.len > 1) {
            print(io, .stderr(), "Error: Cannot use -o with multiple input files\n", .{}) catch {};
            usage(io);
        }
        const untrusted_comment_arg = @field(res.args, "untrusted-comment");
        if (mem.findAny(u8, untrusted_comment_arg orelse "", "\r\n") != null) {
            print(io, .stderr(), "Error: The untrusted comment (-c) must be a single line\n", .{}) catch {};
            process.exit(1);
        }

        var arena = heap.ArenaAllocator.init(gpa_allocator);
        defer arena.deinit();

        var sk = try loadSecretKey(arena.allocator(), io, sk_path.?, "Password: ");
        defer sk.deinit();

        const pk = sk.getPublicKey();
        const untrusted_comment = untrusted_comment_arg orelse
            if (pk.isSlhDsa()) "signature from minisign2 secret key" else "signature from minizign secret key";
        const trusted_comment = if (@field(res.args, "trusted-comment")) |tc| tc else blk: {
            const now = Io.Clock.Timestamp.now(io, .real);
            const timestamp = now.raw.toSeconds();
            break :blk try fmt.allocPrint(arena.allocator(), "timestamp:{d}", .{timestamp});
        };

        for (input_path) |file_path| {
            const sig_path = output_path orelse try getDefaultSignaturePath(arena.allocator(), file_path, pk);

            const fd = try Dir.cwd().openFile(io, file_path, .{});
            defer fd.close(io);
            var signature = sk.signFile(arena.allocator(), io, fd, true, trusted_comment) catch |err| {
                if (err != error.UnprintableCharacters) return err;
                print(io, .stderr(), "Error: The trusted comment (-t) must be a single line of UTF-8 text, without control characters\n", .{}) catch {};
                process.exit(1);
            };
            defer signature.deinit();
            try signature.toFile(io, sig_path, untrusted_comment);

            if (quiet == 0) {
                try print(io, .stdout(), "Signature written to {s}\n", .{sig_path});
            }
        }
        return;
    }

    // Handle conversion mode
    if (pk_path == null and pk_b64 == null) {
        usage(io);
    }
    var pks_buf: [128]PublicKey = undefined;
    const pks = if (pk_b64) |b64| blk: {
        pks_buf[0] = try PublicKey.decodeFromBase64(b64);
        break :blk pks_buf[0..1];
    } else PublicKey.fromFile(gpa_allocator, &pks_buf, pk_path.?, io) catch |err| {
        if (err != error.MixedAlgorithms) return err;
        print(io, .stderr(), "Error: {s} has both Ed25519 and SLH-DSA keys, put them in separate files\n", .{pk_path.?}) catch {};
        process.exit(1);
    };

    if (res.args.convert != 0) {
        for (pks) |pk| {
            const ssh_key = pk.getSshKey() catch {
                print(io, .stderr(), "Error: Only Ed25519 public keys can be converted to SSH format\n", .{}) catch {};
                process.exit(1);
            };
            try File.stdout().writeStreamingAll(io, &ssh_key);
        }
        return;
    }

    // Handle verification mode
    if (input_path.len == 0) {
        usage(io);
    }
    if (input_path.len > 1) {
        print(io, .stderr(), "Error: Only one input file can be verified at a time\n", .{}) catch {};
        usage(io);
    }
    const verify_input_path = input_path[0];
    var arena = heap.ArenaAllocator.init(gpa_allocator);
    defer arena.deinit();
    const sig_path = output_path orelse try getDefaultSignaturePath(arena.allocator(), verify_input_path, pks[0]);
    const sig = Signature.fromFile(arena.allocator(), sig_path, io) catch |err| {
        if (quiet == 0) {
            if (err == error.UnprintableCharacters) {
                print(io, .stderr(), "Signature file contains unprintable characters\n", .{}) catch {};
            } else {
                print(io, .stderr(), "Error reading signature file {s}: {}\n", .{ sig_path, err }) catch {};
            }
        }
        process.exit(1);
    };
    if (verify(arena.allocator(), io, pks, verify_input_path, sig, prehash)) {
        if (quiet == 0) {
            try print(io, .stdout(), "Signature and comment signature verified\nTrusted comment: {s}\n", .{sig.trusted_comment});
        }
    } else |err| {
        if (quiet == 0) {
            var stderr_writer = File.stderr().writerStreaming(io, &.{});
            const writer = &stderr_writer.interface;

            if (err == error.KeyIdMismatch) {
                writer.writeAll("Signature verification failed: key ID mismatch\n") catch {};

                const sig_key_id = mem.readInt(u64, &sig.key_id, Endian.little);
                writer.print("Signature key ID: {X:0>16}\n", .{sig_key_id}) catch {};

                const null_key_id: [8]u8 = @splat(0);
                const prefix = if (pks.len == 1) "Public key ID: " else "Public key IDs:\n  ";
                writer.writeAll(prefix) catch {};

                for (pks, 0..) |pk, i| {
                    if (i > 0) writer.writeAll("\n  ") catch {};
                    if (mem.eql(u8, &pk.key_id, &null_key_id)) {
                        writer.writeAll("(not set)") catch {};
                    } else {
                        const pk_key_id = mem.readInt(u64, &pk.key_id, Endian.little);
                        writer.print("{X:0>16}", .{pk_key_id}) catch {};
                    }
                }
                writer.writeAll("\n") catch {};
            } else {
                writer.writeAll("Signature verification failed\n") catch {};
            }
        }
        process.exit(1);
    }
}
