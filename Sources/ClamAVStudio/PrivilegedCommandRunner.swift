import ClamAVCore
import Foundation

enum PrivilegedCommandRunner {
    static func run(
        executable: URL,
        arguments: [String]
    ) async throws -> CommandResult {
        let command = ([executable.path] + arguments)
            .map(shellQuoted)
            .joined(separator: " ")
        let appleScript = """
        on run argv
            do shell script (item 1 of argv) with administrator privileges
        end run
        """
        return try await ProcessCommandRunner().run(
            executable: URL(fileURLWithPath: "/usr/bin/osascript"),
            arguments: ["-e", appleScript, command]
        )
    }

    private static func shellQuoted(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
