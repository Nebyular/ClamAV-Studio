import CoreServices
import Foundation

final class FolderWatcher {
    typealias ChangeHandler = @Sendable ([String]) -> Void

    private let target: URL
    private let root: URL
    private let targetIsDirectory: Bool
    private let queue = DispatchQueue(label: "io.github.nebyular.clamavstudio.folder-watch")
    private let changeHandler: ChangeHandler
    private var stream: FSEventStreamRef?

    init(target: URL, changeHandler: @escaping ChangeHandler) throws {
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: target.path, isDirectory: &isDirectory) else {
            throw CocoaError(.fileNoSuchFile)
        }

        self.target = target.standardizedFileURL
        targetIsDirectory = isDirectory.boolValue
        root = isDirectory.boolValue
            ? target.standardizedFileURL
            : target.deletingLastPathComponent().standardizedFileURL
        self.changeHandler = changeHandler
    }

    func start() throws {
        guard stream == nil else { return }

        var context = FSEventStreamContext(
            version: 0,
            info: Unmanaged.passUnretained(self).toOpaque(),
            retain: nil,
            release: nil,
            copyDescription: nil
        )
        let flags = FSEventStreamCreateFlags(
            kFSEventStreamCreateFlagFileEvents
                | kFSEventStreamCreateFlagUseCFTypes
                | kFSEventStreamCreateFlagWatchRoot
        )

        guard let created = FSEventStreamCreate(
            nil,
            Self.callback,
            &context,
            [root.path] as CFArray,
            FSEventStreamEventId(kFSEventStreamEventIdSinceNow),
            0.75,
            flags
        ) else {
            throw CocoaError(.featureUnsupported)
        }

        stream = created
        FSEventStreamSetDispatchQueue(created, queue)
        guard FSEventStreamStart(created) else {
            stop()
            throw CocoaError(.fileReadUnknown)
        }
    }

    func stop() {
        guard let stream else { return }
        FSEventStreamStop(stream)
        FSEventStreamInvalidate(stream)
        FSEventStreamRelease(stream)
        self.stream = nil
    }

    deinit {
        stop()
    }

    private func receive(paths: [String]) {
        let normalizedTarget = target.path
        let relevant = paths.filter { path in
            let normalized = URL(fileURLWithPath: path).standardizedFileURL.path
            if targetIsDirectory {
                return normalized == normalizedTarget || normalized.hasPrefix(normalizedTarget + "/")
            }
            return normalized == normalizedTarget
        }

        guard !relevant.isEmpty else { return }
        changeHandler(relevant)
    }

    private static let callback: FSEventStreamCallback = {
        _, clientInfo, numberOfEvents, eventPaths, _, _ in
        guard let clientInfo, numberOfEvents > 0 else { return }
        let watcher = Unmanaged<FolderWatcher>
            .fromOpaque(clientInfo)
            .takeUnretainedValue()
        let paths = unsafeBitCast(eventPaths, to: NSArray.self) as? [String] ?? []
        watcher.receive(paths: paths)
    }
}
