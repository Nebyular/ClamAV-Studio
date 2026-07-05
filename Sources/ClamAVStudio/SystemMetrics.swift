import Darwin
import Foundation

struct SystemMetrics: Equatable {
    var loadAverage: Double
    var physicalMemoryGB: Double
    var diskFreeGB: Double
    var diskTotalGB: Double
    var uptimeHours: Double

    static let empty = SystemMetrics(
        loadAverage: 0,
        physicalMemoryGB: 0,
        diskFreeGB: 0,
        diskTotalGB: 0,
        uptimeHours: 0
    )

    static func current(fileManager: FileManager = .default) -> SystemMetrics {
        var loads = [Double](repeating: 0, count: 3)
        let count = loads.withUnsafeMutableBufferPointer { pointer in
            getloadavg(pointer.baseAddress, 3)
        }

        let fileSystem = (try? fileManager.attributesOfFileSystem(forPath: NSHomeDirectory())) ?? [:]
        let freeBytes = (fileSystem[.systemFreeSize] as? NSNumber)?.doubleValue ?? 0
        let totalBytes = (fileSystem[.systemSize] as? NSNumber)?.doubleValue ?? 0

        return SystemMetrics(
            loadAverage: count > 0 ? loads[0] : 0,
            physicalMemoryGB: Double(ProcessInfo.processInfo.physicalMemory) / 1_073_741_824,
            diskFreeGB: freeBytes / 1_073_741_824,
            diskTotalGB: totalBytes / 1_073_741_824,
            uptimeHours: ProcessInfo.processInfo.systemUptime / 3600
        )
    }
}
