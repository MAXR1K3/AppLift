import AppKit

enum TargetQuit: LocalizedError, Equatable {
    case stillRunning
    case changedTarget

    var errorDescription: String? {
        switch self {
        case .stillRunning: "目标应用仍在运行。请保存工作并手动退出后重试；未修改应用。"
        case .changedTarget: "所选应用或处理选项已变化，请重新核对后执行；未修改应用。"
        }
    }

    @MainActor
    static func applications(at canonicalPath: String) -> [NSRunningApplication] {
        NSWorkspace.shared.runningApplications.filter {
            !$0.isTerminated && $0.bundleURL?.resolvingSymlinksInPath().path == canonicalPath
        }
    }

    @MainActor
    static func wait(timeout: Duration = .seconds(30), interval: Duration = .milliseconds(150),
                     whileRunning: () -> Bool) async throws {
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: timeout)
        while true {
            try Task.checkCancellation()
            guard !whileRunning() else {
                guard clock.now < deadline else { throw TargetQuit.stillRunning }
                try await clock.sleep(until: min(deadline, clock.now.advanced(by: interval)))
                continue
            }
            return
        }
    }
}
