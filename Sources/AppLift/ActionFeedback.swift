import AppLiftCore

enum WorkActivity: Equatable { case operation, inspection, administratorSelfTest }
enum FeedbackOutcome: Equatable {
    case idle, information
    case success(WorkActivity)
    case failure(WorkActivity)
}
enum FeedbackTone: Equatable { case neutral, working, success, failure }

struct ActionFeedback {
    let action: AssistantAction
    let hasTarget: Bool
    let busy: Bool
    let activity: WorkActivity
    let outcome: FeedbackOutcome
    var primaryTitle: String {
        if busy {
            switch activity {
            case .operation: return "正在处理…"
            case .inspection: return "正在检查…"
            case .administratorSelfTest: return "正在自检…"
            }
        }
        guard hasTarget else { return action.title }
        let verb = action.title
        switch outcome {
        case .failure(.operation): return "重试" + verb
        case .success(.operation): return "再次" + verb
        default: return verb
        }
    }
    var requiresConfirmation: Bool { action == .resign }
    var offersOpenApplication: Bool {
        hasTarget && !busy && activity == .operation && outcome == .success(.operation)
    }
    static func operationSuccessDetail(hasBackup: Bool) -> String {
        hasBackup
            ? "未自动启动目标应用。备份或回执入口已保留，详情见日志。"
            : "未自动启动目标应用；本次未创建备份，完整结果见日志。"
    }
    var primaryEnabled: Bool { hasTarget && !busy }
    var tone: FeedbackTone {
        if busy { return .working }
        switch outcome {
        case .success: return .success
        case .failure: return .failure
        case .idle, .information: return .neutral
        }
    }
}
