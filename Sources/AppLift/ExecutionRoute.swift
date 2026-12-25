import AppLiftCore

enum ExecutionRoute: Equatable {
    case directBypass, currentUser, restrictedAdministrator
    static func resolve(action: AssistantAction, directBypass: Bool, administrator: Bool) -> Self {
        if action == .bypass && directBypass { return .directBypass }
        return administrator ? .restrictedAdministrator : .currentUser
    }
}
