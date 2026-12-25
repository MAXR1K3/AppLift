import SwiftUI
import AppKit
import UniformTypeIdentifiers
import AppLiftCore

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    static var operationInProgress = false
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if Self.operationInProgress { NSSound.beep(); return .terminateCancel }
        return .terminateNow
    }
}

@main
struct AppLiftApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    var body: some Scene {
        Window("AppLift · macOS 小助手", id: "main") { MainView() }
            .windowStyle(.hiddenTitleBar)
            .windowResizability(.contentSize)
            .defaultSize(width: 500, height: 392)
            .commands { CommandGroup(replacing: .newItem) {} }
    }
}

@MainActor
final class WindowCloseProxy: NSObject, NSWindowDelegate {
    nonisolated(unsafe) weak var original: (any NSWindowDelegate)?
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if AppDelegate.operationInProgress { NSSound.beep(); return false }
        return original?.windowShouldClose?(sender) ?? true
    }
    nonisolated override func responds(to selector: Selector!) -> Bool {
        super.responds(to: selector) || original?.responds(to: selector) == true
    }
    nonisolated override func forwardingTarget(for selector: Selector!) -> Any? {
        original?.responds(to: selector) == true ? original : super.forwardingTarget(for: selector)
    }
}
struct WindowGuard: NSViewRepresentable {
    let busy: Bool
    final class GuardView: NSView {
        let proxy = WindowCloseProxy()
        func install() {
            guard let window else { return }
            if window.delegate !== proxy { proxy.original = window.delegate; window.delegate = proxy }
            window.standardWindowButton(.closeButton)?.isEnabled = !AppDelegate.operationInProgress
        }
        override func viewDidMoveToWindow() { super.viewDidMoveToWindow(); install() }
    }
    func makeNSView(context: Context) -> GuardView { GuardView() }
    func updateNSView(_ view: GuardView, context: Context) { view.install() }
}

@MainActor
struct MainView: View {
    private struct QuitPrompt {
        let target: URL
        let canonical: URL
        let identity: FileIdentity
        let action: AssistantAction
        let route: ExecutionRoute
        let backup: Bool
        let applications: [NSRunningApplication]
    }
    static let defaultAdministrator = true
    static let defaultDirectBypass = true
    @State private var directBypass = MainView.defaultDirectBypass
    @State private var action: AssistantAction = .bypass
    @State private var path = ""
    @State private var busy = false
    @State private var workActivity: WorkActivity = .operation
    @State private var outcome: FeedbackOutcome = .idle
    @State private var failureSummary: String?
    @State private var makeBackup = true
    @State private var administrator = MainView.defaultAdministrator
    @State private var confirmSelfTest = false
    @State private var administratorTested = false
    @State private var backup: URL?
    @State private var backupIsAdministratorReceipt = false
    @State private var status = "请选择需要处理的应用程序"
    @State private var log = "暂无操作记录。选择应用后，点击「检查状态」可查看签名和下载隔离信息。"
    @State private var targetIcon: NSImage?
    @State private var confirm = false
    @State private var confirmationDecision = ConfirmationDecision()
    @State private var showLog = false
    @State private var logCopied = false
    @State private var targeted = false
    @State private var errorMessage: String?
    @State private var errorTitle = "操作未完成"
    @State private var completedTargetURL: URL?
    @State private var openingApplication = false
    @State private var quitPrompt: QuitPrompt?
    @State private var showQuitPrompt = false
    @FocusState private var pathFocused: Bool
    private var hasTarget: Bool { !path.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    private var interactionLocked: Bool { busy || openingApplication }
    private var url: URL { URL(fileURLWithPath: (path as NSString).expandingTildeInPath).standardizedFileURL }
    private var executionRoute: ExecutionRoute { .resolve(action: action, directBypass: directBypass, administrator: administrator) }
    private var useDirectBypass: Bool { executionRoute == .directBypass }
    private var useAdministrator: Bool { executionRoute == .restrictedAdministrator }
    private var forceBackup: Bool { useDirectBypass || useAdministrator }
    private var presentation: ActionFeedback {
        ActionFeedback(action: action, hasTarget: hasTarget, busy: busy, activity: workActivity, outcome: outcome)
    }
    private var description: String {
        action == .bypass ? "移除下载隔离，不更改应用的代码签名。" : "重新生成本地临时签名，不自动移除下载隔离。"
    }

    private var feedbackTitle: String {
        if busy { return status }
        switch outcome {
        case .success, .failure, .information: return status
        case .idle: return hasTarget ? "已选择应用，可以继续" : "先选择一个应用"
        }
    }
    private var feedbackDetail: String {
        if let failureSummary { return failureSummary }
        if busy && workActivity == .inspection { return "正在读取签名和隔离信息，不会修改应用。" }
        if busy { return workActivity == .administratorSelfTest || (workActivity == .operation && useAdministrator) ? "若出现系统弹窗，请本人授权；处理结束前请勿退出。" : "正在备份、处理或核对结果，请勿移动或更新目标应用。" }
        switch outcome {
        case .success(.operation): return ActionFeedback.operationSuccessDetail(hasBackup: backup != nil)
        case .success(.administratorSelfTest): return "只验证了助手自己的测试应用，未处理当前选择。"
        case .information: return "检查结束不代表应用安全或可以运行，请查看完整日志。"
        default: return hasTarget ? "" : "可拖入 .app、输入路径或使用选择按钮。"
        }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            VStack(alignment: .leading, spacing: 16) {
                targetSection
                optionsSection
                if busy || outcome != .idle { feedbackSection }
                Label(action == .bypass
                      ? "仅处理可信应用。此操作不检测恶意软件，也不保证能打开。"
                      : "重签名可能影响权限、钥匙串、插件和更新，不能替代 Apple 公证。",
                      systemImage: "info.circle")
                    .font(.system(size: 12)).foregroundStyle(UtilityPalette.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }.padding(.horizontal, 20).padding(.bottom, 16)
            Divider()
            actionFooter.padding(.horizontal, 20).padding(.vertical, 14)
        }
        .frame(minWidth: 460, idealWidth: 500, maxWidth: 560)
        .fixedSize(horizontal: false, vertical: true)
        .foregroundStyle(UtilityPalette.foreground)
        .background(UtilityPalette.background)
        .defaultFocus($pathFocused, false)
        .task(id: path) {
            targetIcon = nil
            guard hasTarget, url.pathExtension.lowercased() == "app", url.path.hasPrefix("/") else { return }
            do { try await Task.sleep(for: .milliseconds(150)) } catch { return }
            targetIcon = NSWorkspace.shared.icon(forFile: url.path)
        }
        .background(WindowGuard(busy: busy).frame(width: 0, height: 0))
        .onChange(of: makeBackup) { _, _ in resetResult() }
        .onChange(of: path) { _, _ in resetResult() }
        .onChange(of: action) { _, _ in resetResult() }
        .onChange(of: administrator) { _, _ in resetResult() }
        .onChange(of: directBypass) { _, _ in resetResult() }
        .onChange(of: showLog) { _, _ in logCopied = false }
        .sheet(isPresented: $confirm, onDismiss: {
            if confirmationDecision.consume() {
                // The confirmation button holds the exit barrier during sheet dismissal.
                // Both calls remain synchronous on MainActor; execute revalidates the target.
                setBusy(false)
                execute()
            }
        }) {
            PathConfirmationView(targetPath: url.path, actionTitle: action.title, explanation: useDirectBypass
                ? "将先备份，并核对文件内容、链接和权限，再原地移除隔离，包括链接自身的属性。不提权、不重签名、不置换目录。请关闭目标和更新器；权限不足或内容变化时停止并保留备份。"
                : useAdministrator
                ? "将在受保护的暂存区备份和处理，再原子置换此应用；保留原件和会话记录。仅支持本地 APFS 的 /Applications 应用。需要你本人完成系统授权。"
                : (makeBackup ? "修改前将复制备份，并检查源文件是否变化；这不是原子快照。" : "你已关闭备份，修改无法由本工具自动撤销。") + "\n以当前用户身份执行，不自动提权。", accept: {
                    confirmationDecision.accepted = true
                    setBusy(true)
                    confirm = false
                }, cancel: {
                    confirmationDecision.accepted = false
                    confirm = false
                })
        }
        .alert(errorTitle, isPresented: Binding(get: { errorMessage != nil }, set: { if !$0 { errorMessage = nil } })) {
            Button("好", role: .cancel) { errorMessage = nil }
        } message: { Text(errorMessage ?? "") }
        .alert("目标应用正在运行", isPresented: $showQuitPrompt, presenting: quitPrompt) { prompt in
            Button("取消", role: .cancel) { quitPrompt = nil }
            Button("退出并继续", role: .destructive) { quitAndContinue(prompt) }
        } message: { prompt in
            Text("\(prompt.target.lastPathComponent) 必须退出才能执行\(prompt.action.title)。AppLift 会请求正常退出，确认退出后自动继续。若目标应用询问是否保存，请先处理未保存的内容。")
        }
        .sheet(isPresented: $showLog) { logSheet }
    }
    private var header: some View {
        HStack(spacing: 8) {
            Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 32, height: 32).accessibilityHidden(true)
            Text("AppLift").font(.system(size: 18, weight: .semibold)).accessibilityAddTraits(.isHeader)
            Spacer()
            Button { confirmSelfTest = true } label: {
                Label(administratorTested ? "自检已通过" : "管理员自检", systemImage: administratorTested ? "checkmark.shield" : "shield").padding(.horizontal, 6).frame(minHeight: 28)
            }.foregroundStyle(administratorTested ? UtilityPalette.success : UtilityPalette.secondary)
                .disabled(interactionLocked || !PrivilegedExecutor.isAvailable)
                .help("仅在助手自己的测试应用上验证管理员功能")
                .confirmationDialog("运行受限管理员助手自检？", isPresented: $confirmSelfTest, titleVisibility: .visible) {
                    Button("开始自检并请求系统授权") { runAdministratorSelfTest() }
                    Button("取消", role: .cancel) {}
                } message: { Text("只创建并处理助手自己的测试应用，不修改你已有的应用。需要你本人在 macOS 系统弹窗中完成授权。") }
            Button { showLog = true } label: { Label("日志", systemImage: "doc.text").padding(.horizontal, 6).frame(minHeight: 28) }
                .help("查看完整操作日志").accessibilityLabel("查看操作日志")
                .keyboardShortcut("l", modifiers: .command)
        }.buttonStyle(.borderless).font(.system(size: 12)).padding(.horizontal, 20).padding(.top, 2).padding(.bottom, 14)
    }
    private var targetSection: some View {
        HStack(spacing: 12) {
            Group {
                if let targetIcon {
                    Image(nsImage: targetIcon).resizable()
                } else {
                    Image(systemName: targeted ? "arrow.down.circle.fill" : "square.and.arrow.down")
                        .font(.system(size: 24, weight: .medium)).foregroundStyle(UtilityPalette.accent)
                }
            }.frame(width: 44, height: 44).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 5) {
                Text(hasTarget ? url.lastPathComponent : "将应用拖到这里")
                    .font(.system(size: 15, weight: .semibold)).lineLimit(1).truncationMode(.middle)
                    .accessibilityLabel(hasTarget ? "目标应用：" + url.path : "要处理的应用")
                TextField("", text: $path)
                    .overlay(alignment: .leading) {
                        if path.isEmpty || !pathFocused {
                            Text(path.isEmpty ? "或在此输入 .app 路径" : path)
                                .lineLimit(1).truncationMode(.middle).foregroundStyle(UtilityPalette.secondary)
                                .allowsHitTesting(false).accessibilityHidden(true)
                        }
                    }
                    .textFieldStyle(.plain).font(.system(size: 12)).focused($pathFocused)
                    .foregroundStyle(pathFocused ? UtilityPalette.foreground : Color.clear)
                    .accessibilityLabel("应用路径").disabled(interactionLocked)
                    .help(hasTarget ? url.path : "输入或粘贴应用的完整路径")
                    .onSubmit { pathFocused = false }
            }.frame(maxWidth: .infinity, alignment: .leading)
            if hasTarget {
                Button { path = ""; pathFocused = false } label: {
                    Image(systemName: "xmark.circle.fill").frame(width: 22, height: 28)
                }.buttonStyle(.borderless).foregroundStyle(.secondary)
                    .help("清除选择").accessibilityLabel("清除选择").disabled(interactionLocked)
            }
            Button(hasTarget ? "更换…" : "选择应用…", action: choose)
                .buttonStyle(UtilityPrimaryButtonStyle(prominent: !hasTarget)).fixedSize()
                .disabled(interactionLocked).keyboardShortcut("o", modifiers: .command)
        }.padding(16)
            .background(UtilityPalette.accent.opacity(targeted ? 0.16 : hasTarget ? 0.045 : 0.07), in: RoundedRectangle(cornerRadius: 14))
            .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(
                UtilityPalette.accent.opacity(targeted || pathFocused ? 0.9 : 0.42),
                style: StrokeStyle(lineWidth: targeted ? 2 : 1, dash: hasTarget || targeted ? [] : [5, 4])))
            .dropDestination(for: URL.self) { urls, _ in
                guard !interactionLocked, urls.count == 1, let value = urls.first else { return false }
                pathFocused = false; path = value.path; return true
            } isTargeted: { targeted = $0 }
    }
    private var optionsSection: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("处理方式").fontWeight(.medium)
                Spacer()
                Picker("处理方式", selection: $action) {
                    Text("移除隔离").tag(AssistantAction.bypass)
                    Text("重签名").tag(AssistantAction.resign)
                }.pickerStyle(.segmented).labelsHidden().frame(width: 210)
                    .accessibilityLabel("处理方式")
            }
            Text(description).font(.system(size: 12)).foregroundStyle(UtilityPalette.secondary).padding(.top, 6)
            Divider().padding(.vertical, 12)
            HStack(spacing: 18) {
                if action == .bypass {
                    Toggle("原地处理", isOn: $directBypass)
                        .help("使用当前用户权限，先备份再原地移除隔离并复核内容，不置换目录")
                }
                if !useDirectBypass {
                    Toggle("管理员授权", isOn: $administrator)
                        .disabled(!PrivilegedExecutor.isAvailable).accessibilityLabel("受限管理员助手")
                        .help("仅支持本地 /Applications；整个 AppLift 仍以普通用户运行")
                }
                Spacer(minLength: 0)
                if forceBackup {
                    Label("自动备份", systemImage: "lock.fill").foregroundStyle(UtilityPalette.secondary)
                        .help("当前模式强制备份并保留失败现场")
                } else {
                    Toggle("操作前备份", isOn: $makeBackup).help("建议保持开启，重签名无法自动撤销")
                }
            }.toggleStyle(.checkbox)
            Text(useDirectBypass ? "以当前用户身份处理并复核内容。关闭后可选管理员授权。"
                 : useAdministrator ? "需要系统授权，仅支持本地 /Applications 中的应用。"
                 : makeBackup ? "使用当前用户权限，修改前创建备份。" : "已关闭备份，修改后无法自动撤销。")
                .font(.system(size: 12)).foregroundStyle(!forceBackup && !makeBackup ? UtilityPalette.failure : UtilityPalette.secondary)
                .fixedSize(horizontal: false, vertical: true).padding(.top, 6)
        }.font(.system(size: 13)).disabled(interactionLocked).padding(15)
            .background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 12))
            .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.primary.opacity(0.09)))
    }
    private var feedbackSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            FeedbackStatusView(title: feedbackTitle, detail: feedbackDetail, tone: presentation.tone, busy: busy) { showLog = true }
            if !busy, let backup {
                Button { NSWorkspace.shared.activateFileViewerSelecting([backup]) } label: {
                    Label(backupIsAdministratorReceipt ? "查看管理员回执" : "在 Finder 中查看备份", systemImage: "folder")
                }.buttonStyle(.link).font(.system(size: 12)).foregroundStyle(UtilityPalette.accent)
            }
        }
    }
    private var actionFooter: some View {
        let canOpen = completedTargetURL != nil && presentation.offersOpenApplication
        return HStack(spacing: 10) {
            Button(action: inspect) { Label("检查状态", systemImage: "magnifyingglass") }
                .buttonStyle(UtilityPrimaryButtonStyle(prominent: false))
                .disabled(!hasTarget || interactionLocked)
                .help("只读取应用的签名和隔离状态")
            Spacer(minLength: 0)
            Button(action: requestOperation) {
                HStack(spacing: 7) {
                    if !busy { Image(systemName: action == .bypass ? "lock.open" : "signature") }
                    Text(presentation.primaryTitle)
                }
            }.buttonStyle(UtilityPrimaryButtonStyle(prominent: !canOpen)).disabled(!presentation.primaryEnabled || openingApplication)
                .keyboardShortcut(canOpen || pathFocused ? nil : .defaultAction)
                .help(!hasTarget ? "请先选择一个 .app 应用" : interactionLocked ? "当前任务尚未结束，不能重复执行" : presentation.requiresConfirmation ? "检查目标后显示重签名确认" : "点击后检查目标并直接移除隔离，不再显示二次确认")
            if canOpen {
                Button(action: openCompletedApplication) {
                    HStack(spacing: 6) {
                        if openingApplication { ProgressView().controlSize(.small) }
                        else { Image(systemName: "arrow.up.forward.app") }
                        Text(openingApplication ? "正在打开…" : "打开应用")
                    }
                }.buttonStyle(UtilityPrimaryButtonStyle()).disabled(interactionLocked)
                    .accessibilityIdentifier("open-completed-application")
                    .help("打开刚刚处理成功的应用；是否允许启动仍由 macOS 判断")
            }
        }
    }
    private var logSheet: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label("操作日志", systemImage: "doc.text").font(.title3.bold())
            ScrollView { Text(log).font(.system(size: 12, design: .monospaced)).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }
                .padding(12).frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 8))
            HStack {
                Button {
                    NSPasteboard.general.clearContents()
                    logCopied = NSPasteboard.general.setString(log, forType: .string)
                } label: { Label(logCopied ? "已复制" : "复制日志", systemImage: logCopied ? "checkmark" : "doc.on.doc") }
                    .buttonStyle(.bordered).foregroundStyle(logCopied ? UtilityPalette.success : UtilityPalette.foreground)
                Spacer()
                Button("完成") { showLog = false }.keyboardShortcut(.cancelAction)
            }
        }.padding(20).frame(width: 436, height: 352).background(UtilityPalette.background)
    }
    private func resetResult() {
        outcome = .idle; failureSummary = nil; backup = nil; completedTargetURL = nil; status = "请选择需要处理的应用程序"
    }
    private func openCompletedApplication() {
        guard !interactionLocked, presentation.offersOpenApplication, let target = completedTargetURL else { return }
        openingApplication = true
        Task {
            defer { openingApplication = false }
            do {
                try AppService.validate(target)
                let configuration = NSWorkspace.OpenConfiguration()
                configuration.activates = true
                _ = try await NSWorkspace.shared.openApplication(at: target, configuration: configuration)
                log += "\n已向 macOS 请求打开：\(target.path)\n"
            } catch {
                // Opening is a separate action: do not turn a verified operation into a failure.
                errorTitle = "应用未能打开"
                errorMessage = "处理已完成，但 macOS 未能打开该应用。\n" + error.localizedDescription
                log += "\n打开应用失败：\(error.localizedDescription)\n"
            }
        }
    }
    private func choose() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.applicationBundle]; panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.message = "请选择你确认来源可信的应用。执行操作会直接修改所选应用。"
        if panel.runModal() == .OK, let value = panel.url { pathFocused = false; path = value.path }
    }
    private func checkTarget() throws -> URL {
        try AppService.requireUnprivilegedUser(geteuid())
        if useAdministrator { try PrivilegedRequest.validateTargetPath(url.path) }
        try AppService.validateOperationTarget(url)
        let target = url.resolvingSymlinksInPath()
        guard target.path != Bundle.main.bundleURL.resolvingSymlinksInPath().path else {
            throw NSError(domain: "AppLift", code: 10, userInfo: [NSLocalizedDescriptionKey: "不能处理正在运行的 AppLift 自身。"])
        }
        return target
    }
    private func reportFailure(_ error: Error, activity: WorkActivity, status message: String) {
        completedTargetURL = nil; errorTitle = "操作未完成"
        outcome = .failure(activity)
        failureSummary = error.localizedDescription.split(whereSeparator: \.isNewline).last.map(String.init) ?? error.localizedDescription
        status = message; log += "\n失败：\(error.localizedDescription)"; errorMessage = error.localizedDescription
    }
    private func requestOperation() {
        guard !interactionLocked, !confirm, !showQuitPrompt else { return }
        guard presentation.requiresConfirmation else { execute(); return }
        do {
            _ = try checkTarget()
            confirmationDecision.accepted = false; confirm = true
        }
        catch { log = "目标：\(url.path)\n功能：\(action.title)\n阶段：执行前检查\n"; reportFailure(error, activity: .operation, status: "无法开始 · 请检查所选应用") }
    }
    private func setBusy(_ value: Bool, activity: WorkActivity = .operation) {
        if value { workActivity = activity; outcome = .idle; failureSummary = nil; completedTargetURL = nil }
        busy = value; AppDelegate.operationInProgress = value
    }
    private func verifyContinuation(_ prompt: QuitPrompt, canonical: URL) throws {
        guard url == prompt.target, action == prompt.action, executionRoute == prompt.route,
              makeBackup == prompt.backup, canonical.path == prompt.canonical.path,
              try FileIdentity.read(canonical) == prompt.identity else { throw TargetQuit.changedTarget }
    }
    private func quitAndContinue(_ prompt: QuitPrompt) {
        guard !interactionLocked, quitPrompt != nil else { return }
        quitPrompt = nil
        do { try verifyContinuation(prompt, canonical: checkTarget()) }
        catch { reportFailure(error, activity: .operation, status: "检查失败 · 未开始修改"); return }
        setBusy(true)
        backup = nil
        status = "正在等待目标应用正常退出…"
        log = "目标：\(prompt.target.path)\n功能：\(prompt.action.title)\n阶段：等待目标应用退出\n"
        Task {
            for app in prompt.applications where !app.isTerminated {
                guard app.bundleURL?.resolvingSymlinksInPath().path == prompt.canonical.path else { continue }
                log += "正常退出请求（PID \(app.processIdentifier)）：\(app.terminate() ? "已发送" : "未能发送")\n"
            }
            do {
                try await TargetQuit.wait {
                    prompt.applications.contains { !$0.isTerminated } ||
                        !TargetQuit.applications(at: prompt.canonical.path).isEmpty
                }
                setBusy(false)
                execute(continuing: prompt)
            } catch {
                setBusy(false)
                reportFailure(error, activity: .operation, status: "未能继续 · 未开始修改")
            }
        }
    }
    private func execute(continuing prompt: QuitPrompt? = nil) {
        guard !interactionLocked else { return }
        if prompt == nil { log = "目标：\(url.path)\n功能：\(action.title)\n阶段：执行前检查\n" }
        do {
            let canonical = try checkTarget()
            if let prompt { try verifyContinuation(prompt, canonical: canonical) }
            let running = TargetQuit.applications(at: canonical.path)
            if !running.isEmpty {
                guard prompt == nil else { throw TargetQuit.stillRunning }
                quitPrompt = QuitPrompt(target: url, canonical: canonical, identity: try FileIdentity.read(canonical),
                                        action: action, route: executionRoute, backup: makeBackup, applications: running)
                showQuitPrompt = true
                return
            }
        } catch { reportFailure(error, activity: .operation, status: "检查失败 · 未开始修改"); return }
        let target = url; let operation = action; let saveBackup = makeBackup; let elevate = useAdministrator; let direct = useDirectBypass
        setBusy(true); backup = nil; backupIsAdministratorReceipt = false
        status = direct ? "正在备份并核对文件与链接内容…" : saveBackup ? "正在复制备份并检查源文件是否变化…" : "正在执行操作…"
        if prompt == nil { log = "目标：\(target.path)\n功能：\(operation.title)\n" }
        else { log += "目标已退出，重新检查通过。\n" }
        log += "执行：\(direct ? "原地处理，当前用户、强制备份" : elevate ? "受限管理员事务助手" : "当前用户，无自动提权")\n"
        Task {
            do {
                if direct {
                    let directory = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/AppLift/Backups")
                    let result = try await Task.detached { try AppService.bypassDirectly(target, backupDirectory: directory) }.value
                    backup = result.backupURL
                    log += result.log; completedTargetURL = target; outcome = .success(.operation)
                    status = "原地隔离已清除 · 内容、链接与身份复核通过"
                    setBusy(false)
                    return
                }
                if elevate {
                    status = "等待系统授权并运行受限事务…"
                    let request = try PrivilegedRequest.capture(operation, target: target)
                    let receipt = try await Task.detached { try PrivilegedExecutor.execute(request) }.value
                    if let path = receipt.receiptPath { backup = URL(fileURLWithPath: path); backupIsAdministratorReceipt = true }
                    log += receipt.log; completedTargetURL = target; outcome = .success(.operation)
                    status = "管理员事务已提交 · 身份与结果复核通过"
                    setBusy(false)
                    return
                }
                let expected: TargetSnapshot
                if saveBackup {
                    let directory = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/AppLift/Backups")
                    let saved = try await Task.detached { try AppService.createBackupReceipt(of: target, in: directory) }.value
                    backup = saved.url; expected = saved.source; log += "备份：\(saved.url.path)\n"
                } else {
                    expected = try await Task.detached { try AppService.snapshot(target) }.value
                }
                status = "正在执行操作并复核…"
                let report = try await Task.detached { try AppService.apply(operation, to: target, expected: expected) }.value
                log += report; completedTargetURL = target; outcome = .success(.operation)
                status = operation == .bypass ? "隔离属性已移除 · 复核通过" : "重签名完成 · 签名完整性复核通过"
            } catch {
                let directError = error as? DirectBypassFailure
                if let retained = directError?.backupURL { backup = retained }
                let modified = directError?.mutationPossible ?? (error as? OperationFailure)?.mutationPossible ?? false
                reportFailure(error, activity: .operation, status: modified ? "操作未完成 · 目标可能部分修改" : directError != nil ? "操作未完成 · 未移除源隔离属性" : "准备或检查失败 · 未启动修改命令")
            }
            setBusy(false)
        }
    }
    private func runAdministratorSelfTest() {
        guard !interactionLocked else { return }
        setBusy(true, activity: .administratorSelfTest); administratorTested = false
        status = "等待授权并执行管理员自检…"
        log = "开始受限管理员自检：仅创建并处理助手自己的测试应用。\n"
        Task {
            do {
                let request = PrivilegedRequest.selfTest()
                let receipt = try await Task.detached { try PrivilegedExecutor.execute(request) }.value
                administratorTested = true; outcome = .success(.administratorSelfTest)
                status = "管理员自检通过 · 隔离、签名和置换已验证"
                log += receipt.log
            } catch { reportFailure(error, activity: .administratorSelfTest, status: "管理员自检未完成") }
            setBusy(false); showLog = true
        }
    }
    private func inspect() {
        guard !interactionLocked else { return }
        do { try AppService.validate(url) }
        catch { reportFailure(error, activity: .inspection, status: "检查未开始 · 应用无效"); return }
        let target = url; setBusy(true, activity: .inspection); status = "正在检查签名与隔离状态…"
        Task {
            let report = await Task.detached {
                var text = "目标：\(target.path)\n此检查不是恶意软件扫描。\n"
                let checks = [("签名完整性", "/usr/bin/codesign", ["--verify", "--deep", "--strict", "--verbose=2", target.path]),
                              ("签名信息", "/usr/bin/codesign", ["-d", "--verbose=2", target.path]),
                              ("顶层下载隔离", "/usr/bin/xattr", ["-p", "com.apple.quarantine", target.path]),
                              ("Gatekeeper 评估", "/usr/sbin/spctl", ["--assess", "--type", "execute", "--verbose=2", target.path])]
                for (name, command, arguments) in checks {
                    do {
                        let result = try AppService.command(command, arguments, timeout: 45)
                        text += "\n[\(name) exit=\(result.0)]\n\(result.1)"
                    } catch { text += "\n[\(name) 未能完成]\n\(error.localizedDescription)\n" }
                }
                return text
            }.value
            log = report; outcome = .information; status = "状态检查结束 · 详细结果见日志"; setBusy(false); showLog = true
        }
    }
}
