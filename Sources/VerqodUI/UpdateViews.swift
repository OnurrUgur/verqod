import SwiftUI
import Verqod

struct UpdateView: View {
    @ObservedObject var model: UpdateModel
    @ObservedObject var updater: VerqodUpdater
    let close: () -> Void
    private var texts: UpdateTexts { model.texts }

    init(model: UpdateModel, close: @escaping () -> Void) { self.model = model; updater = model.updater; self.close = close }

    var body: some View {
        HStack(alignment: .top, spacing: 16) {
            Image(nsImage: NSApplication.shared.applicationIconImage).resizable().frame(width: 56, height: 56).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 12) {
                content
                HStack { Spacer(); buttons }
            }
        }
        .padding(20)
        .frame(width: 500)
    }

    @ViewBuilder private var content: some View {
        switch model.screen {
        case .checking: heading(texts.checking); ProgressView().progressViewStyle(.linear).accessibilityLabel(texts.checking)
        case .upToDate: heading(texts.upToDate.filled(model.app)); note(model.installedVersion)
        case .needsNewerOS(let version): heading(texts.needsNewerOS.filled(version))
        case .checkFailed: message(texts.checkFailed)
        case .updatesOff: message(texts.updatesOff.filled(model.app))
        case .offer:
            if let offer = model.offer {
                heading(texts.available.filled(model.app, offer.version))
                note(texts.details.filled(model.installedVersion, Int64(clamping: offer.downloadBytes).formatted(.byteCount(style: .file))))
                note(texts.restartNote.filled(model.app))
                if let link = model.releaseNotes?(offer) { Link(texts.releaseNotes, destination: link) }
            }
        case .setup: message(model.approvalMissing ? texts.approvalMissing : texts.setupNeeded)
        case .repair: message(model.approvalMissing ? texts.approvalMissing : texts.repairNeeded)
        case .problem(let problem): message(texts.explain(problem, app: model.app))
        case .working:
            heading(status)
            if updater.phase == .downloading, let part = updater.downloadProgress {
                ProgressView(value: part).accessibilityLabel(status)
            } else { ProgressView().progressViewStyle(.linear).accessibilityLabel(status) }
        }
    }
    private var status: String {
        switch updater.phase {
        case .downloading: return texts.downloading
        case .finishingWork: return texts.finishingWork
        case .verifying: return texts.verifying
        case .cancelling: return texts.cancelling
        case .restarting: return texts.restarting
        case .idle, .checking, .recovery: return texts.checking
        }
    }

    @ViewBuilder private var buttons: some View {
        switch model.screen {
        case .checking: Button(texts.close, action: close).keyboardShortcut(.cancelAction)
        case .upToDate, .updatesOff: Button(texts.close, action: close).keyboardShortcut(.defaultAction)
        case .needsNewerOS: download; Button(texts.close, action: close).keyboardShortcut(.defaultAction)
        case .checkFailed:
            Button(texts.close, action: close).keyboardShortcut(.cancelAction)
            Button(texts.retry) { Task { await model.check() } }.keyboardShortcut(.defaultAction)
        case .offer:
            Button(texts.skip) { model.skip(); close() }
            Button(texts.later, action: close).keyboardShortcut(.cancelAction)
            Button(texts.install) { Task { await model.install() } }.keyboardShortcut(.defaultAction)
        case .setup, .repair:
            Button(texts.later, action: close).keyboardShortcut(.cancelAction)
            Button(model.screen == .repair ? texts.repairAndInstall : texts.setUpAndInstall) { Task { await model.setUpAndInstall() } }.keyboardShortcut(.defaultAction)
        case .working: Button(texts.cancel) { updater.cancel() }.keyboardShortcut(.cancelAction).disabled(!updater.phase.canCancel)
        case .problem(.outcomeUnknown): Button(texts.quit) { NSApplication.shared.terminate(nil) }.keyboardShortcut(.defaultAction)
        case .problem(let problem):
            if problem != .cancelled { download }
            Button(texts.close, action: close).keyboardShortcut(.defaultAction)
        }
    }
    private var download: some View { Button(texts.downloadPage) { NSWorkspace.shared.open(updater.manualDownload) } }
    private func heading(_ text: String) -> some View { Text(text).font(.headline).fixedSize(horizontal: false, vertical: true) }
    private func message(_ text: String) -> some View { Text(text).fixedSize(horizontal: false, vertical: true) }
    private func note(_ text: String) -> some View { Text(text).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
}

struct RecoveryView: View {
    @ObservedObject var model: RecoveryModel

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(model.message).fixedSize(horizontal: false, vertical: true)
            if model.isWorking { ProgressView().progressViewStyle(.linear).accessibilityLabel(model.texts.verifyAndFinish) }
            HStack {
                Spacer()
                if model.isDone {
                    Button(model.texts.quit) { NSApplication.shared.terminate(nil) }.keyboardShortcut(.defaultAction)
                } else {
                    Button(model.texts.downloadPage) { NSWorkspace.shared.open(model.updater.manualDownload) }
                    Button(model.texts.verifyAndFinish) { Task { await model.finish() } }
                    Button(model.texts.openWithoutUpdating) { model.openWithoutUpdating() }.keyboardShortcut(.defaultAction)
                }
            }.disabled(model.isWorking)
        }
        .padding(20)
        .frame(width: 520)
    }
}
