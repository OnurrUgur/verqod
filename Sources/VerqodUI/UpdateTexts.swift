import Foundation
import Verqod

/// Every sentence of the window. English and Turkish are included; for another
/// language, change the values of a copy and pass it to `VerqodUpdateWindow`.
///
/// `%@` stands for a name, version or size. They are filled in the order of the
/// English text; one that is left out is skipped, and any other `%` is shown as it is.
public struct UpdateTexts: Sendable {
    public var title = "Software Update"
    public var checking = "Looking for a new version…"
    public var upToDate = "%@ is up to date."
    public var updatesOff = "Updates are off because the last one was not finished. Quit %@ and open it again to finish it."
    public var available = "%@ %@ is available."
    public var details = "You have version %@. The download is %@."
    public var restartNote = "%@ will save its data, quit and open again."
    public var needsNewerOS = "The new version needs macOS %@ or later."
    public var releaseNotes = "What’s New"
    public var setupNeeded = "Updates need a one-time setup on this Mac. macOS will ask you to approve it. It protects you from being given an old version."
    public var repairNeeded = "Update protection on this Mac needs a repair. macOS will ask you to approve it."
    public var approvalMissing = "The setup was not finished, and nothing was changed. Try again and approve the request from macOS."
    public var downloading = "Downloading…"
    public var finishingWork = "Finishing your work…"
    public var verifying = "Checking the new version. This can take a few minutes."
    public var cancelling = "Stopping safely…"
    public var restarting = "Restarting…"

    public var install = "Install and Restart"
    public var setUpAndInstall = "Set Up and Install"
    public var repairAndInstall = "Repair and Install"
    public var later = "Later"
    public var skip = "Skip This Version"
    public var cancel = "Cancel"
    public var close = "Close"
    public var retry = "Try Again"
    public var quit = "Quit"
    public var downloadPage = "Open Download Page"

    public var checkFailed = "The update information could not be loaded. Check your connection and try again."
    public var failed = "The update could not be installed. Nothing was changed."
    public var protectionUnavailable = "Update protection is not available on this Mac. Nothing was changed. You can download the new version yourself."
    public var manualDownload = "This copy can’t replace itself. Please download the new version and put it in your Applications folder."
    public var workDidNotFinish = "%@ was still busy, so the update was postponed. Nothing was changed."
    public var couldNotSave = "Your data could not be saved safely, so nothing was installed."
    public var cancelled = "The update was cancelled. Nothing was changed."
    public var outcomeUnknown = "The update did not finish. Quit %@ and open it again."

    public var keptPreviousVersion = "The last update was interrupted. You still have version %@, and nothing was lost."
    public var finishedUpdate = "The last update was interrupted, but it is complete now. You have version %@."

    public var recovery = "The last update was not finished. Your data was not changed."
    public var recoveryOtherCopy = "An update of another copy of %@ was not finished. Your data was not changed. Open that copy once, or delete it: %@"
    public var openWithoutUpdating = "Open Without Updating"
    public var verifyAndFinish = "Verify and Finish"
    public var recoveryBusy = "The update is still running. Try again in a moment."
    public var recoveryDone = "Done. Quit %@ and open it again."
    public var recoveryFailed = "This copy could not be verified. Download the app again, put it in your Applications folder and open it."

    public init() {}

    /// Turkish when it is the user's first language, otherwise English.
    public static func preferred(_ languages: [String] = Locale.preferredLanguages) -> UpdateTexts {
        languages.first?.hasPrefix("tr") == true ? .turkish : UpdateTexts()
    }

    public static let turkish: UpdateTexts = {
        var t = UpdateTexts()
        t.title = "Yazılım Güncelleme"
        t.checking = "Yeni sürüm aranıyor…"
        t.upToDate = "%@ güncel."
        t.updatesOff = "Son güncelleme tamamlanmadığı için güncellemeler kapalı. Tamamlamak için %@ uygulamasını kapatıp yeniden aç."
        t.available = "%@ %@ hazır."
        t.details = "Sendeki sürüm %@. İndirme boyutu %@."
        t.restartNote = "%@ verilerini kaydedip kapanacak ve yeniden açılacak."
        t.needsNewerOS = "Yeni sürüm için macOS %@ veya sonrası gerekiyor."
        t.releaseNotes = "Yenilikler"
        t.setupNeeded = "Güncellemeler için bu Mac’te bir kez kurulum gerekiyor. macOS onayını isteyecek. Bu koruma, sana eski bir sürüm verilmesini önler."
        t.repairNeeded = "Bu Mac’teki güncelleme korumasının onarılması gerekiyor. macOS onayını isteyecek."
        t.approvalMissing = "Kurulum tamamlanmadı, hiçbir şey değişmedi. Yeniden dene ve macOS’in isteğini onayla."
        t.downloading = "İndiriliyor…"
        t.finishingWork = "Açık işlerin bitmesi bekleniyor…"
        t.verifying = "Yeni sürüm kontrol ediliyor. Birkaç dakika sürebilir."
        t.cancelling = "Güvenli biçimde durduruluyor…"
        t.restarting = "Yeniden başlatılıyor…"
        t.install = "Yükle ve Yeniden Başlat"
        t.setUpAndInstall = "Kur ve Yükle"
        t.repairAndInstall = "Onar ve Yükle"
        t.later = "Sonra"
        t.skip = "Bu Sürümü Atla"
        t.cancel = "Vazgeç"
        t.close = "Kapat"
        t.retry = "Yeniden Dene"
        t.quit = "Çık"
        t.downloadPage = "İndirme Sayfasını Aç"
        t.checkFailed = "Güncelleme bilgisi alınamadı. Bağlantını kontrol edip yeniden dene."
        t.failed = "Güncelleme yüklenemedi. Hiçbir şey değişmedi."
        t.protectionUnavailable = "Güncelleme koruması bu Mac’te kullanılamıyor. Hiçbir şey değişmedi. Yeni sürümü kendin indirebilirsin."
        t.manualDownload = "Bu kopya kendini yenileyemiyor. Yeni sürümü indirip Uygulamalar klasörüne koy."
        t.workDidNotFinish = "%@ hâlâ meşguldü, bu yüzden güncelleme ertelendi. Hiçbir şey değişmedi."
        t.couldNotSave = "Verilerin güvenle kaydedilemedi, bu yüzden hiçbir şey yüklenmedi."
        t.cancelled = "Güncelleme iptal edildi. Hiçbir şey değişmedi."
        t.outcomeUnknown = "Güncelleme tamamlanmadı. %@ uygulamasını kapatıp yeniden aç."
        t.keptPreviousVersion = "Son güncelleme yarıda kaldı. Sürümün hâlâ %@, hiçbir şey kaybolmadı."
        t.finishedUpdate = "Son güncelleme yarıda kalmıştı, şimdi tamamlandı. Sürümün %@."
        t.recovery = "Son güncelleme tamamlanmadı. Verilerin değişmedi."
        t.recoveryOtherCopy = "%@ uygulamasının başka bir kopyasının güncellemesi tamamlanmadı. Verilerin değişmedi. O kopyayı bir kez aç veya sil: %@"
        t.openWithoutUpdating = "Güncellemeden Aç"
        t.verifyAndFinish = "Doğrula ve Tamamla"
        t.recoveryBusy = "Güncelleme hâlâ sürüyor. Birazdan yeniden dene."
        t.recoveryDone = "Tamam. %@ uygulamasını kapatıp yeniden aç."
        t.recoveryFailed = "Bu kopya doğrulanamadı. Uygulamayı yeniden indir, Uygulamalar klasörüne koy ve aç."
        return t
    }()

    func explain(_ problem: VerqodUpdater.Problem, app: String) -> String {
        switch problem {
        case .protectionNotSetUp: return setupNeeded
        case .protectionNeedsRepair: return repairNeeded
        case .protectionUnavailable: return protectionUnavailable
        case .manualDownloadNeeded: return manualDownload
        case .workDidNotFinish: return workDidNotFinish.filled(app)
        case .couldNotSave: return couldNotSave
        case .cancelled: return cancelled
        case .outcomeUnknown: return outcomeUnknown.filled(app)
        case .busy, .notReady, .failed: return failed
        }
    }
}

extension String {
    /// Unlike `String(format:)`, it can't read values that were not given.
    func filled(_ values: String...) -> String {
        var parts = components(separatedBy: "%@"), result = parts.removeFirst(), rest = values[...]
        for part in parts { result += (rest.popFirst() ?? "") + part }
        return result
    }
}
