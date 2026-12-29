/// Limits for steps whose work grows with the size of the app.
enum UpdateTiming {
    /// Every waiting function accepts at least this; one with a lower limit
    /// would refuse at once instead of waiting.
    static let longestMilliseconds = 900_000
    /// For a restarted app to load its data and report that it works.
    static let restartMilliseconds = 300_000
    /// One second for each 4 MB, several times what a slow supported Mac needs.
    static func extraMilliseconds(_ bytes: UInt64) -> Int { Int(clamping: min(bytes, UInt64(ArchiveLimits.ceiling)) / 4_000) }
    /// The helper's whole preparation. Host and helper compute the same value.
    static func preparationMilliseconds(_ bytes: UInt64) -> Int { min(300_000 + extraMilliseconds(bytes), longestMilliseconds) }
}
