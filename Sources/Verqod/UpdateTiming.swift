/// Limits for steps whose work grows with the size of the app.
enum UpdateTiming {
    static let longestMilliseconds = 900_000
    /// One second for each 4 MB, several times what a slow supported Mac needs.
    static func extraMilliseconds(_ bytes: UInt64) -> Int { Int(clamping: min(bytes, UInt64(ArchiveLimits.ceiling)) / 4_000) }
    /// The helper's whole preparation. Host and helper compute the same value.
    static func preparationMilliseconds(_ bytes: UInt64) -> Int { min(300_000 + extraMilliseconds(bytes), longestMilliseconds) }
}
