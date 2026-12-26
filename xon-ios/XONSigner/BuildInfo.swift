import Foundation

/// Build-time identity stamped by scripts/build-ios.sh.
/// Regenerated on every `./scripts/build-ios.sh` run; the checked-in
/// defaults keep plain `xcodebuild` invocations working.
enum BuildInfo {
    static let gitCommit: String = "5b5b7ae"
    static let gitDirty: Bool = true
    static let rustcVersion: String = "1.98.1"
    static let xonCoreVersion: String = "0.1.0"
}
