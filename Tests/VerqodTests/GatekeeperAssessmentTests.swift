import Foundation
import XCTest
@testable import Verqod

final class GatekeeperAssessmentTests: XCTestCase {
    func testAssessmentNeedsBothSystemChecksAndExactNotarizationSource() throws {
        let app=URL(fileURLWithPath:"/tmp/Test.app")
        var calls:[String]=[]
        try NotarizedApplicationVerifier.assess(app) { executable,args in
            calls.append(executable)
            if executable=="/usr/bin/syspolicy_check" { return (0,"ready") }
            return (0,"/tmp/Test.app: accepted\nsource=Notarized Developer ID\n")
        }
        XCTAssertEqual(calls,["/usr/bin/syspolicy_check","/usr/sbin/spctl"])
        XCTAssertThrowsError(try NotarizedApplicationVerifier.assess(app) { _,_ in (1,"rejected") })
        XCTAssertThrowsError(try NotarizedApplicationVerifier.assess(app) { executable,_ in
            executable=="/usr/bin/syspolicy_check" ? (0,"ready") : (0,"source=Developer ID\n")
        })
        XCTAssertThrowsError(try NotarizedApplicationVerifier.assess(app) { executable,_ in
            executable=="/usr/bin/syspolicy_check" ? (0,"ready") : (0,"source=Notarized Developer ID\nunrelated\nsource=Unknown")
        })
    }
}
