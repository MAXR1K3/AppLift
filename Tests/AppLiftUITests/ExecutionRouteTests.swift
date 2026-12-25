import XCTest
@testable import AppLift

final class ExecutionRouteTests: XCTestCase {
    func testDirectBypassDoesNotEscalateEvenIfAdministratorPreferenceIsOn() {
        XCTAssertEqual(ExecutionRoute.resolve(action: .bypass, directBypass: true, administrator: true), .directBypass)
        XCTAssertEqual(ExecutionRoute.resolve(action: .bypass, directBypass: true, administrator: false), .directBypass)
    }
    func testResignAndExplicitTransactionalModeKeepTheirPermissionSelection() {
        XCTAssertEqual(ExecutionRoute.resolve(action: .resign, directBypass: true, administrator: true), .restrictedAdministrator)
        XCTAssertEqual(ExecutionRoute.resolve(action: .resign, directBypass: true, administrator: false), .currentUser)
        XCTAssertEqual(ExecutionRoute.resolve(action: .bypass, directBypass: false, administrator: true), .restrictedAdministrator)
        XCTAssertEqual(ExecutionRoute.resolve(action: .bypass, directBypass: false, administrator: false), .currentUser)
    }
}
