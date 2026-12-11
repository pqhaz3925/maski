// Accessed on the provider's serial queue. A new instance belongs to each tunnel start.
final class TunnelAddress {
    enum Next: Equatable {
        case current
        case applyLatest
        case retry(milliseconds: Int)
        case failed
    }

    private(set) var requested = "10.90.0.2"
    private(set) var applied: String?
    private var failures = 0
    private(set) var revision = 0

    @discardableResult
    func request(_ ip: String) -> Bool {
        guard requested != ip else { return false }
        requested = ip
        failures = 0
        revision += 1
        return true
    }

    func begin() -> String {
        // Any actual apply (including one requested by the app) supersedes a delayed retry.
        revision += 1
        return requested
    }

    func complete(_ ip: String, success: Bool) -> Next {
        // Even a superseded success changes the address installed by the OS.
        if success { applied = ip }
        if applied == requested {
            failures = 0
            return .current
        }
        guard ip == requested else { return .applyLatest }
        // Keep the existing fail-fast startup. Once connected, Rust will not announce
        // the same address twice, so we must recover a failed address change here.
        guard applied != nil, failures < 2 else { return .failed }
        failures += 1
        return .retry(milliseconds: failures == 1 ? 200 : 500)
    }
}
