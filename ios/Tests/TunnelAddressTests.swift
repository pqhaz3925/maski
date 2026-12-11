// swiftc ios/Tunnel/TunnelAddress.swift ios/Tests/TunnelAddressTests.swift -o /tmp/address-tests && /tmp/address-tests
@main
struct TunnelAddressTests {
    static func main() {
        let state = TunnelAddress()
        let x = state.requested, y = "10.90.0.3", z = "10.90.0.4"
        func apply(_ success: Bool) -> TunnelAddress.Next {
            state.complete(state.begin(), success: success)
        }

        // Initial setup errors must still fail start. A route-only error on the current
        // address is reported to the caller without tearing down the tunnel.
        precondition(apply(false) == .failed)
        precondition(apply(true) == .current)
        precondition(apply(false) == .current)

        state.request(y)
        precondition(apply(false) == .retry(milliseconds: 200))
        precondition(state.applied == x && state.requested == y)
        let retry = state.revision
        precondition(!state.request(y) && state.revision == retry)
        precondition(apply(true) == .current && state.applied == y)
        precondition(state.revision != retry)

        // The target changes while waiting for a retry, then again mid-call.
        state.request(x)
        precondition(apply(false) == .retry(milliseconds: 200))
        let staleRetry = state.revision
        state.request(z)
        precondition(state.revision != staleRetry)
        let old = state.begin()
        state.request(y)
        precondition(state.complete(old, success: true) == .applyLatest)
        precondition(state.applied == z && state.requested == y)
        precondition(apply(true) == .current && state.applied == y)

        state.request(x)
        let staleCall = state.begin()
        state.request(z)
        precondition(state.complete(staleCall, success: false) == .applyLatest)
        precondition(apply(false) == .retry(milliseconds: 200))
        precondition(apply(false) == .retry(milliseconds: 500))
        precondition(apply(false) == .failed)
        precondition(state.applied == y)
        print("Tunnel address checks passed")
    }
}
