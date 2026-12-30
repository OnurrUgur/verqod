import Foundation

/// Pure in-process admission/drain model. Each
/// accepted request holds its permit through response delivery. The owner
/// must abort a deadline-expired drain, not kill existing active requests.
/// A continuation retains admission until background cleanup completes.
public final class UpdateAdmissionGate: @unchecked Sendable {
    public struct Request: Hashable, Sendable { fileprivate let id = UUID() }
    public struct Drain: Equatable, Sendable { fileprivate let id = UUID() }
    private enum State {
        case open
        case draining(Drain)
        case sealed(Drain)
        case handedOff(Drain)
        case committed
    }
    private let mutex = NSLock()
    private var state = State.open
    private var requests = Set<Request>()
    private var continuations = Set<Request>()

    public init() {}

    public func admit() -> Request? {
        mutex.withLock {
            guard case .open = state else { return nil }
            let permit = Request()
            requests.insert(permit)
            return permit
        }
    }
    /// Only an already admitted, still-active parent may create a continuation.
    /// It is not new work: an existing phone approval may need to finish
    /// detached withdrawal/cleanup even after its CLI caller receives a reply.
    public func retainContinuation(of parent: Request) -> Request? {
        mutex.withLock {
            guard requests.contains(parent) else { return nil }
            switch state {
            case .open, .draining:
                let continuation = Request()
                continuations.insert(continuation)
                return continuation
            default: return nil
            }
        }
    }
    public func finish(_ request: Request) {
        mutex.withLock {
            _ = requests.remove(request)
            _ = continuations.remove(request)
        }
    }
    public func beginDrain() -> Drain? {
        mutex.withLock {
            guard case .open = state else { return nil }
            let ticket = Drain()
            state = .draining(ticket)
            return ticket
        }
    }
    /// Wait without blocking the caller's actor. Timeout/cancellation reopens
    /// admission while preserving every active request; no forced interruption.
    /// It waits at most 30 seconds, also when you ask for more.
    public func drain(timeoutMilliseconds:Int) async -> Drain? {
        let timeoutMilliseconds=min(timeoutMilliseconds,30_000)
        guard timeoutMilliseconds>0,!Task.isCancelled,
              let ticket=beginDrain() else{return nil}
        let deadline=DispatchTime.now().uptimeNanoseconds+UInt64(timeoutMilliseconds)*1_000_000
        while !Task.isCancelled {
            let now=DispatchTime.now().uptimeNanoseconds
            guard now<deadline else{break}
            if seal(ticket) {
                if !Task.isCancelled{return ticket}
                break
            }
            do {try await Task.sleep(nanoseconds:min(50_000_000,deadline-now))}
            catch{break}
        }
        _=cancel(ticket)
        return nil
    }
    public func seal(_ ticket: Drain) -> Bool {
        mutex.withLock {
            guard case .draining(let active) = state, active == ticket, requests.isEmpty, continuations.isEmpty else { return false }
            state = .sealed(ticket)
            return true
        }
    }
    public func cancel(_ ticket: Drain) -> Bool {
        mutex.withLock {
            switch state {
            case .draining(let active), .sealed(let active):
                guard active == ticket else { return false }
                state = .open
                return true
            default: return false
            }
        }
    }
    /// Trusted host invokes this only after independent helper identity and
    /// exact transaction authentication, not a caller-selected IPC boolean.
    /// Once handed off, ordinary cancel must not reopen request admission.
    func authorizeHandoff(_ ticket: Drain) -> Bool {
        mutex.withLock {
            guard case .sealed(let active) = state, active == ticket, requests.isEmpty, continuations.isEmpty else { return false }
            state = .handedOff(ticket)
            return true
        }
    }
    /// Only the owned-child session may construct this verified stop evidence.
    /// The exact signed helper is dead and this host is still live, so it
    /// cannot have begun the host-exit-gated installation.
    func abortVerifiedHandoff(_ stopped:VerifiedHelperStoppedBeforeHostExit)->Bool {
        mutex.withLock {
            guard case .handedOff(let ticket)=state,ticket==stopped.drain,
                  requests.isEmpty,continuations.isEmpty else{return false}
            state = .open
            return true
        }
    }
    /// Irreversible in this process. Must only be called once actual trusted
    /// helper handoff and safe termination have been established.
    func commit(_ ticket: Drain) -> Bool {
        mutex.withLock {
            guard case .handedOff(let active) = state, active == ticket, requests.isEmpty, continuations.isEmpty else { return false }
            state = .committed
            return true
        }
    }
}
