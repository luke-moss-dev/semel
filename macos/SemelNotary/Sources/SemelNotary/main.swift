import Darwin
import Foundation
import SemelNotaryCore
import ServiceManagement

private let launchAgentPlistName = "dev.semel.notary.plist"

private func resolveTeamID() -> String {
    if let plistTeam = Bundle.main.object(forInfoDictionaryKey: "SemelTeamID") as? String,
       WireEncoding.isValidTeamID(plistTeam) {
        return plistTeam
    }
    return ""
}

private func runServiceManagementCommand(_ flag: String) -> Int32 {
    let service = SMAppService.agent(plistName: launchAgentPlistName)
    switch flag {
    case "--register":
        do {
            try service.register()
            print("SemelNotary LaunchAgent registered (status: \(describeStatus(service.status)))")
            if service.status == .requiresApproval {
                fputs("Approve SemelNotary in System Settings > General > Login Items & Extensions.\n", stderr)
            }
            return 0
        } catch {
            fputs("SemelNotary: failed to register SMAppService agent: \(error.localizedDescription)\n", stderr)
            if service.status == .requiresApproval {
                fputs("Approve SemelNotary in System Settings > General > Login Items & Extensions.\n", stderr)
            }
            return 2
        }
    case "--unregister":
        do {
            try service.unregister()
            print("SemelNotary LaunchAgent unregistered")
            return 0
        } catch {
            fputs("SemelNotary: failed to unregister SMAppService agent: \(error.localizedDescription)\n", stderr)
            return 2
        }
    case "--status":
        print("status=\(describeStatus(service.status))")
        return service.status == .enabled ? 0 : 2
    default:
        fputs("Usage: SemelNotary [--register | --unregister | --status]\n", stderr)
        return 2
    }
}

private func describeStatus(_ status: SMAppService.Status) -> String {
    switch status {
    case .notRegistered:
        return "not_registered"
    case .enabled:
        return "enabled"
    case .requiresApproval:
        return "requires_approval"
    case .notFound:
        return "not_found"
    @unknown default:
        return "unknown"
    }
}

let cliArgs = Array(CommandLine.arguments.dropFirst())
if let first = cliArgs.first, first.hasPrefix("--") {
    exit(runServiceManagementCommand(first))
}

let teamID = resolveTeamID()
guard WireEncoding.isValidTeamID(teamID) else {
    fputs("SemelNotary: fatal: missing or invalid SemelTeamID in Info.plist; refusing to start unverified XPC listener.\n", stderr)
    exit(2)
}

let stateStore = NotaryStateStore(fileURL: NotaryStateStore.defaultStateFileURL())
let keyProvider = SecureEnclaveProvider()
let authProvider = LocalAuthProvider()
let sessionManager = SessionManager(
    keyProvider: keyProvider,
    authProvider: authProvider,
    stateStore: stateStore
)
let notaryService = NotaryService(sessionManager: sessionManager)
let server = XPCServer(teamID: teamID, notaryService: notaryService)

do {
    try server.start()
} catch {
    fputs("SemelNotary: failed to start XPC Mach listener: \(error)\n", stderr)
    exit(2)
}

dispatchMain()
