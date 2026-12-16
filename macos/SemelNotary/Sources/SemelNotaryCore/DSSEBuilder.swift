import Foundation

/// Builds and signs DSSE v1.0 / in-toto Statement v1 Proof Bundles using the active
/// delegated Secure Enclave session key and notary-owned authoritative fields.
public enum DSSEBuilder {
    public static let allowedStatementInputKeys: Set<String> = [
        "tree_sha",
        "tree_hash_algorithm",
        "ci_spec_hash",
        "container_digest",
        "container_platform",
        "secret_tier",
        "agent_harness_id",
        "runtime_driver",
        "execution_started_at",
        "execution_finished_at",
        "exit_code"
    ]

    public static func validate(_ input: StatementInput) throws {
        switch input.treeHashAlgorithm {
        case "git-sha1":
            guard input.treeSHA.range(of: "^[0-9a-f]{40}$", options: .regularExpression) != nil else {
                throw invalid("tree_sha must be 40 lowercase hex characters for git-sha1")
            }
        case "git-sha256":
            guard input.treeSHA.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else {
                throw invalid("tree_sha must be 64 lowercase hex characters for git-sha256")
            }
        default:
            throw invalid("unsupported tree_hash_algorithm \(input.treeHashAlgorithm)")
        }

        guard WireEncoding.isValidSHA256Prefixed(input.ciSpecHash) else {
            throw invalid("ci_spec_hash must match sha256:<64-lowercase-hex>")
        }
        guard !input.containerDigest.hasPrefix("-"),
              input.containerDigest.range(of: "^[^\\s@]+@sha256:[0-9a-f]{64}$", options: .regularExpression) != nil else {
            throw invalid("container_digest must include a pinned @sha256:<64-lowercase-hex> digest")
        }
        guard input.containerPlatform == "linux/arm64" || input.containerPlatform == "linux/amd64" else {
            throw invalid("unsupported container_platform \(input.containerPlatform)")
        }
        guard input.secretTier == "Tier-1A" || input.secretTier == "Tier-1B" else {
            throw invalid("unsupported secret_tier \(input.secretTier)")
        }
        guard !input.agentHarnessID.isEmpty && input.agentHarnessID.count <= 64 else {
            throw invalid("agent_harness_id must be non-empty and at most 64 characters")
        }
        let validDrivers: Set<String> = ["apple-container", "colima", "linux-docker", "linux-podman"]
        guard validDrivers.contains(input.runtimeDriver) else {
            throw invalid("unsupported runtime_driver \(input.runtimeDriver)")
        }
        guard let startedAt = WireEncoding.parseRFC3339(input.executionStartedAt) else {
            throw invalid("execution_started_at must be a valid RFC 3339 timestamp")
        }
        guard let finishedAt = WireEncoding.parseRFC3339(input.executionFinishedAt) else {
            throw invalid("execution_finished_at must be a valid RFC 3339 timestamp")
        }
        guard finishedAt >= startedAt else {
            throw invalid("execution_finished_at must not precede execution_started_at")
        }
        guard input.exitCode == 0 else {
            throw invalid("refusing to seal a proof bundle for non-zero exit_code \(input.exitCode)")
        }
    }

    public static func seal(
        input: StatementInput,
        session: ActiveDelegatedSession,
        now: Date
    ) throws -> DSSEEnvelope {
        try validate(input)
        guard session.issuedAt <= now && now <= session.expiresAt else {
            throw NotaryError(
                code: .sessionLocked,
                message: "delegated hardware session is outside its valid signing window",
                remediation: "Run `semel unlock` to mint a fresh delegated hardware session.",
                fallbackAllowed: true,
                retryable: true
            )
        }

        let digestKey = input.treeHashAlgorithm == "git-sha256" ? "gitTreeSha256" : "gitTree"
        let sealedAtStr = WireEncoding.formatRFC3339UTC(now)

        let statement = InTotoStatement(
            type: NotaryConstants.inTotoStatementTypeV1,
            subject: [
                InTotoSubject(
                    name: NotaryConstants.subjectNameWorkspaceSnapshot,
                    digest: [digestKey: input.treeSHA]
                )
            ],
            predicateType: NotaryConstants.predicateTypeHardwareExecutionV1,
            predicate: HardwareExecutionPredicate(
                schemaVersion: NotaryConstants.predicateSchemaVersion1,
                ciSpecHash: input.ciSpecHash,
                container: ContainerMetadata(
                    imageDigest: input.containerDigest,
                    platform: input.containerPlatform,
                    runtimeDriver: input.runtimeDriver,
                    snapshotIsolated: true
                ),
                execution: ExecutionMetadata(
                    secretTier: input.secretTier,
                    exitCode: 0,
                    startedAt: input.executionStartedAt,
                    finishedAt: input.executionFinishedAt,
                    sealedAt: sealedAtStr
                ),
                identity: IdentityMetadata(
                    deviceID: session.state.deviceID,
                    humanIdentity: session.state.effectiveHumanIdentity,
                    agentHarnessID: input.agentHarnessID
                ),
                hardware: HardwareEvidence(
                    attestationFormat: NotaryConstants.attestationFormatAppleSE,
                    rootKeyFingerprint: session.state.rootKeyFingerprint,
                    keyAlgorithm: NotaryConstants.keyAlgorithmES256,
                    sessionDelegation: session.delegation
                )
            )
        )

        let encoder = WireEncoding.makeJSONEncoder(sortedKeys: true)
        let statementBytes = try encoder.encode(statement)
        let pae = WireEncoding.dssePAE(payloadType: NotaryConstants.dssePayloadTypeInToto, payload: statementBytes)
        let sigDER = try session.sessionKey.sign(message: pae, authToken: nil)

        let envelope = DSSEEnvelope(
            payloadType: NotaryConstants.dssePayloadTypeInToto,
            payload: WireEncoding.encodeBase64(statementBytes),
            signatures: [
                DSSESignature(
                    keyid: session.state.rootKeyFingerprint,
                    sig: WireEncoding.encodeBase64(sigDER)
                )
            ]
        )

        let serialized = try encoder.encode(envelope)
        guard serialized.count <= NotaryConstants.maxProofBundleBytes else {
            throw invalid("serialized proof bundle size \(serialized.count) exceeds \(NotaryConstants.maxProofBundleBytes)-byte limit")
        }
        return envelope
    }

    private static func invalid(_ message: String) -> NotaryError {
        NotaryError(code: .invalidRequest, message: message, fallbackAllowed: false)
    }
}
