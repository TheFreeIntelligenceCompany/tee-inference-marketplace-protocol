import Foundation

struct ProxyStatusPayload {
    let buyerAddress: String?
    let ethBalanceWei: String?
    let usdcBalanceMicro: UInt64?
    let totalRemainingMicro: UInt64
    let activeChannels: [ActiveChannelInfo]
}

struct ChatCompletionResponse {
    let content: String
    let reasoning: String?
    let promptTokens: Int?
    let completionTokens: Int?
    let totalTokens: Int?
    let costMicroUSDC: Int?
    let model: String?
}

struct CommandActionResult {
    let ok: Bool
    let message: String
}

/// Manages the local TIMP Python verifying proxy (`127.0.0.1:8787`), Base Mainnet wallet file,
/// channel deposit/withdraw commands, and OpenAI-compatible E2EE chat requests.
final class TimpBackendManager: @unchecked Sendable {
    private let lock = NSLock()
    private var proxyProcess: Process?
    private let session: URLSession

    init() {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 120
        cfg.timeoutIntervalForResource = 180
        self.session = URLSession(configuration: cfg)
    }

    deinit {
        stopManagedProxy()
    }

    // MARK: - Runtime Discovery

    func findTimpPython() -> (python: URL, protocolDir: URL)? {
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser

        var candidates: [(URL, URL)] = []

        if let envPy = ProcessInfo.processInfo.environment["TIMP_PYTHON"], !envPy.isEmpty {
            let pyURL = URL(fileURLWithPath: envPy)
            let protoDir = pyURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            candidates.append((pyURL, protoDir))
        }

        // Standard setup.sh install location (~/.timp-demo/protocol/.venv/bin/python3)
        let demoProto = home.appendingPathComponent(".timp-demo/protocol", isDirectory: true)
        candidates.append((demoProto.appendingPathComponent(".venv/bin/python3"), demoProto))

        // Repo checkout sibling (e.g., running from macos/ inside repo)
        let cwd = URL(fileURLWithPath: fm.currentDirectoryPath, isDirectory: true)
        for base in [cwd, cwd.deletingLastPathComponent(), Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent()] {
            let repoProto = base.appendingPathComponent("protocol", isDirectory: true)
            candidates.append((repoProto.appendingPathComponent(".venv/bin/python3"), repoProto))
        }

        for (py, proto) in candidates {
            if fm.isExecutableFile(atPath: py.path) {
                return (py, proto)
            }
        }
        return nil
    }

    private func baseEnvironment(depositMicro: UInt64? = nil) -> [String: String] {
        var env = ProcessInfo.processInfo.environment
        env["TIMP_RPC_URL"] = TIMPConfig.rpcURL.absoluteString
        env["TIMP_CONTRACT_ADDRESS"] = TIMPConfig.deliveryChannelAddress
        env["TIMP_PROVIDERS"] = TIMPConfig.enclaveBaseURL.absoluteString
        env["TIMP_EXPECTED_CHAIN_ID"] = String(TIMPConfig.chainId)
        env["TIMP_CONFIRMATIONS"] = "16"
        env["TIMP_PROXY_TOKEN"] = TIMPConfig.localProxyToken
        // Pin all five Intel TDX measurements
        env["TIMP_EXPECTED_MEASUREMENTS"] = "{\"mrtd\":[\"\(TIMPConfig.pinnedMRTD)\"],\"rtmr0\":[\"\(TIMPConfig.pinnedRTMR0)\"],\"rtmr1\":[\"\(TIMPConfig.pinnedRTMR1)\"],\"rtmr2\":[\"\(TIMPConfig.pinnedRTMR2)\"],\"rtmr3\":[\"\(TIMPConfig.pinnedRTMR3)\"]}"
        if let depositMicro {
            env["TIMP_AUTO_DEPOSIT_MICRO_USDC"] = String(depositMicro)
        }
        return env
    }

    // MARK: - Wallet Management

    func readWalletAddress() -> String? {
        if let raw = try? String(contentsOf: TIMPConfig.walletAddrFile, encoding: .utf8) {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if let first = trimmed.split(whereSeparator: { $0.isWhitespace }).first {
                let addr = String(first)
                if addr.hasPrefix("0x"), addr.count == 42 {
                    return addr
                }
            }
        }
        return nil
    }

    func ensureWalletExists() async -> (address: String?, error: String?) {
        if let existing = readWalletAddress() {
            return (existing, nil)
        }
        guard let runtime = findTimpPython() else {
            return (nil, "No wallet found at ~/.typo/timp/wallet.key and TIMP Python runtime is not installed. Run setup.sh first.")
        }

        let script = """
        import os, pathlib
        from eth_account import Account

        wallet_dir = pathlib.Path.home() / ".typo" / "timp"
        wallet_dir.mkdir(parents=True, exist_ok=True)
        key_file = wallet_dir / "wallet.key"
        addr_file = wallet_dir / "wallet.addr"

        if key_file.exists():
            pk = key_file.read_text().strip()
            acct = Account.from_key(pk)
        else:
            acct = Account.create()
            fd = os.open(str(key_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write("0x" + acct.key.hex().lstrip("0x") + "\\n")
        addr_file.write_text(acct.address + "\\n")
        print(acct.address)
        """

        let (code, stdout, stderr) = await runSubprocess(
            executable: runtime.python,
            arguments: ["-c", script],
            workingDirectory: runtime.protocolDir,
            environment: baseEnvironment()
        )
        let addr = stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        if code == 0, addr.hasPrefix("0x"), addr.count == 42 {
            return (addr, nil)
        }
        return (nil, stderr.isEmpty ? "Failed to initialize wallet." : stderr.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    // MARK: - Local Proxy Lifecycle (127.0.0.1:8787)

    func isProxyHealthy() async -> Bool {
        guard let url = URL(string: "\(TIMPConfig.localProxyBaseURL)/healthz") else { return false }
        var req = URLRequest(url: url)
        req.timeoutInterval = 2.5
        do {
            let (data, resp) = try await session.data(for: req)
            guard let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) else { return false }
            let text = String(data: data, encoding: .utf8) ?? ""
            return text.contains("timp-autopilot-proxy")
        } catch {
            return false
        }
    }

    private func setProxyProcess(_ proc: Process?) {
        lock.withLock {
            proxyProcess = proc
        }
    }

    func hasManagedProxyRunning() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return proxyProcess?.isRunning == true
    }

    func startProxy() async -> CommandActionResult {
        if await isProxyHealthy() {
            return CommandActionResult(ok: true, message: "Local verifying proxy is already running on 127.0.0.1:\(TIMPConfig.localProxyPort).")
        }

        let wallet = await ensureWalletExists()
        guard wallet.address != nil else {
            return CommandActionResult(ok: false, message: wallet.error ?? "Wallet unavailable.")
        }

        guard let runtime = findTimpPython() else {
            return CommandActionResult(
                ok: false,
                message: "TIMP runtime not found (~/.timp-demo/protocol/.venv). Install with the one-line setup script first."
            )
        }

        let proc = Process()
        proc.executableURL = runtime.python
        proc.currentDirectoryURL = runtime.protocolDir
        proc.arguments = [
            "-m", "timp", "up",
            "--private-key-file", TIMPConfig.walletKeyFile.path,
            "--host", TIMPConfig.localProxyHost,
            "--port", String(TIMPConfig.localProxyPort)
        ]
        proc.environment = baseEnvironment()

        let logPipe = Pipe()
        proc.standardOutput = logPipe
        proc.standardError = logPipe

        do {
            try proc.run()
        } catch {
            return CommandActionResult(ok: false, message: "Failed to launch local proxy: \(error.localizedDescription)")
        }

        setProxyProcess(proc)

        // Poll /healthz for up to 25 seconds
        for _ in 0..<50 {
            if !proc.isRunning {
                let errData = logPipe.fileHandleForReading.availableData
                let errText = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                return CommandActionResult(
                    ok: false,
                    message: errText.isEmpty ? "Proxy exited during startup (code \(proc.terminationStatus))." : String(errText.suffix(260))
                )
            }
            if await isProxyHealthy() {
                return CommandActionResult(ok: true, message: "Local verifying proxy started on \(TIMPConfig.localProxyOpenAIBaseURL).")
            }
            try? await Task.sleep(nanoseconds: 500_000_000)
        }

        stopManagedProxy()
        return CommandActionResult(ok: false, message: "Timed out waiting for local proxy on 127.0.0.1:\(TIMPConfig.localProxyPort).")
    }

    func stopManagedProxy() {
        lock.lock()
        let proc = proxyProcess
        proxyProcess = nil
        lock.unlock()

        if let proc, proc.isRunning {
            proc.terminate()
        }
    }

    // MARK: - Channel Status, Deposit & Withdraw

    func fetchProxyStatus() async -> ProxyStatusPayload? {
        guard let url = URL(string: "\(TIMPConfig.localProxyBaseURL)/healthz") else { return nil }
        var req = URLRequest(url: url)
        req.timeoutInterval = 6
        req.setValue("Bearer \(TIMPConfig.localProxyToken)", forHTTPHeaderField: "Authorization")

        do {
            let (data, resp) = try await session.data(for: req)
            guard let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
                  let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let wallet = json["wallet"] as? [String: Any]
            else { return nil }
            return parseStatusDict(wallet)
        } catch {
            return nil
        }
    }

    func fetchCLIStatus() async -> ProxyStatusPayload? {
        guard let runtime = findTimpPython(),
              FileManager.default.fileExists(atPath: TIMPConfig.walletKeyFile.path)
        else { return nil }

        let (code, stdout, _) = await runSubprocess(
            executable: runtime.python,
            arguments: ["-m", "timp", "status", "--private-key-file", TIMPConfig.walletKeyFile.path, "--json"],
            workingDirectory: runtime.protocolDir,
            environment: baseEnvironment()
        )
        guard code == 0, let startIdx = stdout.firstIndex(of: "{") else { return nil }
        let jsonStr = String(stdout[startIdx...])
        guard let data = jsonStr.data(using: .utf8),
              let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        return parseStatusDict(dict)
    }

    private func parseStatusDict(_ dict: [String: Any]) -> ProxyStatusPayload {
        let buyer = dict["buyer_address"] as? String
        let ethWei: String? = (dict["eth_balance_wei"] as? NSNumber)?.stringValue
        let usdcMicro = (dict["usdc_balance_micro"] as? NSNumber)?.uint64Value
        let totalRem = (dict["total_remaining_micro_usdc"] as? NSNumber)?.uint64Value ?? 0

        var channels: [ActiveChannelInfo] = []
        if let rawList = dict["active_channels"] as? [[String: Any]] {
            for item in rawList {
                let cid = (item["channel_id"] as? String) ?? ""
                let model = (item["model"] as? String) ?? TIMPConfig.defaultModel
                let dep = (item["deposit_micro_usdc"] as? NSNumber)?.uint64Value ?? 0
                let rem = (item["remaining_micro_usdc"] as? NSNumber)?.uint64Value ?? 0
                let ttl = (item["seconds_remaining"] as? NSNumber)?.intValue ?? 0
                let prov = (item["provider_url"] as? String) ?? TIMPConfig.enclaveBaseURL.absoluteString
                channels.append(ActiveChannelInfo(
                    channelId: cid,
                    model: model,
                    depositMicroUSDC: dep,
                    remainingMicroUSDC: rem,
                    secondsRemaining: ttl,
                    providerURL: prov
                ))
            }
        }

        return ProxyStatusPayload(
            buyerAddress: buyer,
            ethBalanceWei: ethWei,
            usdcBalanceMicro: usdcMicro,
            totalRemainingMicro: totalRem,
            activeChannels: channels
        )
    }

    func depositToChannel(usdcAmount: Double, model: String = TIMPConfig.defaultModel) async -> CommandActionResult {
        guard usdcAmount > 0 else {
            return CommandActionResult(ok: false, message: "Deposit amount must be positive.")
        }
        let micro = UInt64((usdcAmount * 1_000_000.0).rounded())
        let wallet = await ensureWalletExists()
        guard wallet.address != nil else {
            return CommandActionResult(ok: false, message: wallet.error ?? "Wallet unavailable.")
        }
        guard let runtime = findTimpPython() else {
            return CommandActionResult(ok: false, message: "TIMP Python runtime not found (~/.timp-demo/protocol/.venv).")
        }

        let script = """
        import dataclasses, json, os, sys
        from timp.cli import build_config_from_args, build_parser
        from timp.client import TimpClient
        from timp import buyer as _buyer

        # Auto-fallback from Phala PCCS to Intel official PCS on transient collateral errors.
        _orig_verify = _buyer.verify_dcap_tdx_attestation
        def _resilient_verify(*a, **kw):
            try:
                return _orig_verify(*a, **kw)
            except Exception as exc:
                if "Failed to get collateral" in str(exc) and kw.get("pccs_url") is None:
                    kw["pccs_url"] = "https://api.trustedservices.intel.com/sgx/certification/v4/"
                    return _orig_verify(*a, **kw)
                raise
        _buyer.verify_dcap_tdx_attestation = _resilient_verify

        model = sys.argv[1]
        deposit_micro = int(sys.argv[2])
        key_file = sys.argv[3]

        parser = build_parser()
        args = parser.parse_args(["status", "--private-key-file", key_file])
        cfg = build_config_from_args(args)
        # The budget counts past spending, so allow what is already committed plus this deposit.
        with TimpClient(cfg) as client:
            client._settle_earlier_opens()  # first, so a failed earlier open is not counted
            committed = client._committed_budget()
            before = {ch.channel_id for ch in client._wallet.list_channels(active_only=False)}
        cfg = dataclasses.replace(cfg, budget_micro_usdc=committed + deposit_micro)
        with TimpClient(cfg) as client:
            rec = client.ensure_channel(model=model, min_capacity=deposit_micro)
            raw_cid = getattr(rec, "channel_id", b"")
            cid_hex = ("0x" + raw_cid.hex()) if isinstance(raw_cid, (bytes, bytearray)) else str(raw_cid)
            print(json.dumps({
                "channel_id": cid_hex,
                "deposit_micro_usdc": int(rec.deposit),
                "reused": rec.channel_id in before,
            }))
        """

        let (code, stdout, stderr) = await runSubprocess(
            executable: runtime.python,
            arguments: ["-c", script, model, String(micro), TIMPConfig.walletKeyFile.path],
            workingDirectory: runtime.protocolDir,
            environment: baseEnvironment(depositMicro: micro)
        )

        if code == 0 {
            if let startIdx = stdout.firstIndex(of: "{"),
               let data = String(stdout[startIdx...]).data(using: .utf8),
               let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let cid = json["channel_id"] as? String {
                if json["reused"] as? Bool == true {
                    return CommandActionResult(
                        ok: true,
                        message: "Channel \(HexCodec.short(cid, head: 10, tail: 6)) already has enough balance. No USDC was moved."
                    )
                }
                let funded = (json["deposit_micro_usdc"] as? NSNumber).map { $0.doubleValue / 1_000_000 } ?? usdcAmount
                return CommandActionResult(
                    ok: true,
                    message: "Funded channel \(HexCodec.short(cid, head: 10, tail: 6)) with \(String(format: "%.2f", funded)) USDC."
                )
            }
            return CommandActionResult(ok: true, message: "Channel funded with \(String(format: "%.2f", usdcAmount)) USDC.")
        }
        let errLines = stderr
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        let cleanErr = errLines.last ?? "Deposit failed (exit \(code))."
        return CommandActionResult(ok: false, message: cleanErr)
    }

    func withdrawAndReclaim() async -> CommandActionResult {
        guard let runtime = findTimpPython() else {
            return CommandActionResult(ok: false, message: "TIMP Python runtime not found (~/.timp-demo/protocol/.venv).")
        }
        guard FileManager.default.fileExists(atPath: TIMPConfig.walletKeyFile.path) else {
            return CommandActionResult(ok: false, message: "Wallet key file not found at ~/.typo/timp/wallet.key.")
        }

        let (code, stdout, stderr) = await runSubprocess(
            executable: runtime.python,
            arguments: ["-m", "timp", "reclaim", "--private-key-file", TIMPConfig.walletKeyFile.path, "--json"],
            workingDirectory: runtime.protocolDir,
            environment: baseEnvironment()
        )

        if let startIdx = stdout.firstIndex(of: "{"),
           let data = String(stdout[startIdx...]).data(using: .utf8),
           let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            let closed = (json["closed_channels"] as? [String])?.count ?? 0
            let withdrawnMicro = (json["withdrawn_micro_usdc"] as? NSNumber)?.uint64Value ?? 0
            let errors = (json["errors"] as? [String]) ?? []
            if !errors.isEmpty {
                return CommandActionResult(ok: false, message: errors.joined(separator: "; "))
            }
            if closed == 0 && withdrawnMicro == 0 {
                return CommandActionResult(ok: true, message: "No expired channels or withdrawable credit right now.")
            }
            return CommandActionResult(
                ok: true,
                message: "Closed \(closed) expired channel(s) and withdrew \(WalletSnapshot.formatMicroUSDC(withdrawnMicro, decimals: 4)) USDC."
            )
        }

        if code == 0 {
            return CommandActionResult(ok: true, message: "Reclaim completed.")
        }
        let err = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        return CommandActionResult(ok: false, message: err.isEmpty ? "Withdraw/reclaim failed (exit \(code))." : String(err.suffix(260)))
    }

    // MARK: - Private Encrypted Chat via Local Verifying Proxy

    func sendChatCompletion(
        history: [ChatMessage],
        model: String = TIMPConfig.defaultModel,
        maxTokens: Int = 1024,
        temperature: Double = 0.6
    ) async throws -> ChatCompletionResponse {
        // Ensure local verifying proxy is running
        if !(await isProxyHealthy()) {
            let started = await startProxy()
            if !started.ok {
                throw NSError(domain: "TIMPChat", code: -1, userInfo: [
                    NSLocalizedDescriptionKey: started.message
                ])
            }
        }

        // Another program or an older proxy can hold this port. Never send a prompt to one that
        // does not enforce this app's pins.
        guard let proof = await AttestationClient().fetchLocalProxyProof(),
              proof.measurementsMatchPins, proof.status != .mismatch else {
            throw NSError(domain: "TIMPChat", code: -4, userInfo: [
                NSLocalizedDescriptionKey: "The local proxy is not enforcing this app's pinned measurements. Quit any other TIMP proxy and try again."
            ])
        }

        guard let url = URL(string: "\(TIMPConfig.localProxyOpenAIBaseURL)/chat/completions") else {
            throw NSError(domain: "TIMPChat", code: -2, userInfo: [NSLocalizedDescriptionKey: "Invalid proxy URL"])
        }

        let wireMessages: [[String: String]] = history.compactMap { msg in
            guard msg.role == .user || msg.role == .assistant else { return nil }
            return ["role": msg.role.rawValue, "content": msg.content]
        }

        let payload: [String: Any] = [
            "model": model,
            "messages": wireMessages,
            "max_tokens": maxTokens,
            "temperature": temperature
        ]

        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("Bearer \(TIMPConfig.localProxyToken)", forHTTPHeaderField: "Authorization")
        req.httpBody = try JSONSerialization.data(withJSONObject: payload)

        let (data, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse else {
            throw NSError(domain: "TIMPChat", code: -3, userInfo: [NSLocalizedDescriptionKey: "Invalid HTTP response"])
        }

        let json = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
        guard (200..<300).contains(http.statusCode) else {
            let errObj = json["error"] as? [String: Any]
            let errMsg = (errObj?["message"] as? String)
                ?? String(data: data, encoding: .utf8)
                ?? "Proxy returned HTTP \(http.statusCode)"
            throw NSError(domain: "TIMPChat", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: errMsg])
        }

        let choices = json["choices"] as? [[String: Any]]
        let message = choices?.first?["message"] as? [String: Any]
        let rawContent = (message?["content"] as? String) ?? ""
        var reasoning = (message?["reasoning_content"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)

        // Extract inline <think>...</think> blocks if present
        let (cleanContent, inlineReasoning) = Self.extractThinkBlock(from: rawContent)
        if (reasoning == nil || reasoning?.isEmpty == true), let inlineReasoning {
            reasoning = inlineReasoning
        }

        let usage = json["usage"] as? [String: Any]
        let promptTokens = usage?["prompt_tokens"] as? Int
        let completionTokens = usage?["completion_tokens"] as? Int
        let totalTokens = usage?["total_tokens"] as? Int

        // Prefer exact micro-USDC cost from proxy if present, else compute from rates
        var costMicro = (json["timp_cost_micro_usdc"] as? Int)
            ?? ((json["timp"] as? [String: Any])?["cost_micro_usdc"] as? Int)
        if costMicro == nil, let p = promptTokens, let c = completionTokens {
            let inCost = Double(p) * TIMPConfig.defaultRatesMicroPerMillion[0] / 1_000_000.0
            let outCost = Double(c) * TIMPConfig.defaultRatesMicroPerMillion[2] / 1_000_000.0
            costMicro = max(1, Int((inCost + outCost).rounded()))
        }

        return ChatCompletionResponse(
            content: cleanContent,
            reasoning: (reasoning?.isEmpty == false) ? reasoning : nil,
            promptTokens: promptTokens,
            completionTokens: completionTokens,
            totalTokens: totalTokens,
            costMicroUSDC: costMicro,
            model: (json["model"] as? String) ?? model
        )
    }

    static func extractThinkBlock(from text: String) -> (content: String, reasoning: String?) {
        guard let startRange = text.range(of: "<think>"),
              let endRange = text.range(of: "</think>", range: startRange.upperBound..<text.endIndex)
        else {
            return (text.trimmingCharacters(in: .whitespacesAndNewlines), nil)
        }
        let think = String(text[startRange.upperBound..<endRange.lowerBound])
            .trimmingCharacters(in: .whitespacesAndNewlines)
        var remainder = text
        remainder.removeSubrange(startRange.lowerBound..<endRange.upperBound)
        let cleaned = remainder.trimmingCharacters(in: .whitespacesAndNewlines)
        return (cleaned.isEmpty ? text : cleaned, think.isEmpty ? nil : think)
    }

    // MARK: - Subprocess Runner

    private func runSubprocess(
        executable: URL,
        arguments: [String],
        workingDirectory: URL,
        environment: [String: String]
    ) async -> (Int32, String, String) {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let proc = Process()
                proc.executableURL = executable
                proc.arguments = arguments
                proc.currentDirectoryURL = workingDirectory
                proc.environment = environment

                let outPipe = Pipe()
                let errPipe = Pipe()
                proc.standardOutput = outPipe
                proc.standardError = errPipe

                do {
                    try proc.run()
                    let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
                    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                    proc.waitUntilExit()
                    let outStr = String(data: outData, encoding: .utf8) ?? ""
                    let errStr = String(data: errData, encoding: .utf8) ?? ""
                    continuation.resume(returning: (proc.terminationStatus, outStr, errStr))
                } catch {
                    continuation.resume(returning: (-1, "", error.localizedDescription))
                }
            }
        }
    }
}
