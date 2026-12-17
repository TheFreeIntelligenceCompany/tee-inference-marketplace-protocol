import SwiftUI

struct ChatView: View {
    @ObservedObject var viewModel: AppViewModel
    @FocusState private var composerFocused: Bool

    private let bg = Color(red: 0.055, green: 0.062, blue: 0.078)
    private let emerald = Color(red: 0.16, green: 0.80, blue: 0.52)

    private let starterPrompts = [
        "Explain how Intel TDX + NVIDIA H200 Confidential Computing protects my prompts.",
        "Write a concise threat model for blind-proxy E2EE inference.",
        "Draft a private legal memo outline — nothing leaves the hardware enclave."
    ]

    var body: some View {
        VStack(spacing: 0) {
            topBar
            Divider().overlay(Color.white.opacity(0.08))
            messageList
            Divider().overlay(Color.white.opacity(0.08))
            composerBar
        }
        .background(bg)
        .onAppear {
            composerFocused = true
        }
    }

    // MARK: - Top Bar

    private var topBar: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(viewModel.attestation.modelId)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(.white)
                Text("Phala Intel TDX · NVIDIA H200 · Local-only history")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Button {
                viewModel.showAttestationSheet = true
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "lock.fill")
                        .font(.system(size: 10.5, weight: .semibold))
                    Text("Encrypted to TEE")
                        .font(.system(size: 11.5, weight: .semibold))
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(emerald.opacity(0.15))
                .foregroundStyle(emerald)
                .overlay(
                    Capsule().stroke(emerald.opacity(0.35), lineWidth: 1)
                )
                .clipShape(Capsule())
            }
            .buttonStyle(.plain)
            .help("Inspect live hardware attestation")

            Button {
                viewModel.clearChat()
            } label: {
                Label("Clear", systemImage: "trash")
                    .font(.system(size: 11.5, weight: .medium))
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(viewModel.messages.isEmpty || viewModel.isSending)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
        .background(Color(red: 0.07, green: 0.08, blue: 0.10))
    }

    // MARK: - Message List

    private var messageList: some View {
        ScrollViewReader { proxy in
            ScrollView {
                if viewModel.messages.isEmpty {
                    emptyState
                } else {
                    LazyVStack(alignment: .leading, spacing: 14) {
                        ForEach(viewModel.messages) { msg in
                            ChatBubbleView(message: msg, emerald: emerald)
                                .id(msg.id)
                        }

                        if viewModel.isSending {
                            HStack(spacing: 10) {
                                ProgressView()
                                    .controlSize(.small)
                                Text("Encrypting & awaiting H200 enclave response…")
                                    .font(.system(size: 12))
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.horizontal, 14)
                            .padding(.vertical, 10)
                            .background(Color.white.opacity(0.04))
                            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                            .id("loading-indicator")
                        }
                    }
                    .padding(20)
                }
            }
            .onChange(of: viewModel.messages.count) { _, _ in
                if let last = viewModel.messages.last {
                    withAnimation(.easeOut(duration: 0.2)) {
                        proxy.scrollTo(last.id, anchor: .bottom)
                    }
                }
            }
            .onChange(of: viewModel.isSending) { _, sending in
                if sending {
                    withAnimation(.easeOut(duration: 0.2)) {
                        proxy.scrollTo("loading-indicator", anchor: .bottom)
                    }
                }
            }
        }
    }

    private var emptyState: some View {
        VStack(spacing: 18) {
            Spacer(minLength: 48)
            ZStack {
                Circle()
                    .fill(emerald.opacity(0.14))
                    .frame(width: 58, height: 58)
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 26))
                    .foregroundStyle(emerald)
            }

            VStack(spacing: 6) {
                Text("End-to-End Encrypted Hardware Chat")
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundStyle(.white)
                Text("Prompts are sealed to the attested Intel TDX + NVIDIA H200 enclave. No cloud logs, no prompt retention — chat history stays strictly on your Mac.")
                    .font(.system(size: 13))
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 480)
            }

            VStack(spacing: 8) {
                ForEach(starterPrompts, id: \.self) { prompt in
                    Button {
                        Task { await viewModel.sendPrompt(prompt) }
                    } label: {
                        HStack {
                            Image(systemName: "sparkles")
                                .font(.system(size: 11))
                                .foregroundStyle(emerald)
                            Text(prompt)
                                .font(.system(size: 12.5))
                                .foregroundStyle(.white.opacity(0.88))
                                .multilineTextAlignment(.leading)
                            Spacer()
                            Image(systemName: "arrow.up.right")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 10)
                        .frame(maxWidth: 520)
                        .background(Color.white.opacity(0.04))
                        .overlay(
                            RoundedRectangle(cornerRadius: 10, style: .continuous)
                                .stroke(Color.white.opacity(0.08), lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                    }
                    .buttonStyle(.plain)
                    .disabled(viewModel.isSending)
                }
            }
            .padding(.top, 6)
            Spacer()
        }
        .frame(maxWidth: .infinity)
        .padding(24)
    }

    // MARK: - Composer

    private var composerBar: some View {
        HStack(alignment: .bottom, spacing: 10) {
            TextField("Message Qwen4-35B privately (encrypted to H200 TEE)…", text: $viewModel.draftPrompt, axis: .vertical)
                .textFieldStyle(.plain)
                .font(.system(size: 13.5))
                .lineLimit(1...6)
                .focused($composerFocused)
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
                .background(Color(red: 0.095, green: 0.105, blue: 0.13))
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .stroke(Color.white.opacity(0.11), lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                .onSubmit {
                    Task { await viewModel.sendPrompt() }
                }

            Button {
                Task { await viewModel.sendPrompt() }
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: viewModel.isSending ? "hourglass" : "arrow.up.circle.fill")
                        .font(.system(size: 15))
                    Text("Send")
                        .font(.system(size: 13, weight: .semibold))
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 9)
            }
            .buttonStyle(.borderedProminent)
            .tint(emerald)
            .disabled(viewModel.draftPrompt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || viewModel.isSending)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 14)
        .background(Color(red: 0.065, green: 0.073, blue: 0.092))
    }
}

private struct ChatBubbleView: View {
    let message: ChatMessage
    let emerald: Color
    @State private var showReasoning = false

    var body: some View {
        HStack {
            if message.role == .user { Spacer(minLength: 80) }

            VStack(alignment: .leading, spacing: 8) {
                // Header
                HStack(spacing: 6) {
                    Image(systemName: roleIcon)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(roleAccent)
                    Text(roleLabel)
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(roleAccent)
                    Spacer()
                    if message.meta?.encryptedToTEE == true {
                        HStack(spacing: 3) {
                            Image(systemName: "lock.fill")
                                .font(.system(size: 9.5))
                            Text("TEE E2EE")
                                .font(.system(size: 10, weight: .medium, design: .monospaced))
                        }
                        .foregroundStyle(emerald.opacity(0.9))
                    }
                }

                // Collapsible Reasoning Block
                if let reasoning = message.reasoning, !reasoning.isEmpty {
                    DisclosureGroup(isExpanded: $showReasoning) {
                        Text(reasoning)
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(10)
                            .background(Color.black.opacity(0.28))
                            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                            .padding(.top, 4)
                    } label: {
                        Label("Model Reasoning (decrypted locally)", systemImage: "brain")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(.cyan.opacity(0.9))
                    }
                    .tint(.cyan)
                }

                // Message Body
                Text(message.content)
                    .font(.system(size: 13.5))
                    .foregroundStyle(.white.opacity(0.94))
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)

                // Metadata Footer (tokens, micro-USDC cost, latency)
                if let meta = message.meta, message.role == .assistant {
                    let parts = buildMetaParts(meta)
                    if !parts.isEmpty {
                        Text(parts.joined(separator: "  ·  "))
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .padding(.top, 2)
                    }
                }
            }
            .padding(14)
            .background(bubbleBackground)
            .overlay(
                RoundedRectangle(cornerRadius: 13, style: .continuous)
                    .stroke(bubbleBorder, lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: 13, style: .continuous))

            if message.role != .user { Spacer(minLength: 60) }
        }
    }

    private var roleLabel: String {
        switch message.role {
        case .user: return "You"
        case .assistant: return "Qwen4-35B · H200 Enclave"
        case .system: return "System"
        }
    }

    private var roleIcon: String {
        switch message.role {
        case .user: return "person.fill"
        case .assistant: return "cpu.fill"
        case .system: return "exclamationmark.triangle.fill"
        }
    }

    private var roleAccent: Color {
        switch message.role {
        case .user: return .cyan
        case .assistant: return emerald
        case .system: return .orange
        }
    }

    private var bubbleBackground: Color {
        switch message.role {
        case .user: return Color(red: 0.11, green: 0.15, blue: 0.21)
        case .assistant: return Color(red: 0.095, green: 0.105, blue: 0.13)
        case .system: return Color.orange.opacity(0.12)
        }
    }

    private var bubbleBorder: Color {
        switch message.role {
        case .user: return Color.cyan.opacity(0.24)
        case .assistant: return Color.white.opacity(0.08)
        case .system: return Color.orange.opacity(0.35)
        }
    }

    private func buildMetaParts(_ meta: ChatTurnMeta) -> [String] {
        var parts: [String] = []
        if let p = meta.promptTokens, let c = meta.completionTokens {
            parts.append("\(p) in / \(c) out tok")
        } else if let t = meta.totalTokens {
            parts.append("\(t) tok")
        }
        if let cost = meta.costMicroUSDC {
            let usd = Double(cost) / 1_000_000.0
            parts.append(String(format: "%d µUSDC ($%.6f)", cost, usd))
        }
        if let ms = meta.latencyMs {
            parts.append(String(format: "%.1fs", Double(ms) / 1000.0))
        }
        return parts
    }
}
