import SwiftUI

struct ChatView: View {
    @ObservedObject var viewModel: AppViewModel
    @FocusState private var composerFocused: Bool

    private let bg = Color(red: 0.055, green: 0.062, blue: 0.078)
    private let emerald = Freepi.live
    /// Reading column width shared by the transcript and the composer so their edges line up.
    private let columnWidth: CGFloat = 760

    private let starterPrompts = [
        "Explain how Intel TDX + NVIDIA H200 Confidential Computing protects my prompts.",
        "Write a concise threat model for blind-proxy E2EE inference.",
        "Draft a private legal memo outline — nothing leaves the hardware enclave."
    ]

    private var canSend: Bool {
        !viewModel.draftPrompt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !viewModel.isSending
    }

    var body: some View {
        VStack(spacing: 0) {
            messageList
            composerBar
        }
        .background(bg)
        .navigationTitle(viewModel.attestation.modelId)
        .navigationSubtitle("Phala Intel TDX · NVIDIA H200 · Local-only history")
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    viewModel.showAttestationSheet = true
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "lock.fill")
                            .font(.system(size: 11, weight: .semibold))
                        Text("Encrypted to TEE")
                            .font(.system(size: 12, weight: .semibold))
                    }
                    .foregroundStyle(emerald)
                    .padding(.horizontal, 4)
                }
                .help("Inspect live hardware attestation")

                Button {
                    viewModel.clearChat()
                } label: {
                    Label("Clear chat", systemImage: "trash")
                }
                .help("Clear chat (history is stored only on this Mac)")
                .disabled(viewModel.messages.isEmpty || viewModel.isSending)
            }
        }
        .onAppear {
            composerFocused = true
        }
    }

    // MARK: - Message List

    private var messageList: some View {
        ScrollViewReader { proxy in
            ScrollView {
                if viewModel.messages.isEmpty {
                    emptyState
                } else {
                    LazyVStack(alignment: .leading, spacing: 24) {
                        ForEach(viewModel.messages) { msg in
                            ChatBubbleView(message: msg, emerald: emerald)
                                .id(msg.id)
                        }

                        if viewModel.isSending {
                            HStack(spacing: 8) {
                                ProgressView()
                                    .controlSize(.small)
                                Text("Encrypting & awaiting H200 enclave response…")
                                    .font(.system(size: 12))
                                    .foregroundStyle(.secondary)
                            }
                            .id("loading-indicator")
                        }
                    }
                    .frame(maxWidth: columnWidth)
                    .padding(.horizontal, 24)
                    .padding(.vertical, 24)
                    .frame(maxWidth: .infinity)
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
        VStack(spacing: 16) {
            Spacer(minLength: 48)
            ZStack {
                Circle()
                    .fill(emerald.opacity(0.14))
                    .frame(width: 56, height: 56)
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 24))
                    .foregroundStyle(emerald)
            }

            VStack(spacing: 8) {
                Text("End-to-End Encrypted Hardware Chat")
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundStyle(.white)
                Text("Prompts are sealed to the attested Intel TDX + NVIDIA H200 enclave. No cloud logs, no prompt retention — chat history stays strictly on your Mac.")
                    .font(.system(size: 13))
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .lineSpacing(2)
                    .frame(maxWidth: 480)
            }

            VStack(spacing: 8) {
                ForEach(starterPrompts, id: \.self) { prompt in
                    Button {
                        Task { await viewModel.sendPrompt(prompt) }
                    } label: {
                        HStack(spacing: 10) {
                            Image(systemName: "sparkles")
                                .font(.system(size: 11))
                                .foregroundStyle(emerald)
                            Text(prompt)
                                .font(.system(size: 13))
                                .foregroundStyle(.white.opacity(0.88))
                                .multilineTextAlignment(.leading)
                            Spacer(minLength: 8)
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
                        .contentShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                    }
                    .buttonStyle(.plain)
                    .disabled(viewModel.isSending)
                }
            }
            .padding(.top, 8)
            Spacer()
        }
        .frame(maxWidth: .infinity)
        .padding(24)
    }

    // MARK: - Composer

    private var composerBar: some View {
        HStack(alignment: .bottom, spacing: 8) {
            TextField("Message Qwen4-35B privately…", text: $viewModel.draftPrompt, axis: .vertical)
                .textFieldStyle(.plain)
                .font(.system(size: 13.5))
                .lineLimit(1...6)
                .focused($composerFocused)
                .padding(.vertical, 6)
                .onSubmit {
                    Task { await viewModel.sendPrompt() }
                }

            Button {
                Task { await viewModel.sendPrompt() }
            } label: {
                Group {
                    if viewModel.isSending {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Image(systemName: "arrow.up")
                            .font(.system(size: 13, weight: .bold))
                    }
                }
                .frame(width: 28, height: 28)
                .foregroundStyle(canSend ? Color.white : Color.white.opacity(0.35))
                .background(Circle().fill(canSend ? Freepi.blueStrong : Color.white.opacity(0.08)))
            }
            .buttonStyle(.plain)
            .help("Send")
            .disabled(!canSend)
        }
        .padding(.leading, 14)
        .padding(.trailing, 6)
        .padding(.vertical, 6)
        .background(Color(red: 0.095, green: 0.105, blue: 0.13))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .stroke(Color.white.opacity(composerFocused ? 0.18 : 0.10), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .frame(maxWidth: columnWidth)
        .padding(.horizontal, 24)
        .padding(.top, 8)
        .padding(.bottom, 16)
        .frame(maxWidth: .infinity)
    }
}

private struct ChatBubbleView: View {
    let message: ChatMessage
    let emerald: Color
    @State private var showReasoning = false

    var body: some View {
        switch message.role {
        case .user: userBubble
        case .assistant, .system: assistantTurn
        }
    }

    // User turns: compact right-aligned bubble that hugs its text.
    private var userBubble: some View {
        HStack {
            Spacer(minLength: 120)
            Text(message.content)
                .font(.system(size: 13.5))
                .lineSpacing(3)
                .foregroundStyle(.white.opacity(0.94))
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 14)
                .padding(.vertical, 9)
                .background(Freepi.blue.opacity(0.22))
                .overlay(
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .stroke(Freepi.blue.opacity(0.35), lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        }
    }

    // Assistant turns: open text on the canvas (no box); system errors keep a tinted panel.
    private var assistantTurn: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: roleIcon)
                    .font(.system(size: 11, weight: .semibold))
                Text(roleLabel)
                    .font(.system(size: 12, weight: .semibold))
            }
            .foregroundStyle(roleAccent)

            if let reasoning = message.reasoning, !reasoning.isEmpty {
                DisclosureGroup(isExpanded: $showReasoning) {
                    Text(reasoning)
                        .font(.system(size: 12, design: .monospaced))
                        .lineSpacing(2)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10)
                        .background(Color.white.opacity(0.04))
                        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                        .padding(.top, 4)
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "brain")
                        Text("Reasoning")
                            .fontWeight(.medium)
                        Text("· decrypted locally")
                    }
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                }
                .tint(.secondary)
            }

            Text(message.content)
                .font(.system(size: 13.5))
                .lineSpacing(3)
                .foregroundStyle(.white.opacity(0.94))
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)

            if let meta = message.meta, message.role == .assistant {
                let parts = buildMetaParts(meta)
                if !parts.isEmpty {
                    HStack(spacing: 5) {
                        if meta.encryptedToTEE {
                            Image(systemName: "lock.fill")
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundStyle(emerald.opacity(0.8))
                                .help("End-to-end encrypted to the TEE")
                        }
                        Text(parts.joined(separator: "  ·  "))
                            .font(.system(size: 11))
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                    }
                    .padding(.top, 2)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(message.role == .system ? 14 : 0)
        .background(message.role == .system ? Color.orange.opacity(0.12) : .clear)
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(message.role == .system ? Color.orange.opacity(0.35) : .clear, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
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
        case .user: return Freepi.blue
        case .assistant: return emerald
        case .system: return .orange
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
